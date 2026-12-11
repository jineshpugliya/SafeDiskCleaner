package winapi

import (
	"fmt"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procGetCompressedFileSize = kernel32.NewProc("GetCompressedFileSizeW")
)

const (
	FileAttrReparsePoint       = 0x00000400
	FileAttrOffline            = 0x00001000
	FileAttrRecallOnOpen       = 0x00040000
	FileAttrRecallOnDataAccess = 0x00400000

	ReparseTagMountPoint = 0xA0000003
	ReparseTagSymlink    = 0xA000000C
	ReparseTagOneDrive   = 0x80000021
	ReparseTagDedup      = 0x80000013
	ReparseTagLxSymlink  = 0xA000001D
)

// FileKey uniquely identifies an inode/file on a volume for hardlink deduplication.
type FileKey struct {
	VolumeSerial uint32
	IndexHigh    uint32
	IndexLow     uint32
}

// HardlinkTracker ensures hardlinked files (WinSxS, pnpm store) are counted once.
type HardlinkTracker struct {
	mu   sync.Mutex
	seen map[FileKey]struct{}
}

func NewHardlinkTracker() *HardlinkTracker {
	return &HardlinkTracker{seen: make(map[FileKey]struct{})}
}

func (h *HardlinkTracker) MarkIfNew(k FileKey) bool {
	if h == nil {
		return true
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.seen[k]; ok {
		return false
	}
	h.seen[k] = struct{}{}
	return true
}

// ScanStats captures accurate space and skip diagnostics for a directory scan.
type ScanStats struct {
	LogicalBytes       uint64   `json:"logicalBytes"`
	OnDiskBytes        uint64   `json:"onDiskBytes"`
	FileCount          uint64   `json:"fileCount"`
	SkippedCloudFiles  uint64   `json:"skippedCloudFiles"`
	SkippedReparseDirs uint64   `json:"skippedReparseDirs"`
	SkippedHardlinks   uint64   `json:"skippedHardlinks"`
	LockedSamplePaths  []string `json:"lockedSamplePaths,omitempty"`
}

// DeleteOptions controls safe deletion behavior.
type DeleteOptions struct {
	DryRun        bool
	MinAge        time.Duration
	AllowReadOnly bool
	DeleteRootDir bool // If true, removes root directory itself when empty; otherwise empties contents only
	// GuardCheck is invoked on every canonicalized path right before traversal or deletion.
	// deletingItem is false when merely entering a directory to clean its contents.
	// Returning an error aborts traversal/deletion of that entry.
	GuardCheck func(path string, deletingItem bool) error
}

// DeleteStats summarizes the outcome of a safe delete pass.
type DeleteStats struct {
	DeletedBytes       uint64   `json:"deletedBytes"`
	DeletedFiles       uint64   `json:"deletedFiles"`
	SkippedAgeFiles    uint64   `json:"skippedAgeFiles"`
	SkippedCloudFiles  uint64   `json:"skippedCloudFiles"`
	SkippedReparse     uint64   `json:"skippedReparse"`
	LockedFiles        uint64   `json:"lockedFiles"`
	LockedSamplePaths  []string `json:"lockedSamplePaths,omitempty"`
	GuardBlocked       uint64   `json:"guardBlocked"`
	Errors             []string `json:"errors,omitempty"`
}

// IsCloudPlaceholder returns true for OneDrive/Dropbox/iCloud dehydrated placeholders.
func IsCloudPlaceholder(attrs, reparseTag uint32) bool {
	if attrs&(FileAttrOffline|FileAttrRecallOnOpen|FileAttrRecallOnDataAccess) != 0 {
		return true
	}
	if attrs&FileAttrReparsePoint != 0 {
		if reparseTag == ReparseTagOneDrive || (reparseTag&0xFFFF0FFF) == 0x9000001A {
			return true
		}
	}
	return false
}

// IsJunctionOrSymlink returns true for directory junctions, symlinks, or WSL symlinks.
func IsJunctionOrSymlink(attrs, reparseTag uint32) bool {
	if attrs&FileAttrReparsePoint == 0 {
		return false
	}
	switch reparseTag {
	case ReparseTagMountPoint, ReparseTagSymlink, ReparseTagLxSymlink:
		return true
	}
	// If tag wasn't specified (0) on a reparse point that isn't cloud/dedup, treat conservatively as link
	if reparseTag == 0 && !IsCloudPlaceholder(attrs, reparseTag) {
		return true
	}
	return false
}

// InspectPathMetadata reads file attributes and reparse tag without following links or hydrating cloud files.
func InspectPathMetadata(path string) (attrs uint32, reparseTag uint32, isDir bool, err error) {
	ext := ToExtendedPath(path)
	p16, err := windows.UTF16PtrFromString(ext)
	if err != nil {
		return 0, 0, false, err
	}
	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(p16, &fd)
	if err != nil {
		// Fallback for drive roots where FindFirstFile doesn't apply
		a, aerr := windows.GetFileAttributes(p16)
		if aerr != nil {
			return 0, 0, false, aerr
		}
		return a, 0, (a & windows.FILE_ATTRIBUTE_DIRECTORY) != 0, nil
	}
	_ = windows.FindClose(h)
	attrs = fd.FileAttributes
	if attrs&FileAttrReparsePoint != 0 {
		reparseTag = fd.Reserved0
	}
	isDir = (attrs & windows.FILE_ATTRIBUTE_DIRECTORY) != 0
	return attrs, reparseTag, isDir, nil
}

// GetOnDiskFileSize returns actual compressed/allocated bytes on disk via GetCompressedFileSizeW,
// plus hardlink info via zero-access CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT).
func GetOnDiskFileSize(path string, logicalSize uint64, tracker *HardlinkTracker) (onDisk uint64, isHardlinkDup bool) {
	ext := ToExtendedPath(path)
	p16, err := windows.UTF16PtrFromString(ext)
	if err != nil {
		return logicalSize, false
	}

	// Open with dwDesiredAccess=0 so cloud files are never hydrated and metadata is read safely.
	h, err := windows.CreateFile(
		p16,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err == nil {
		var info windows.ByHandleFileInformation
		gerr := windows.GetFileInformationByHandle(h, &info)
		_ = windows.CloseHandle(h)
		if gerr == nil && info.NumberOfLinks > 1 && tracker != nil {
			key := FileKey{
				VolumeSerial: info.VolumeSerialNumber,
				IndexHigh:    info.FileIndexHigh,
				IndexLow:     info.FileIndexLow,
			}
			if !tracker.MarkIfNew(key) {
				return 0, true
			}
		}
	}

	var high uint32
	low, _, callErr := procGetCompressedFileSize.Call(uintptr(unsafe.Pointer(p16)), uintptr(unsafe.Pointer(&high)))
	const invalidFileSize = 0xFFFFFFFF
	if uint32(low) == invalidFileSize && callErr != syscall.Errno(0) && callErr != nil {
		return logicalSize, false
	}
	return (uint64(high) << 32) | uint64(uint32(low)), false
}

// MeasureDirSafe walks a directory without following junctions/symlinks or hydrating cloud placeholders.
func MeasureDirSafe(root string, minAge time.Duration, tracker *HardlinkTracker) (ScanStats, error) {
	return MeasureDirGuarded(root, minAge, tracker, nil)
}

// MeasureDirGuarded walks a directory while applying an optional GuardCheck so scan estimates
// accurately exclude blocklisted files (e.g. Login Data, Bookmarks) inside scanned subfolders.
func MeasureDirGuarded(root string, minAge time.Duration, tracker *HardlinkTracker, guardCheck func(path string, deletingItem bool) error) (ScanStats, error) {
	var stats ScanStats
	canon, err := CanonicalizePath(root)
	if err != nil {
		return stats, err
	}
	attrs, tag, isDir, err := InspectPathMetadata(canon)
	if err != nil {
		return stats, err
	}
	if guardCheck != nil {
		if gerr := guardCheck(canon, !isDir); gerr != nil {
			return stats, nil
		}
	}
	if IsCloudPlaceholder(attrs, tag) {
		stats.SkippedCloudFiles++
		return stats, nil
	}
	if IsJunctionOrSymlink(attrs, tag) {
		stats.SkippedReparseDirs++
		return stats, nil
	}
	if !isDir {
		// Single file measurement
		sz, ok := fileSizeFromFind(canon)
		if ok {
			onDisk, dup := GetOnDiskFileSize(canon, sz, tracker)
			if dup {
				stats.SkippedHardlinks++
			} else {
				stats.LogicalBytes += sz
				stats.OnDiskBytes += onDisk
				stats.FileCount++
			}
		}
		return stats, nil
	}

	cutoff := time.Time{}
	if minAge > 0 {
		cutoff = time.Now().Add(-minAge)
	}
	measureWalk(canon, cutoff, tracker, guardCheck, &stats)
	return stats, nil
}

func measureWalk(dir string, cutoff time.Time, tracker *HardlinkTracker, guardCheck func(path string, deletingItem bool) error, stats *ScanStats) {
	pattern := ToExtendedPath(filepath.Join(dir, "*"))
	p16, err := windows.UTF16PtrFromString(pattern)
	if err != nil {
		return
	}
	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(p16, &fd)
	if err != nil {
		return
	}
	defer windows.FindClose(h)

	for {
		name := windows.UTF16ToString(fd.FileName[:])
		if name != "." && name != ".." {
			full := filepath.Join(dir, name)
			if guardCheck != nil {
				if gerr := guardCheck(full, true); gerr != nil {
					goto nextEntry
				}
			}
			attrs := fd.FileAttributes
			var tag uint32
			if attrs&FileAttrReparsePoint != 0 {
				tag = fd.Reserved0
			}
			if IsCloudPlaceholder(attrs, tag) {
				stats.SkippedCloudFiles++
			} else if IsJunctionOrSymlink(attrs, tag) {
				stats.SkippedReparseDirs++
			} else if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
				measureWalk(full, cutoff, tracker, guardCheck, stats)
			} else {
				if !cutoff.IsZero() {
					mtime := time.Unix(0, fd.LastWriteTime.Nanoseconds())
					if mtime.After(cutoff) {
						goto nextEntry
					}
				}
				logical := (uint64(fd.FileSizeHigh) << 32) | uint64(fd.FileSizeLow)
				onDisk, dup := GetOnDiskFileSize(full, logical, tracker)
				if dup {
					stats.SkippedHardlinks++
				} else {
					stats.LogicalBytes += logical
					stats.OnDiskBytes += onDisk
					stats.FileCount++
				}
			}
		}
	nextEntry:
		if err := windows.FindNextFile(h, &fd); err != nil {
			break
		}
	}
}

func fileSizeFromFind(path string) (uint64, bool) {
	p16, err := windows.UTF16PtrFromString(ToExtendedPath(path))
	if err != nil {
		return 0, false
	}
	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(p16, &fd)
	if err != nil {
		return 0, false
	}
	_ = windows.FindClose(h)
	return (uint64(fd.FileSizeHigh) << 32) | uint64(fd.FileSizeLow), true
}

// DeleteTargetSafe safely deletes files/directories without following reparse points
// or reading/hydrating cloud placeholders, invoking opts.GuardCheck on every entry.
func DeleteTargetSafe(target string, opts DeleteOptions) (DeleteStats, error) {
	var stats DeleteStats
	canon, err := CanonicalizePath(target)
	if err != nil {
		return stats, err
	}
	attrs, tag, isDir, err := InspectPathMetadata(canon)
	if err != nil {
		if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
			return stats, nil
		}
		return stats, err
	}
	if opts.GuardCheck != nil {
		deletingRoot := !isDir || opts.DeleteRootDir
		if gerr := opts.GuardCheck(canon, deletingRoot); gerr != nil {
			stats.GuardBlocked++
			return stats, gerr
		}
	}
	if IsCloudPlaceholder(attrs, tag) {
		stats.SkippedCloudFiles++
		return stats, fmt.Errorf("refusing to touch cloud placeholder: %s", canon)
	}
	if IsJunctionOrSymlink(attrs, tag) {
		stats.SkippedReparse++
		return stats, fmt.Errorf("refusing to follow reparse point: %s", canon)
	}

	cutoff := time.Time{}
	if opts.MinAge > 0 {
		cutoff = time.Now().Add(-opts.MinAge)
	}

	if !isDir {
		deleteSingleFile(canon, attrs, cutoff, opts, &stats)
		return stats, nil
	}

	deleteWalk(canon, cutoff, opts, &stats)

	if opts.DeleteRootDir && !opts.DryRun {
		if opts.GuardCheck == nil || opts.GuardCheck(canon, true) == nil {
			if rAttrs, rTag, rIsDir, rErr := InspectPathMetadata(canon); rErr == nil && rIsDir && !IsJunctionOrSymlink(rAttrs, rTag) && !IsCloudPlaceholder(rAttrs, rTag) {
				if p16, perr := windows.UTF16PtrFromString(ToExtendedPath(canon)); perr == nil {
					_ = windows.RemoveDirectory(p16)
				}
			}
		}
	}
	return stats, nil
}

func deleteWalk(dir string, cutoff time.Time, opts DeleteOptions, stats *DeleteStats) {
	pattern := ToExtendedPath(filepath.Join(dir, "*"))
	p16, err := windows.UTF16PtrFromString(pattern)
	if err != nil {
		return
	}
	var fd windows.Win32finddata
	h, err := windows.FindFirstFile(p16, &fd)
	if err != nil {
		return
	}
	defer windows.FindClose(h)

	for {
		name := windows.UTF16ToString(fd.FileName[:])
		if name != "." && name != ".." {
			full := filepath.Join(dir, name)
			if opts.GuardCheck != nil {
				if gerr := opts.GuardCheck(full, true); gerr != nil {
					stats.GuardBlocked++
					goto nextEntry
				}
			}
			attrs := fd.FileAttributes
			var tag uint32
			if attrs&FileAttrReparsePoint != 0 {
				tag = fd.Reserved0
			}
			if IsCloudPlaceholder(attrs, tag) {
				stats.SkippedCloudFiles++
			} else if IsJunctionOrSymlink(attrs, tag) {
				stats.SkippedReparse++
			} else if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
				deleteWalk(full, cutoff, opts, stats)
				if !opts.DryRun {
					// Re-verify immediately before RemoveDirectory
					if cAttrs, cTag, cDir, cerr := InspectPathMetadata(full); cerr == nil && cDir && !IsJunctionOrSymlink(cAttrs, cTag) && !IsCloudPlaceholder(cAttrs, cTag) {
						if d16, derr := windows.UTF16PtrFromString(ToExtendedPath(full)); derr == nil {
							_ = windows.RemoveDirectory(d16)
						}
					}
				}
			} else {
				mtime := time.Unix(0, fd.LastWriteTime.Nanoseconds())
				if !cutoff.IsZero() && mtime.After(cutoff) {
					stats.SkippedAgeFiles++
					goto nextEntry
				}
				logical := (uint64(fd.FileSizeHigh) << 32) | uint64(fd.FileSizeLow)
				deleteSingleFileWithSize(full, attrs, logical, opts, stats)
			}
		}
	nextEntry:
		if err := windows.FindNextFile(h, &fd); err != nil {
			break
		}
	}
}

func deleteSingleFile(path string, attrs uint32, cutoff time.Time, opts DeleteOptions, stats *DeleteStats) {
	if !cutoff.IsZero() {
		p16, err := windows.UTF16PtrFromString(ToExtendedPath(path))
		if err == nil {
			var fd windows.Win32finddata
			if h, ferr := windows.FindFirstFile(p16, &fd); ferr == nil {
				_ = windows.FindClose(h)
				mtime := time.Unix(0, fd.LastWriteTime.Nanoseconds())
				if mtime.After(cutoff) {
					stats.SkippedAgeFiles++
					return
				}
			}
		}
	}
	sz, _ := fileSizeFromFind(path)
	deleteSingleFileWithSize(path, attrs, sz, opts, stats)
}

func deleteSingleFileWithSize(path string, attrs uint32, logical uint64, opts DeleteOptions, stats *DeleteStats) {
	onDisk, _ := GetOnDiskFileSize(path, logical, nil)
	if opts.DryRun {
		stats.DeletedBytes += onDisk
		stats.DeletedFiles++
		return
	}

	// Re-verify attributes immediately before unlinking (TOCTOU mitigation)
	curAttrs, curTag, curDir, err := InspectPathMetadata(path)
	if err != nil {
		return
	}
	if curDir || IsCloudPlaceholder(curAttrs, curTag) || IsJunctionOrSymlink(curAttrs, curTag) {
		stats.SkippedReparse++
		return
	}

	p16, err := windows.UTF16PtrFromString(ToExtendedPath(path))
	if err != nil {
		return
	}

	if opts.AllowReadOnly && (curAttrs&windows.FILE_ATTRIBUTE_READONLY != 0) {
		_ = windows.SetFileAttributes(p16, curAttrs&^windows.FILE_ATTRIBUTE_READONLY)
	}

	if derr := windows.DeleteFile(p16); derr != nil {
		if derr == windows.ERROR_SHARING_VIOLATION || derr == windows.ERROR_LOCK_VIOLATION || derr == windows.ERROR_ACCESS_DENIED {
			stats.LockedFiles++
			if len(stats.LockedSamplePaths) < 25 {
				stats.LockedSamplePaths = append(stats.LockedSamplePaths, path)
			}
		} else if len(stats.Errors) < 10 {
			stats.Errors = append(stats.Errors, fmt.Sprintf("%s: %v", path, derr))
		}
		return
	}

	stats.DeletedBytes += onDisk
	stats.DeletedFiles++
}

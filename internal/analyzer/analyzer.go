package analyzer

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unsafe"

	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
	"golang.org/x/sys/windows"
)

// LargeFile represents a large non-cache file shown read-only to the user.
type LargeFile struct {
	Path      string  `json:"path"`
	SizeBytes uint64  `json:"sizeBytes"`
	SizeGB    float64 `json:"sizeGB"`
	SizeMB    float64 `json:"sizeMB"`
	Category  string  `json:"category"`
	Modified  string  `json:"modified"`
}

// DevDirInfo represents an old node_modules / target / build directory.
type DevDirInfo struct {
	Path      string  `json:"path"`
	Kind      string  `json:"kind"`
	SizeBytes uint64  `json:"sizeBytes"`
	SizeGB    float64 `json:"sizeGB"`
	SizeMB    float64 `json:"sizeMB"`
	AgeDays   int     `json:"ageDays"`
}

// VHDXInfo describes a Docker/WSL/VM virtual disk that never shrinks automatically.
type VHDXInfo struct {
	Path      string  `json:"path"`
	SizeBytes uint64  `json:"sizeBytes"`
	SizeGB    float64 `json:"sizeGB"`
	Guidance  string  `json:"guidance"`
}

// SpaceReport holds read-only "What's Using My Space" insights.
// The analyzer NEVER modifies or deletes files.
type SpaceReport struct {
	LargeFiles         []LargeFile  `json:"largeFiles"`
	OldDevDirs         []DevDirInfo `json:"oldDevDirs"`
	VirtualDisks       []VHDXInfo   `json:"virtualDisks"`
	SkippedCloudFiles  uint64       `json:"skippedCloudFiles"`
	SkippedReparseDirs uint64       `json:"skippedReparseDirs"`
}

// AnalyzeSpace performs a read-only inspection of user Downloads, Videos, Desktop,
// and common dev/WSL/Docker locations, skipping all cloud placeholders and junctions.
func AnalyzeSpace(roots winapi.KnownRoots, minLargeFileMB uint64, extraRoots ...string) SpaceReport {
	if minLargeFileMB == 0 {
		minLargeFileMB = 100
	}
	minBytes := minLargeFileMB * 1024 * 1024
	tracker := winapi.NewHardlinkTracker()
	var report SpaceReport

	scanDirs := []struct {
		path string
		cat  string
	}{
		{roots.Downloads, "Downloads"},
		{roots.Videos, "Videos"},
		{roots.Desktop, "Desktop"},
	}

	// Scan Downloads/Videos/Desktop for large files (> minLargeFileMB) and .vhdx/.img files
	for _, sd := range scanDirs {
		if sd.path == "" {
			continue
		}
		walkReadOnly(sd.path, 0, 5, sd.cat, minBytes, tracker, &report)
	}

	// Scan LocalAppData for Docker/WSL2 .vhdx and Android AVD .img/.qcow2 (depth-capped)
	if roots.LocalAppData != "" {
		for _, sub := range []string{`Docker`, `Packages`, `Android`} {
			p := filepath.Join(roots.LocalAppData, sub)
			walkReadOnly(p, 0, 6, "VirtualDisk", minBytes, tracker, &report)
		}
	}

	// Scan UserProfile (excluding AppData/Personal cloud roots) for old node_modules / target
	if roots.UserProfile != "" {
		walkForDevDirs(roots.UserProfile, 0, 4, tracker, &report)
	}

	// Optional user-specified read-only roots (e.g. D:\Laravel)
	for _, extra := range extraRoots {
		if extra == "" {
			continue
		}
		if canon, err := winapi.CanonicalizePath(extra); err == nil {
			walkReadOnly(canon, 0, 5, "Custom", minBytes, tracker, &report)
			walkForDevDirs(canon, 0, 4, tracker, &report)
		}
	}

	sort.Slice(report.LargeFiles, func(i, j int) bool {
		return report.LargeFiles[i].SizeBytes > report.LargeFiles[j].SizeBytes
	})
	if len(report.LargeFiles) > 30 {
		report.LargeFiles = report.LargeFiles[:30]
	}

	sort.Slice(report.OldDevDirs, func(i, j int) bool {
		return report.OldDevDirs[i].SizeBytes > report.OldDevDirs[j].SizeBytes
	})
	if len(report.OldDevDirs) > 25 {
		report.OldDevDirs = report.OldDevDirs[:25]
	}

	sort.Slice(report.VirtualDisks, func(i, j int) bool {
		return report.VirtualDisks[i].SizeBytes > report.VirtualDisks[j].SizeBytes
	})

	return report
}

func walkReadOnly(dir string, depth, maxDepth int, cat string, minBytes uint64, tracker *winapi.HardlinkTracker, report *SpaceReport) {
	if depth > maxDepth || dir == "" {
		return
	}
	attrs, tag, isDir, err := winapi.InspectPathMetadata(dir)
	if err != nil || !isDir {
		return
	}
	if winapi.IsCloudPlaceholder(attrs, tag) {
		report.SkippedCloudFiles++
		return
	}
	if winapi.IsJunctionOrSymlink(attrs, tag) {
		report.SkippedReparseDirs++
		return
	}

	pattern := winapi.ToExtendedPath(filepath.Join(dir, "*"))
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
			fAttrs := fd.FileAttributes
			var fTag uint32
			if fAttrs&winapi.FileAttrReparsePoint != 0 {
				fTag = fd.Reserved0
			}
			if winapi.IsCloudPlaceholder(fAttrs, fTag) {
				report.SkippedCloudFiles++
			} else if winapi.IsJunctionOrSymlink(fAttrs, fTag) {
				report.SkippedReparseDirs++
			} else if fAttrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
				walkReadOnly(full, depth+1, maxDepth, cat, minBytes, tracker, report)
			} else {
				logical := (uint64(fd.FileSizeHigh) << 32) | uint64(fd.FileSizeLow)
				if logical >= minBytes {
					onDisk, dup := winapi.GetOnDiskFileSize(full, logical, tracker)
					if !dup && onDisk >= minBytes {
						ext := strings.ToLower(filepath.Ext(name))
						if ext == ".vhdx" {
							report.VirtualDisks = append(report.VirtualDisks, VHDXInfo{
								Path:      full,
								SizeBytes: onDisk,
								SizeGB:    round2(float64(onDisk) / (1024 * 1024 * 1024)),
								Guidance:  fmt.Sprintf("Shut down WSL/Docker first ('wsl --shutdown'), then compact with PowerShell (Admin): Optimize-VHD -Path \"%s\" -Mode Full (or use diskpart: select vdisk file=\"%s\" -> compact vdisk).", full, full),
							})
						} else if cat != "VirtualDisk" {
							mtime := time.Unix(0, fd.LastWriteTime.Nanoseconds())
							report.LargeFiles = append(report.LargeFiles, LargeFile{
								Path:      full,
								SizeBytes: onDisk,
								SizeGB:    round2(float64(onDisk) / (1024 * 1024 * 1024)),
								SizeMB:    round2(float64(onDisk) / (1024 * 1024)),
								Category:  cat,
								Modified:  mtime.Format("2006-01-02"),
							})
						}
					}
				}
			}
		}
		if err := windows.FindNextFile(h, &fd); err != nil {
			break
		}
	}
}

func walkForDevDirs(dir string, depth, maxDepth int, tracker *winapi.HardlinkTracker, report *SpaceReport) {
	if depth > maxDepth || dir == "" {
		return
	}
	attrs, tag, isDir, err := winapi.InspectPathMetadata(dir)
	if err != nil || !isDir {
		return
	}
	if winapi.IsCloudPlaceholder(attrs, tag) || winapi.IsJunctionOrSymlink(attrs, tag) {
		return
	}

	pattern := winapi.ToExtendedPath(filepath.Join(dir, "*"))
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
			fAttrs := fd.FileAttributes
			var fTag uint32
			if fAttrs&winapi.FileAttrReparsePoint != 0 {
				fTag = fd.Reserved0
			}
			if fAttrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && !winapi.IsCloudPlaceholder(fAttrs, fTag) && !winapi.IsJunctionOrSymlink(fAttrs, fTag) {
				lower := strings.ToLower(name)
				if lower == "appdata" || lower == ".git" || strings.HasPrefix(lower, "onedrive") {
					goto next
				}
				full := filepath.Join(dir, name)
				if lower == "node_modules" || lower == "target" {
					st, merr := winapi.MeasureDirSafe(full, 0, tracker)
					if merr == nil && st.OnDiskBytes >= 50*1024*1024 {
						mtime := time.Unix(0, fd.LastWriteTime.Nanoseconds())
						age := int(time.Since(mtime).Hours() / 24)
						report.OldDevDirs = append(report.OldDevDirs, DevDirInfo{
							Path:      full,
							Kind:      name,
							SizeBytes: st.OnDiskBytes,
							SizeGB:    round2(float64(st.OnDiskBytes) / (1024 * 1024 * 1024)),
							SizeMB:    round2(float64(st.OnDiskBytes) / (1024 * 1024)),
							AgeDays:   age,
						})
					}
					goto next
				}
				walkForDevDirs(full, depth+1, maxDepth, tracker, report)
			}
		}
	next:
		if err := windows.FindNextFile(h, &fd); err != nil {
			break
		}
	}
	_ = unsafe.Sizeof(0)
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100.0
}

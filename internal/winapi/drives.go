package winapi

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32                = windows.NewLazySystemDLL("shell32.dll")
	procSHQueryRecycleBinW = shell32.NewProc("SHQueryRecycleBinW")
	procSHEmptyRecycleBinW = shell32.NewProc("SHEmptyRecycleBinW")
)

const (
	sherbNoConfirmation = 0x00000001
	sherbNoProgressUI   = 0x00000002
	sherbNoSound        = 0x00000004
)

type shQueryRBInfo struct {
	cbSize      uint32
	i64Size     int64
	i64NumItems int64
}

// DriveInfo summarizes space and Recycle Bin metrics for a fixed Windows drive.
type DriveInfo struct {
	Root            string  `json:"root"`
	Label           string  `json:"label"`
	TotalBytes      uint64  `json:"totalBytes"`
	FreeBytes       uint64  `json:"freeBytes"`
	UsedBytes       uint64  `json:"usedBytes"`
	TotalGB         float64 `json:"totalGB"`
	FreeGB          float64 `json:"freeGB"`
	UsedGB          float64 `json:"usedGB"`
	UsedPct         float64 `json:"usedPct"`
	IsSystemDrive   bool    `json:"isSystemDrive"`
	RecycleBinBytes uint64  `json:"recycleBinBytes"`
	RecycleBinItems uint64  `json:"recycleBinItems"`
	RecycleBinGB    float64 `json:"recycleBinGB"`
}

// ListFixedDrives returns all fixed local filesystem drives with space and per-drive Recycle Bin metrics.
func ListFixedDrives(systemDrive string) ([]DriveInfo, error) {
	bufLen, err := windows.GetLogicalDriveStrings(0, nil)
	if err != nil {
		return nil, err
	}
	if bufLen == 0 {
		return nil, nil
	}
	buf := make([]uint16, bufLen+1)
	n, err := windows.GetLogicalDriveStrings(uint32(len(buf)), &buf[0])
	if err != nil {
		return nil, err
	}

	var drives []DriveInfo
	sysKey := strings.ToLower(strings.TrimRight(systemDrive, `\`))
	raw := buf[:n]
	start := 0
	for i, ch := range raw {
		if ch != 0 {
			continue
		}
		if i > start {
			root := windows.UTF16ToString(raw[start:i])
			if isFixedDrive(root) {
				d := inspectDrive(root, sysKey)
				drives = append(drives, d)
			}
		}
		start = i + 1
	}
	return drives, nil
}

func isFixedDrive(root string) bool {
	p16, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return false
	}
	return windows.GetDriveType(p16) == windows.DRIVE_FIXED
}

func inspectDrive(root, sysKey string) DriveInfo {
	var freeAvail, totalBytes, totalFree uint64
	p16, _ := windows.UTF16PtrFromString(root)
	if p16 != nil {
		_ = windows.GetDiskFreeSpaceEx(p16, &freeAvail, &totalBytes, &totalFree)
	}
	used := uint64(0)
	if totalBytes >= totalFree {
		used = totalBytes - totalFree
	}
	pct := 0.0
	if totalBytes > 0 {
		pct = float64(used) / float64(totalBytes) * 100.0
	}

	label := getVolumeLabel(root)
	rbBytes, rbItems, _ := QueryRecycleBin(root)

	return DriveInfo{
		Root:            root,
		Label:           label,
		TotalBytes:      totalBytes,
		FreeBytes:       totalFree,
		UsedBytes:       used,
		TotalGB:         round2(float64(totalBytes) / (1024 * 1024 * 1024)),
		FreeGB:          round2(float64(totalFree) / (1024 * 1024 * 1024)),
		UsedGB:          round2(float64(used) / (1024 * 1024 * 1024)),
		UsedPct:         round2(pct),
		IsSystemDrive:   strings.ToLower(strings.TrimRight(root, `\`)) == sysKey,
		RecycleBinBytes: rbBytes,
		RecycleBinItems: rbItems,
		RecycleBinGB:    round2(float64(rbBytes) / (1024 * 1024 * 1024)),
	}
}

func getVolumeLabel(root string) string {
	p16, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return ""
	}
	volName := make([]uint16, 260)
	fsName := make([]uint16, 260)
	var serial, maxComp, flags uint32
	err = windows.GetVolumeInformation(p16, &volName[0], uint32(len(volName)), &serial, &maxComp, &flags, &fsName[0], uint32(len(fsName)))
	if err != nil {
		return ""
	}
	return windows.UTF16ToString(volName)
}

// QueryRecycleBin queries SHQueryRecycleBinW for a specific drive (e.g. "C:\").
func QueryRecycleBin(driveRoot string) (bytes uint64, items uint64, err error) {
	p16, err := windows.UTF16PtrFromString(driveRoot)
	if err != nil {
		return 0, 0, err
	}
	info := shQueryRBInfo{cbSize: uint32(unsafe.Sizeof(shQueryRBInfo{}))}
	r1, _, _ := procSHQueryRecycleBinW.Call(uintptr(unsafe.Pointer(p16)), uintptr(unsafe.Pointer(&info)))
	if r1 != 0 {
		return 0, 0, fmt.Errorf("SHQueryRecycleBinW failed: 0x%x", r1)
	}
	if info.i64Size < 0 {
		info.i64Size = 0
	}
	if info.i64NumItems < 0 {
		info.i64NumItems = 0
	}
	return uint64(info.i64Size), uint64(info.i64NumItems), nil
}

// EmptyRecycleBin calls SHEmptyRecycleBinW silently for a specific drive.
func EmptyRecycleBin(driveRoot string) error {
	p16, err := windows.UTF16PtrFromString(driveRoot)
	if err != nil {
		return err
	}
	flags := uintptr(sherbNoConfirmation | sherbNoProgressUI | sherbNoSound)
	r1, _, _ := procSHEmptyRecycleBinW.Call(0, uintptr(unsafe.Pointer(p16)), flags)
	// S_OK (0) or E_UNEXPECTED / empty bin (0x8000FFFF) when already empty
	if r1 != 0 && r1 != 0x8000FFFF {
		return syscall.Errno(r1)
	}
	return nil
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100.0
}

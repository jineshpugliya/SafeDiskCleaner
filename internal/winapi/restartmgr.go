package winapi

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	rstrtmgr               = windows.NewLazySystemDLL("rstrtmgr.dll")
	procRmStartSession     = rstrtmgr.NewProc("RmStartSession")
	procRmRegisterResource = rstrtmgr.NewProc("RmRegisterResources")
	procRmGetList          = rstrtmgr.NewProc("RmGetList")
	procRmEndSession       = rstrtmgr.NewProc("RmEndSession")
)

const (
	cchRmMaxAppName = 255
	cchRmMaxSvcName = 63
	rmSessionKeyLen = 32
	errorMoreData   = 234
)

type rmUniqueProcess struct {
	ProcessID        uint32
	ProcessStartTime windows.Filetime
}

type rmProcessInfo struct {
	Process          rmUniqueProcess
	AppName          [cchRmMaxAppName + 1]uint16
	ServiceShortName [cchRmMaxSvcName + 1]uint16
	ApplicationType  uint32
	AppStatus        uint32
	TSSessionId      uint32
	Restartable      int32
}

// LockingProcess describes a process holding a handle to a locked file.
type LockingProcess struct {
	PID     uint32 `json:"pid"`
	AppName string `json:"appName"`
	Service string `json:"service,omitempty"`
}

// FindLockingProcesses queries the Windows Restart Manager API (RmGetList)
// to identify which processes currently hold open handles on the given file paths.
func FindLockingProcesses(paths []string) ([]LockingProcess, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	// Cap registration batch to keep Restart Manager queries snappy
	if len(paths) > 64 {
		paths = paths[:64]
	}

	var sessionHandle uint32
	var sessionKey [rmSessionKeyLen + 1]uint16
	r1, _, _ := procRmStartSession.Call(
		uintptr(unsafe.Pointer(&sessionHandle)),
		0,
		uintptr(unsafe.Pointer(&sessionKey[0])),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("RmStartSession failed: %d", r1)
	}
	defer procRmEndSession.Call(uintptr(sessionHandle))

	filePtrs := make([]*uint16, 0, len(paths))
	for _, p := range paths {
		if p16, err := windows.UTF16PtrFromString(StripExtendedPrefix(p)); err == nil {
			filePtrs = append(filePtrs, p16)
		}
	}
	if len(filePtrs) == 0 {
		return nil, nil
	}

	r1, _, _ = procRmRegisterResource.Call(
		uintptr(sessionHandle),
		uintptr(len(filePtrs)),
		uintptr(unsafe.Pointer(&filePtrs[0])),
		0, 0,
		0, 0,
	)
	if r1 != 0 {
		return nil, fmt.Errorf("RmRegisterResources failed: %d", r1)
	}

	var needed, count, reasons uint32
	r1, _, _ = procRmGetList.Call(
		uintptr(sessionHandle),
		uintptr(unsafe.Pointer(&needed)),
		uintptr(unsafe.Pointer(&count)),
		0,
		uintptr(unsafe.Pointer(&reasons)),
	)
	if r1 == 0 || needed == 0 {
		return nil, nil
	}
	if r1 != errorMoreData {
		return nil, syscall.Errno(r1)
	}

	procs := make([]rmProcessInfo, needed)
	count = needed
	r1, _, _ = procRmGetList.Call(
		uintptr(sessionHandle),
		uintptr(unsafe.Pointer(&needed)),
		uintptr(unsafe.Pointer(&count)),
		uintptr(unsafe.Pointer(&procs[0])),
		uintptr(unsafe.Pointer(&reasons)),
	)
	if r1 != 0 && r1 != errorMoreData {
		return nil, syscall.Errno(r1)
	}

	seen := make(map[uint32]bool)
	result := make([]LockingProcess, 0, count)
	for i := uint32(0); i < count; i++ {
		pid := procs[i].Process.ProcessID
		if seen[pid] {
			continue
		}
		seen[pid] = true
		app := windows.UTF16ToString(procs[i].AppName[:])
		svc := windows.UTF16ToString(procs[i].ServiceShortName[:])
		result = append(result, LockingProcess{
			PID:     pid,
			AppName: app,
			Service: svc,
		})
	}
	return result, nil
}

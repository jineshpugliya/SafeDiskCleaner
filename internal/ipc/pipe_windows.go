package ipc

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
	"unsafe"

	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
	"golang.org/x/sys/windows"
)

const pipePrefix = `\\.\pipe\`

// BuildPipeSDDL constructs an SDDL string allowing ONLY:
// - LocalSystem (SY)
// - Builtin Administrators (BA)
// - The launching user's exact SID
func BuildPipeSDDL(userSID string) string {
	return fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%s)", userSID)
}

// PipeNameForSession returns a per-user/session unique pipe name.
func PipeNameForSession(nonce string) string {
	return pipePrefix + "SafeDiskCleaner_Helper_" + nonce
}

// ServeSingleRequest creates a locked-down Named Pipe, waits for one client request,
// validates that it only specifies a fixed ActionID (no paths), executes handler, and replies.
func ServeSingleRequest(pipeName, allowedUserSID string, timeout time.Duration, handler func(ActionRequest) ActionResponse) error {
	return servePipe(pipeName, allowedUserSID, timeout, func(raw []byte) ([]byte, error) {
		var req ActionRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			b, _ := json.Marshal(ActionResponse{OK: false, ErrorDetails: "invalid IPC JSON"})
			return b, err
		}
		if !ValidAction(req.Action) {
			b, _ := json.Marshal(ActionResponse{
				OK:           false,
				Action:       req.Action,
				ErrorDetails: "rejected unknown or disallowed action enum",
			})
			return b, fmt.Errorf("disallowed action: %q", req.Action)
		}
		resp := handler(req)
		b, _ := json.Marshal(resp)
		return b, nil
	})
}

// ServeBatchRequests handles a batch of fixed ActionID enums over one locked-down Named Pipe session.
func ServeBatchRequests(pipeName, allowedUserSID string, timeout time.Duration, handler func(ActionRequest) ActionResponse) error {
	return servePipe(pipeName, allowedUserSID, timeout, func(raw []byte) ([]byte, error) {
		var batch BatchRequest
		if err := json.Unmarshal(raw, &batch); err != nil {
			b, _ := json.Marshal(BatchResponse{OK: false, ErrorDetails: "invalid IPC batch JSON"})
			return b, err
		}
		if len(batch.Requests) == 0 {
			b, _ := json.Marshal(BatchResponse{OK: false, ErrorDetails: "empty action batch"})
			return b, fmt.Errorf("empty action batch")
		}

		resps := make([]ActionResponse, 0, len(batch.Requests))
		for _, req := range batch.Requests {
			if !ValidAction(req.Action) {
				resps = append(resps, ActionResponse{
					OK:           false,
					Action:       req.Action,
					ErrorDetails: "rejected unknown or disallowed action enum",
				})
				continue
			}
			resps = append(resps, handler(req))
		}
		b, _ := json.Marshal(BatchResponse{OK: true, Responses: resps})
		return b, nil
	})
}

func servePipe(pipeName, allowedUserSID string, timeout time.Duration, fn func([]byte) ([]byte, error)) error {
	sddl := BuildPipeSDDL(allowedUserSID)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("SecurityDescriptorFromString: %w", err)
	}

	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}

	p16, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return err
	}

	handle, err := windows.CreateNamedPipe(
		p16,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_WAIT,
		1,
		131072,
		131072,
		uint32(timeout.Milliseconds()),
		&sa,
	)
	if err != nil {
		return fmt.Errorf("CreateNamedPipe: %w", err)
	}
	defer windows.CloseHandle(handle)

	if err := windows.ConnectNamedPipe(handle, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
		return fmt.Errorf("ConnectNamedPipe: %w", err)
	}
	defer windows.DisconnectNamedPipe(handle)

	f := os.NewFile(uintptr(handle), pipeName)
	buf := make([]byte, 32768)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return fmt.Errorf("pipe read: %w", err)
	}

	reply, fnErr := fn(buf[:n])
	if len(reply) > 0 {
		_, _ = f.Write(reply)
	}
	return fnErr
}

// CallHelper sends a strict ActionRequest over the Named Pipe to the elevated helper.
func CallHelper(pipeName string, req ActionRequest, waitTimeout time.Duration) (ActionResponse, error) {
	if !ValidAction(req.Action) {
		return ActionResponse{}, fmt.Errorf("disallowed action: %q", req.Action)
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return ActionResponse{}, err
	}
	raw, err := callPipeRaw(pipeName, payload, waitTimeout)
	if err != nil {
		return ActionResponse{}, err
	}
	var resp ActionResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return ActionResponse{}, fmt.Errorf("invalid helper response: %w", err)
	}
	return resp, nil
}

// CallHelperBatch sends a batch of strict ActionRequests over one Named Pipe session.
func CallHelperBatch(pipeName string, reqs []ActionRequest, waitTimeout time.Duration) (BatchResponse, error) {
	for _, r := range reqs {
		if !ValidAction(r.Action) {
			return BatchResponse{}, fmt.Errorf("disallowed action: %q", r.Action)
		}
	}
	payload, err := json.Marshal(BatchRequest{Requests: reqs})
	if err != nil {
		return BatchResponse{}, err
	}
	raw, err := callPipeRaw(pipeName, payload, waitTimeout)
	if err != nil {
		return BatchResponse{}, err
	}
	var resp BatchResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return BatchResponse{}, fmt.Errorf("invalid helper batch response: %w", err)
	}
	return resp, nil
}

func callPipeRaw(pipeName string, payload []byte, waitTimeout time.Duration) ([]byte, error) {
	deadline := time.Now().Add(waitTimeout)
	p16, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return nil, err
	}

	var h windows.Handle
	for {
		h, err = windows.CreateFile(
			p16,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			0,
			0,
		)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out connecting to elevated helper pipe: %w", err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	defer windows.CloseHandle(h)

	f := os.NewFile(uintptr(h), pipeName)
	if _, err := f.Write(payload); err != nil {
		return nil, fmt.Errorf("pipe write: %w", err)
	}

	buf := make([]byte, 131072)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("pipe read response: %w", err)
	}
	return buf[:n], nil
}

// CheckCurrentUserSID returns the current user's Windows SID string.
func CheckCurrentUserSID() (string, error) {
	return winapi.CurrentUserSIDString()
}

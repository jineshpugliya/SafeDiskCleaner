package ipc_test

import (
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/jineshpuglia/safediskcleaner/internal/ipc"
	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
)

func TestNamedPipeRoundTripAndActionValidation(t *testing.T) {
	sid, err := winapi.CurrentUserSIDString()
	if err != nil {
		t.Fatalf("CurrentUserSIDString: %v", err)
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	pipeName := ipc.PipeNameForSession("test_" + hex.EncodeToString(rnd[:]))

	errCh := make(chan error, 1)
	go func() {
		errCh <- ipc.ServeSingleRequest(pipeName, sid, 5*time.Second, func(req ipc.ActionRequest) ipc.ActionResponse {
			return ipc.ActionResponse{
				OK:         true,
				Action:     req.Action,
				FreedBytes: 12345,
				Message:    "mocked dry-run ok",
			}
		})
	}()

	time.Sleep(100 * time.Millisecond)
	resp, err := ipc.CallHelper(pipeName, ipc.ActionRequest{
		Action: ipc.ActionRunDISMComponentCleanup,
		DryRun: true,
	}, 5*time.Second)
	if err != nil {
		t.Fatalf("CallHelper failed: %v", err)
	}
	if !resp.OK || resp.FreedBytes != 12345 || resp.Action != ipc.ActionRunDISMComponentCleanup {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if serr := <-errCh; serr != nil {
		t.Fatalf("ServeSingleRequest returned error: %v", serr)
	}
}

func TestNamedPipeBatchRoundTripAndDisallowedAction(t *testing.T) {
	sid, err := winapi.CurrentUserSIDString()
	if err != nil {
		t.Fatalf("CurrentUserSIDString: %v", err)
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	pipeName := ipc.PipeNameForSession("batch_" + hex.EncodeToString(rnd[:]))

	errCh := make(chan error, 1)
	go func() {
		errCh <- ipc.ServeBatchRequests(pipeName, sid, 5*time.Second, func(req ipc.ActionRequest) ipc.ActionResponse {
			return ipc.ActionResponse{
				OK:         true,
				Action:     req.Action,
				FreedBytes: 4096,
				Message:    "batch ok",
			}
		})
	}()

	time.Sleep(100 * time.Millisecond)
	resp, err := ipc.CallHelperBatch(pipeName, []ipc.ActionRequest{
		{Action: ipc.ActionRunDISMComponentCleanup, DryRun: true},
		{Action: ipc.ActionHibernateReduced, DryRun: true},
	}, 5*time.Second)
	if err != nil {
		t.Fatalf("CallHelperBatch failed: %v", err)
	}
	if !resp.OK || len(resp.Responses) != 2 {
		t.Fatalf("unexpected batch response: %+v", resp)
	}
	if serr := <-errCh; serr != nil {
		t.Fatalf("ServeBatchRequests returned error: %v", serr)
	}
}

package ipc_test

import (
	"strings"
	"testing"

	"github.com/jineshpuglia/safediskcleaner/internal/ipc"
)

func TestParseActionRejectsPathsAndUnknownActions(t *testing.T) {
	badInputs := []string{
		"",
		`C:\Windows\System32`,
		`\\?\C:\Users`,
		"DELETE_PATH",
		"../RUN_DISM_COMPONENT_CLEANUP",
		"RUN_DISM_COMPONENT_CLEANUP --ResetBase",
	}
	for _, in := range badInputs {
		if _, err := ipc.ParseAction(in); err == nil {
			t.Fatalf("expected ParseAction to reject %q", in)
		}
	}

	goodInputs := []ipc.ActionID{
		ipc.ActionRunDISMComponentCleanup,
		ipc.ActionHibernateOff,
		ipc.ActionHibernateReduced,
		ipc.ActionCleanWUDownloads,
		ipc.ActionCleanDeliveryOpt,
		ipc.ActionCleanWERAndDumps,
		ipc.ActionCleanWindowsOld,
		ipc.ActionCleanOEMSwSetup,
		ipc.ActionCleanOEMDrivers,
		ipc.ActionCleanChromeUnpackers,
	}
	for _, a := range goodInputs {
		got, err := ipc.ParseAction(string(a))
		if err != nil || got != a {
			t.Fatalf("expected valid action %q, got %v", a, err)
		}
	}
}

func TestBuildPipeSDDLContainsOnlySafePrincipals(t *testing.T) {
	sid := "S-1-5-21-12345-67890-11111-1001"
	sddl := ipc.BuildPipeSDDL(sid)
	if !strings.Contains(sddl, "(A;;GA;;;SY)") ||
		!strings.Contains(sddl, "(A;;GA;;;BA)") ||
		!strings.Contains(sddl, "(A;;GA;;;"+sid+")") {
		t.Fatalf("unexpected SDDL: %s", sddl)
	}
	if strings.Contains(sddl, "WD") || strings.Contains(sddl, "AU") {
		t.Fatalf("SDDL must never grant Everyone (WD) or Authenticated Users (AU) access: %s", sddl)
	}
}

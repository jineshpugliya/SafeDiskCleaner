package cleaner_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jineshpuglia/safediskcleaner/internal/analyzer"
	"github.com/jineshpuglia/safediskcleaner/internal/cleaner"
	"github.com/jineshpuglia/safediskcleaner/internal/helperexec"
	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
)

func TestRestartManagerIdentifiesLockingProcess(t *testing.T) {
	dir := t.TempDir()
	lockedPath := filepath.Join(dir, "locked_by_test.bin")
	f, err := os.OpenFile(lockedPath, os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, _ = f.WriteString("locked content")
	_ = f.Sync()

	procs, err := winapi.FindLockingProcesses([]string{lockedPath})
	if err != nil {
		t.Fatalf("FindLockingProcesses failed: %v", err)
	}
	if len(procs) == 0 {
		t.Fatalf("expected Restart Manager to identify current test process holding handle on %s", lockedPath)
	}
	myPID := uint32(os.Getpid())
	foundSelf := false
	for _, p := range procs {
		if p.PID == myPID {
			foundSelf = true
			break
		}
	}
	if !foundSelf {
		t.Fatalf("expected PID %d in locking processes, got %+v", myPID, procs)
	}
}

func TestSpaceAnalyzerDetectsVHDXAndLargeFilesReadOnly(t *testing.T) {
	base := t.TempDir()
	dl := filepath.Join(base, "Downloads")
	docker := filepath.Join(base, "LocalAppData", "Docker")
	if err := os.MkdirAll(dl, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(docker, 0755); err != nil {
		t.Fatal(err)
	}

	bigInstaller := filepath.Join(dl, "big_iso.iso")
	vhdx := filepath.Join(docker, "ext4.vhdx")
	if err := os.WriteFile(bigInstaller, make([]byte, 2*1024*1024), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vhdx, make([]byte, 2*1024*1024), 0644); err != nil {
		t.Fatal(err)
	}

	roots := winapi.KnownRoots{
		Downloads:    dl,
		LocalAppData: filepath.Join(base, "LocalAppData"),
	}
	rep := analyzer.AnalyzeSpace(roots, 1) // 1 MB threshold for fast test
	if len(rep.LargeFiles) != 1 || rep.LargeFiles[0].Path != bigInstaller {
		t.Fatalf("expected big_iso.iso in LargeFiles, got %+v", rep.LargeFiles)
	}
	if len(rep.VirtualDisks) != 1 || rep.VirtualDisks[0].Path != vhdx {
		t.Fatalf("expected ext4.vhdx in VirtualDisks, got %+v", rep.VirtualDisks)
	}

	// Ensure analyzer never deletes or modifies files
	if _, err := os.Stat(bigInstaller); err != nil {
		t.Fatalf("analyzer modified large file: %v", err)
	}
	if _, err := os.Stat(vhdx); err != nil {
		t.Fatalf("analyzer modified vhdx: %v", err)
	}
}

func TestTier3DryRunRunsWithoutUACPrompt(t *testing.T) {
	svc, err := cleaner.NewService(helperexec.ExecuteElevatedAction)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := svc.Clean(cleaner.CleanRequest{
		RuleIDs: []string{"dism-component-cleanup", "hibernate-reduced", "oem-swsetup"},
		DryRun:  true,
	})
	if err != nil {
		t.Fatalf("Tier 3 dry-run failed: %v", err)
	}
	if len(rep.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(rep.Results))
	}
	for _, r := range rep.Results {
		if r.Status != "dry-run" || r.Error != "" {
			t.Fatalf("expected clean dry-run for %s, got status=%s err=%s", r.RuleID, r.Status, r.Error)
		}
	}
}

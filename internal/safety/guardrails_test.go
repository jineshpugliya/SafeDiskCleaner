package safety_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jineshpuglia/safediskcleaner/internal/ipc"
	"github.com/jineshpuglia/safediskcleaner/internal/rules"
	"github.com/jineshpuglia/safediskcleaner/internal/safety"
	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
)

func TestBlocklistRejectsAdversarialPaths(t *testing.T) {
	roots := winapi.ResolveKnownRoots()
	bl := safety.NewBlocklist(roots)

	mustBlock := []string{
		filepath.Join(roots.Windows, "WinSxS"),
		filepath.Join(roots.Windows, "winsxs"),
		filepath.Join(roots.Windows, "Installer"),
		filepath.Join(roots.Windows, "Installer "),
		filepath.Join(roots.Windows, "WinSxS."),
		`\\?\` + filepath.Join(roots.Windows, "System32"),
		filepath.Join(roots.Windows, `Temp\..\System32\cmd.exe`),
		filepath.Join(roots.Windows, "SysWOW64"),
		roots.Windows,
		roots.SystemDrive,
		roots.Documents,
		filepath.Join(roots.Documents, "resume.docx"),
		roots.Desktop,
		roots.LocalAppData,
		filepath.Join(roots.LocalAppData, `Google\Chrome\User Data\Default\Login Data`),
		filepath.Join(roots.LocalAppData, `Google\Chrome\User Data\Default\Bookmarks`),
		filepath.Join(roots.LocalAppData, `Google\Chrome\User Data\Default\Cookies`),
		filepath.Join(roots.LocalAppData, `Mozilla\Firefox\Profiles\abc\places.sqlite`),
		filepath.Join(roots.SystemDrive, "hiberfil.sys"),
	}

	for _, p := range mustBlock {
		if p == "" {
			continue
		}
		if err := bl.Check(p); err == nil {
			t.Fatalf("expected blocklist to reject %q, but it was allowed", p)
		}
	}
}

func TestShortName83CanonicalizationBlocked(t *testing.T) {
	roots := winapi.ResolveKnownRoots()
	bl := safety.NewBlocklist(roots)

	// PROGRA~1 is the standard 8.3 short name for Program Files
	shortPF := filepath.Join(roots.SystemDrive, "PROGRA~1")
	if _, err := os.Stat(shortPF); err == nil {
		if err := bl.Check(shortPF); err == nil {
			t.Fatalf("expected 8.3 short path %q to resolve to Program Files and be blocked", shortPF)
		}
	}

	// Trailing spaces/dots after WinSxS must still be blocked
	if err := bl.Check(filepath.Join(roots.Windows, "WinSxS   ")); err == nil {
		t.Fatalf("expected trailing-space WinSxS to be blocked")
	}
}

func TestAllowlistRejectsPrefixBoundaryAndEscapes(t *testing.T) {
	roots := winapi.ResolveKnownRoots()
	g := safety.NewGuardrails(roots)

	sandbox := t.TempDir()
	g.WithTestApprovedRoot(safety.RootLocalAppData, sandbox)

	// Sibling prefix trick: sandbox + "Evil" must NOT pass IsUnderRoot(sandbox)
	sibling := sandbox + "Evil\\Cache"
	if _, err := g.ValidateRuleTarget(safety.RootLocalAppData, sibling, false); err == nil {
		t.Fatalf("prefix boundary attack %q was allowed", sibling)
	}

	// Traversal escape out of sandbox
	escape := filepath.Join(sandbox, "..", "Outside", "file.txt")
	if err := g.ValidateDeletionCandidate(escape, sandbox, false); err == nil {
		t.Fatalf("traversal escape %q was allowed", escape)
	}

	// Cannot delete the approved root itself when allowEqualToRoot=false
	if _, err := g.ValidateRuleTarget(safety.RootLocalAppData, sandbox, false); err == nil {
		t.Fatalf("rule targeting approved root itself should be rejected")
	}
}

func TestEveryEmbeddedRulePassesSafetyInvariants(t *testing.T) {
	defs, err := rules.LoadManifest()
	if err != nil {
		t.Fatalf("LoadManifest failed: %v", err)
	}
	if len(defs) < 20 {
		t.Fatalf("expected comprehensive rule manifest, got %d rules", len(defs))
	}

	roots := winapi.ResolveKnownRoots()
	g := safety.NewGuardrails(roots)

	for _, d := range defs {
		if d.Tier < 1 || d.Tier > 3 {
			t.Fatalf("rule %s has invalid tier %d", d.ID, d.Tier)
		}
		if d.Mode == rules.ModeAdminAction {
			if !ipc.ValidAction(d.AdminAction) {
				t.Fatalf("tier 3 rule %s references invalid adminAction %q", d.ID, d.AdminAction)
			}
		}
		if d.ID == "vscode-workspace-storage" {
			if d.Tier != rules.Tier2OptionalApp || d.DefaultSelected {
				t.Fatalf("vscode-workspace-storage must be Tier 2 and unchecked by default")
			}
		}
		if d.ID == "user-temp-old" && d.MinAgeHours < 24 {
			t.Fatalf("user-temp-old must enforce >=24h age protection, got %d", d.MinAgeHours)
		}
		if d.ID == "pnpm-store-prune" && d.Mode != rules.ModeNativeCLIOnly {
			t.Fatalf("pnpm-store-prune must use native CLI only to protect hardlinks")
		}
		if d.Mode == rules.ModeStaticSubpaths {
			rootDir, rerr := g.ResolveRoot(d.Root)
			if rerr != nil {
				continue
			}
			for _, sub := range d.Subpaths {
				target := rootDir
				if sub != "." && sub != "" {
					target = filepath.Join(rootDir, sub)
				}
				if _, verr := g.ValidateRuleTarget(d.Root, target, d.AllowEqualRoot); verr != nil {
					t.Fatalf("static rule %s subpath %q failed guardrail check: %v", d.ID, target, verr)
				}
			}
		}
	}
}

func TestDeleteTargetSafeNeverFollowsJunction(t *testing.T) {
	base := t.TempDir()
	cacheDir := filepath.Join(base, "FakeAppCache")
	victimDir := filepath.Join(base, "ProtectedVictim")
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(victimDir, 0755); err != nil {
		t.Fatal(err)
	}

	canary := filepath.Join(victimDir, "important.txt")
	if err := os.WriteFile(canary, []byte("DO NOT DELETE"), 0644); err != nil {
		t.Fatal(err)
	}
	safeFile := filepath.Join(cacheDir, "cache.bin")
	if err := os.WriteFile(safeFile, []byte("cache data"), 0644); err != nil {
		t.Fatal(err)
	}

	// Create a Windows directory junction inside FakeAppCache pointing to ProtectedVictim
	junc := filepath.Join(cacheDir, "link_to_victim")
	cmd := exec.Command("cmd", "/c", "mklink", "/J", junc, victimDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable in test environment: %v (%s)", err, string(out))
	}

	roots := winapi.ResolveKnownRoots()
	g := safety.NewGuardrails(roots)
	g.WithTestApprovedRoot(safety.RootLocalAppData, base)

	canonCache, err := g.ValidateRuleTarget(safety.RootLocalAppData, cacheDir, false)
	if err != nil {
		t.Fatalf("ValidateRuleTarget failed: %v", err)
	}

	stats, err := winapi.DeleteTargetSafe(canonCache, winapi.DeleteOptions{
		DryRun: false,
		GuardCheck: func(c string, deletingItem bool) error {
			return g.ValidateDeletionCandidate(c, canonCache, !deletingItem)
		},
	})
	if err != nil {
		t.Fatalf("DeleteTargetSafe failed: %v", err)
	}

	if _, err := os.Stat(safeFile); !os.IsNotExist(err) {
		t.Fatalf("expected cache.bin to be deleted")
	}
	if data, err := os.ReadFile(canary); err != nil || string(data) != "DO NOT DELETE" {
		t.Fatalf("SECURITY FAILURE: junction was traversed and victim canary was affected! err=%v", err)
	}
	if stats.SkippedReparse == 0 {
		t.Fatalf("expected SkippedReparse > 0 for junction inside cache dir")
	}
}

func TestMinAgeHoursProtectsRecentTempFiles(t *testing.T) {
	base := t.TempDir()
	recent := filepath.Join(base, "recent_installer.tmp")
	old := filepath.Join(base, "stale_temp.tmp")

	if err := os.WriteFile(recent, []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(old, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	stats, err := winapi.DeleteTargetSafe(base, winapi.DeleteOptions{
		DryRun: false,
		MinAge: 48 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(recent); err != nil {
		t.Fatalf("recent temp file should have been preserved, got err: %v", err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("old temp file should have been deleted")
	}
	if stats.SkippedAgeFiles != 1 || stats.DeletedFiles != 1 {
		t.Fatalf("unexpected counts: skippedAge=%d deleted=%d", stats.SkippedAgeFiles, stats.DeletedFiles)
	}
}

func TestDryRunNeverDeletesAndReportsSize(t *testing.T) {
	base := t.TempDir()
	f := filepath.Join(base, "blob.dat")
	payload := make([]byte, 8192)
	if err := os.WriteFile(f, payload, 0644); err != nil {
		t.Fatal(err)
	}

	stats, err := winapi.DeleteTargetSafe(base, winapi.DeleteOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatalf("dry-run must NOT delete file: %v", err)
	}
	if stats.DeletedFiles != 1 || stats.DeletedBytes == 0 {
		t.Fatalf("expected dry-run to report 1 file and non-zero bytes, got files=%d bytes=%d", stats.DeletedFiles, stats.DeletedBytes)
	}
}

func TestLongPathOver260Chars(t *testing.T) {
	base := t.TempDir()
	deep := base
	for i := 0; i < 8; i++ {
		deep = filepath.Join(deep, strings.Repeat("subdir_long_", 3))
	}
	if len(deep) <= 265 {
		t.Fatalf("expected path > 260 chars, got %d", len(deep))
	}
	if err := os.MkdirAll(winapi.ToExtendedPath(deep), 0755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(deep, "deep_cache.bin")
	if err := os.WriteFile(winapi.ToExtendedPath(f), []byte("long path payload"), 0644); err != nil {
		t.Fatal(err)
	}

	mstats, err := winapi.MeasureDirSafe(base, 0, nil)
	if err != nil || mstats.FileCount != 1 {
		t.Fatalf("MeasureDirSafe long-path failed: err=%v files=%d", err, mstats.FileCount)
	}
	dstats, err := winapi.DeleteTargetSafe(base, winapi.DeleteOptions{DryRun: false})
	if err != nil || dstats.DeletedFiles != 1 {
		t.Fatalf("DeleteTargetSafe long-path failed: err=%v files=%d", err, dstats.DeletedFiles)
	}
}

func TestHardlinkCountedOnce(t *testing.T) {
	base := t.TempDir()
	f1 := filepath.Join(base, "original.bin")
	f2 := filepath.Join(base, "hardlink.bin")
	payload := make([]byte, 65536)
	if err := os.WriteFile(f1, payload, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(f1, f2); err != nil {
		t.Skipf("hardlinks unsupported in temp filesystem: %v", err)
	}

	tracker := winapi.NewHardlinkTracker()
	st, err := winapi.MeasureDirSafe(base, 0, tracker)
	if err != nil {
		t.Fatal(err)
	}
	if st.FileCount != 1 || st.SkippedHardlinks != 1 {
		t.Fatalf("expected 1 unique file and 1 deduplicated hardlink, got files=%d skippedHardlinks=%d", st.FileCount, st.SkippedHardlinks)
	}
}

func TestTempRootTraversalAllowsChildrenButBlocksDeletingRoot(t *testing.T) {
	roots := winapi.ResolveKnownRoots()
	g := safety.NewGuardrails(roots)

	canonTemp, err := g.ValidateRuleTarget(safety.RootTemp, roots.Temp, true)
	if err != nil {
		t.Fatalf("expected RootTemp traversal target to pass ValidateRuleTarget: %v", err)
	}
	// Traversal entry (deletingItem=false) on TEMP itself must succeed
	if err := g.ValidateDeletionStep(canonTemp, canonTemp, true, false, safety.RootTemp); err != nil {
		t.Fatalf("expected TEMP traversal entry to pass: %v", err)
	}
	// Deleting TEMP itself (deletingItem=true) must be blocked
	if err := g.ValidateDeletionStep(canonTemp, canonTemp, true, true, safety.RootTemp); err == nil {
		t.Fatalf("deleting TEMP directory itself must ALWAYS be blocked")
	}
	// Deleting a child inside TEMP must be allowed
	child := filepath.Join(canonTemp, "safediskcleaner_nonexistent_test.tmp")
	if err := g.ValidateDeletionStep(child, canonTemp, true, true, safety.RootTemp); err != nil {
		t.Fatalf("expected child inside TEMP to pass guardrail: %v", err)
	}
}

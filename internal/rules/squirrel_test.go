package rules_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jineshpuglia/safediskcleaner/internal/rules"
	"github.com/jineshpuglia/safediskcleaner/internal/safety"
	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
)

func TestSquirrelOldAppVersionProtection(t *testing.T) {
	sandboxLocal := t.TempDir()
	ghRoot := filepath.Join(sandboxLocal, "GitHubDesktop")
	vOld := filepath.Join(ghRoot, "app-3.5.0")
	vPrev := filepath.Join(ghRoot, "app-3.6.0")
	vNew := filepath.Join(ghRoot, "app-3.6.3")
	pkgs := filepath.Join(ghRoot, "packages")

	for _, d := range []string{vOld, vPrev, vNew, pkgs} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	// Mark oldest as .dead
	if err := os.WriteFile(filepath.Join(vOld, ".dead"), []byte{}, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vOld, "old.bin"), []byte("12345"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vNew, "app.exe"), []byte("active"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgs, "GitHubDesktop-3.5.0.nupkg"), []byte("pkg"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgs, "RELEASES"), []byte("releases"), 0644); err != nil {
		t.Fatal(err)
	}

	roots := winapi.KnownRoots{LocalAppData: sandboxLocal}
	guard := safety.NewGuardrails(roots)
	guard.WithTestApprovedRoot(safety.RootLocalAppData, sandboxLocal)

	eng, err := rules.NewEngine(roots, guard)
	if err != nil {
		t.Fatal(err)
	}

	sqItemVal, ok := eng.DiscoverRuleByID("squirrel-old-versions")
	if !ok {
		t.Fatal("squirrel-old-versions rule missing")
	}
	sqItem := &sqItemVal

	canonOld, _ := winapi.CanonicalKey(vOld)
	canonNew, _ := winapi.CanonicalKey(vNew)
	canonRel, _ := winapi.CanonicalKey(filepath.Join(pkgs, "RELEASES"))
	canonNupkg, _ := winapi.CanonicalKey(filepath.Join(pkgs, "GitHubDesktop-3.5.0.nupkg"))

	foundOld, foundNupkg := false, false
	for _, tgt := range sqItem.Targets {
		k, _ := winapi.CanonicalKey(tgt.Path)
		if k == canonNew {
			t.Fatalf("newest Squirrel version %s must NEVER be targeted!", tgt.Path)
		}
		if k == canonRel {
			t.Fatalf("Squirrel RELEASES file must NEVER be targeted!")
		}
		if k == canonOld {
			foundOld = true
		}
		if k == canonNupkg {
			foundNupkg = true
		}
	}
	if !foundOld || !foundNupkg {
		t.Fatalf("expected old .dead version and .nupkg to be targeted (foundOld=%v, foundNupkg=%v)", foundOld, foundNupkg)
	}
}

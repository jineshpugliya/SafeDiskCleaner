package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jineshpuglia/safediskcleaner/internal/cleaner"
	"github.com/jineshpuglia/safediskcleaner/internal/helperexec"
	"github.com/jineshpuglia/safediskcleaner/internal/rules"
	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}

	sub := os.Args[1]
	svc, err := cleaner.NewService(helperexec.ExecuteElevatedAction)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Initialization error: %v\n", err)
		os.Exit(1)
	}

	switch sub {
	case "scan":
		fs := flag.NewFlagSet("scan", flag.ExitOnError)
		targetGB := fs.Float64("target-gb", 15, "Target GB to reclaim on system drive")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(os.Args[2:])

		rep, err := svc.Scan(*targetGB)
		if err != nil {
			fatal(err)
		}
		if *asJSON {
			printJSON(rep)
			return
		}
		printScanReport(rep)

	case "clean":
		fs := flag.NewFlagSet("clean", flag.ExitOnError)
		tierFlag := fs.String("tier", "1", "Comma-separated tiers to include (e.g. 1 or 1,2)")
		rulesFlag := fs.String("rules", "", "Comma-separated explicit rule IDs (overrides --tier)")
		dryRun := fs.Bool("dry-run", false, "Simulate without deleting anything")
		yes := fs.Bool("yes", false, "Confirm cleanup execution")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(os.Args[2:])

		if !*dryRun && !*yes {
			fmt.Fprintln(os.Stderr, "Refusing to delete without --yes (or pass --dry-run to preview safely).")
			os.Exit(2)
		}

		scanRep, err := svc.Scan(0)
		if err != nil {
			fatal(err)
		}

		var selectedIDs []string
		if *rulesFlag != "" {
			for _, id := range strings.Split(*rulesFlag, ",") {
				id = strings.TrimSpace(id)
				if id != "" {
					selectedIDs = append(selectedIDs, id)
				}
			}
		} else {
			wantTiers := map[rules.Tier]bool{}
			for _, t := range strings.Split(*tierFlag, ",") {
				n, _ := strconv.Atoi(strings.TrimSpace(t))
				if n >= 1 && n <= 3 {
					wantTiers[rules.Tier(n)] = true
				}
			}
			for _, it := range scanRep.Items {
				if wantTiers[it.Rule.Tier] {
					if it.Rule.Tier == rules.Tier2OptionalApp && !it.Rule.DefaultSelected && it.Rule.ID == "vscode-workspace-storage" {
						continue // never auto-include user state even with --tier 2 unless named via --rules
					}
					selectedIDs = append(selectedIDs, it.Rule.ID)
				}
			}
		}

		rep, err := svc.Clean(cleaner.CleanRequest{
			RuleIDs: selectedIDs,
			DryRun:  *dryRun,
		})
		if err != nil {
			fatal(err)
		}
		if *asJSON {
			printJSON(rep)
			return
		}
		printCleanReport(rep)

	case "analyze":
		fs := flag.NewFlagSet("analyze", flag.ExitOnError)
		minMB := fs.Uint64("min-mb", 100, "Minimum file size in MB")
		extraPath := fs.String("path", "", "Optional extra directory to inspect read-only (e.g. D:\\Projects)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(os.Args[2:])

		var extras []string
		if *extraPath != "" {
			extras = append(extras, *extraPath)
		}
		rep := svc.AnalyzeSpace(*minMB, extras...)
		if *asJSON {
			printJSON(rep)
			return
		}
		fmt.Println("=== Read-Only Space Analyzer ('What Is Using My Space') ===")
		fmt.Printf("Skipped Cloud Placeholders: %d | Skipped Reparse Points: %d\n\n", rep.SkippedCloudFiles, rep.SkippedReparseDirs)
		fmt.Println("-- Large Files (Downloads / Videos / Desktop) --")
		for _, lf := range rep.LargeFiles {
			fmt.Printf("  %7.1f MB  [%s] %s (%s)\n", lf.SizeMB, lf.Category, lf.Path, lf.Modified)
		}
		fmt.Println("\n-- Old Dev Build/Dependency Folders (node_modules / target) --")
		for _, dd := range rep.OldDevDirs {
			fmt.Printf("  %7.1f MB  (%dd old) %s\n", dd.SizeMB, dd.AgeDays, dd.Path)
		}
		fmt.Println("\n-- Virtual Disks (.vhdx) Compaction Guidance --")
		for _, v := range rep.VirtualDisks {
			fmt.Printf("  %6.2f GB  %s\n    Guidance: %s\n", v.SizeGB, v.Path, v.Guidance)
		}

	case "recycle-bin":
		fs := flag.NewFlagSet("recycle-bin", flag.ExitOnError)
		emptyDrive := fs.String("empty", "", "Drive root to empty (e.g. C:\\)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(os.Args[2:])

		if *emptyDrive != "" {
			if err := winapi.EmptyRecycleBin(*emptyDrive); err != nil {
				fatal(err)
			}
			fmt.Printf("Emptied Recycle Bin for %s\n", *emptyDrive)
			return
		}
		drives, err := winapi.ListFixedDrives(svc.Roots().SystemDrive)
		if err != nil {
			fatal(err)
		}
		if *asJSON {
			printJSON(drives)
			return
		}
		for _, d := range drives {
			fmt.Printf("  %s  Items: %4d  Size: %.2f GB\n", d.Root, d.RecycleBinItems, d.RecycleBinGB)
		}

	case "rules":
		defs, err := rules.LoadManifest()
		if err != nil {
			fatal(err)
		}
		if len(os.Args) > 2 && os.Args[2] == "--json" {
			printJSON(defs)
			return
		}
		for _, d := range defs {
			fmt.Printf("[Tier %d] %-32s (%s) — %s\n", d.Tier, d.ID, d.Category, d.Name)
		}

	case "verify-guardrails":
		runGuardrailSelfCheck(svc)

	default:
		printUsage()
		os.Exit(2)
	}
}

func runGuardrailSelfCheck(svc *cleaner.Service) {
	roots := svc.Roots()
	bl := svc.Guardrails().Blocklist()
	mustBlock := []string{
		filepath.Join(roots.Windows, "WinSxS"),
		filepath.Join(roots.Windows, "Installer"),
		filepath.Join(roots.Windows, "System32"),
		filepath.Join(roots.Windows, "Installer "),
		`\\?\` + filepath.Join(roots.Windows, "WinSxS"),
		filepath.Join(roots.LocalAppData, `Google\Chrome\User Data\Default\Login Data`),
		filepath.Join(roots.LocalAppData, `Google\Chrome\User Data\Default\Bookmarks`),
		roots.Documents,
		roots.SystemDrive,
	}
	failed := false
	for _, p := range mustBlock {
		if p == "" {
			continue
		}
		if err := bl.Check(p); err == nil {
			fmt.Fprintf(os.Stderr, "FAIL: protected path was NOT blocked: %s\n", p)
			failed = true
		} else {
			fmt.Printf("PASS blocked: %s (%v)\n", p, err)
		}
	}
	if failed {
		os.Exit(1)
	}
	fmt.Println("All guardrail self-checks passed.")
}

func printScanReport(rep cleaner.ScanReport) {
	fmt.Printf("SafeDiskCleaner Scan (%s) | Admin: %v | SystemDrive: %s\n\n", rep.Timestamp, rep.IsAdmin, rep.SystemDrive)
	fmt.Println("=== Fixed Drives ===")
	for _, d := range rep.Drives {
		tag := ""
		if d.IsSystemDrive {
			tag = " [OS]"
		}
		fmt.Printf("  %-4s%-5s Total: %6.2f GB | Free: %6.2f GB | Used: %5.1f%% | RecycleBin: %.2f GB (%d items)\n",
			d.Root, tag, d.TotalGB, d.FreeGB, d.UsedPct, d.RecycleBinGB, d.RecycleBinItems)
	}
	fmt.Printf("\n=== Cleanable Summary (Target: %.2f GB) ===\n", rep.TargetFreeGB)
	fmt.Printf("  Tier 1 (Safe Regenerable): %.2f GB\n", rep.Tier1TotalGB)
	fmt.Printf("  Tier 2 (Optional/App):     %.2f GB\n", rep.Tier2TotalGB)
	fmt.Printf("  Tier 3 (System/Admin):     %.2f GB\n", rep.Tier3TotalGB)
	if rep.HonestShortfallMessage != "" {
		fmt.Printf("\n[NOTE] %s\n", rep.HonestShortfallMessage)
	}
	fmt.Println("\n=== Rules Breakdown ===")
	for _, it := range rep.Items {
		if it.EstimatedSize == 0 && len(it.Notes) == 0 && !it.NativeAvail {
			continue
		}
		fmt.Printf("  [Tier %d] %-30s %6.2f GB  (%d files)  %s\n",
			it.Rule.Tier, it.Rule.ID, it.EstimatedGB, it.FileCount, it.Rule.Name)
		if it.Rule.Warning != "" {
			fmt.Printf("           Warning: %s\n", it.Rule.Warning)
		}
		for _, n := range it.Notes {
			fmt.Printf("           Note: %s\n", n)
		}
	}
}

func printCleanReport(rep cleaner.CleanReport) {
	mode := "CLEANUP"
	if rep.DryRun {
		mode = "DRY-RUN PREVIEW"
	}
	fmt.Printf("=== %s (%s) ===\n", mode, rep.Timestamp)
	fmt.Printf("System Drive (%s): Before %.2f GB free -> After %.2f GB free (Delta: %+.2f GB | Estimated: %.2f GB)\n\n",
		rep.SystemDrive, rep.BeforeFreeGB, rep.AfterFreeGB, rep.DriveDeltaGB, rep.EstimatedFreedGB)
	for _, r := range rep.Results {
		fmt.Printf("  [Tier %d] %-30s %-10s %6.2f GB  (%s)\n", r.Tier, r.RuleID, r.Status, r.FreedGB, r.Method)
		for _, lp := range r.LockingProcesses {
			fmt.Printf("           Locked by: %s (PID %d)\n", lp.AppName, lp.PID)
		}
		if r.Error != "" {
			fmt.Printf("           Error: %s\n", r.Error)
		}
		for _, n := range r.Notes {
			fmt.Printf("           Note: %s\n", n)
		}
	}
	if rep.LogFilePath != "" {
		fmt.Printf("\nAudit log written: %s\n", rep.LogFilePath)
	}
}

func printUsage() {
	fmt.Println(`SafeDiskCleaner CLI (MIT Freeware — Designed for Safety)

Commands:
  scan [--target-gb 15] [--json]
  clean [--tier 1] [--rules id1,id2] [--dry-run] [--yes] [--json]
  analyze [--min-mb 100] [--path D:\Projects] [--json]
  recycle-bin [--empty C:\] [--json]
  rules [--json]
  verify-guardrails`)
}

func printJSON(v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fatal(err)
	}
	fmt.Println(string(b))
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	os.Exit(1)
}

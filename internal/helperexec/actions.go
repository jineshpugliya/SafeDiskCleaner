package helperexec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/jineshpuglia/safediskcleaner/internal/ipc"
	"github.com/jineshpuglia/safediskcleaner/internal/safety"
	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
)

// ExecuteElevatedAction runs ONLY fixed, allowlisted system cleanup actions.
// Security invariant: It resolves all paths internally from Windows Known Folders
// and %SystemRoot%/%SystemDrive%, never accepting paths from IPC or CLI flags.
func ExecuteElevatedAction(req ipc.ActionRequest) ipc.ActionResponse {
	if !ipc.ValidAction(req.Action) {
		return ipc.ActionResponse{
			OK:           false,
			Action:       req.Action,
			ErrorDetails: fmt.Sprintf("disallowed elevated action enum: %q", req.Action),
		}
	}

	if !winapi.IsAdmin() && !req.DryRun {
		return ipc.ActionResponse{
			OK:           false,
			Action:       req.Action,
			ErrorDetails: "administrator elevation is required",
		}
	}

	roots := winapi.ResolveKnownRoots()
	guard := safety.NewGuardrails(roots)
	tracker := winapi.NewHardlinkTracker()

	switch req.Action {
	case ipc.ActionRunDISMComponentCleanup:
		if req.DryRun {
			return ipc.ActionResponse{
				OK:      true,
				Action:  req.Action,
				Message: "[DRY-RUN] Would run: Dism.exe /Online /Cleanup-Image /StartComponentCleanup",
			}
		}
		cmd := exec.Command("Dism.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return ipc.ActionResponse{
				OK:           false,
				Action:       req.Action,
				ExitCode:     cmd.ProcessState.ExitCode(),
				ErrorDetails: fmt.Sprintf("DISM failed: %v (%s)", err, strings.TrimSpace(string(out))),
			}
		}
		return ipc.ActionResponse{
			OK:      true,
			Action:  req.Action,
			Message: strings.TrimSpace(string(out)),
		}

	case ipc.ActionHibernateReduced:
		return runPowerCfg(req, roots, "/h", "/type", "reduced")

	case ipc.ActionHibernateOff:
		return runPowerCfg(req, roots, "-h", "off")

	case ipc.ActionCleanWUDownloads:
		target := filepath.Join(roots.Windows, `SoftwareDistribution\Download`)
		return cleanElevatedTargetWithService(req, guard, safety.RootWindows, target, false, "wuauserv", tracker)

	case ipc.ActionCleanDeliveryOpt:
		var targets []elevatedTarget
		if roots.Windows != "" {
			targets = append(targets, elevatedTarget{
				root: safety.RootWindows,
				path: filepath.Join(roots.Windows, `SoftwareDistribution\DeliveryOptimization`),
			})
		}
		if roots.ProgramData != "" {
			targets = append(targets, elevatedTarget{
				root: safety.RootProgramData,
				path: filepath.Join(roots.ProgramData, `Microsoft\Windows\DeliveryOptimization\Cache`),
			})
		}
		return cleanElevatedTargets(req, guard, targets, tracker)

	case ipc.ActionCleanWERAndDumps:
		var targets []elevatedTarget
		if roots.ProgramData != "" {
			targets = append(targets, elevatedTarget{
				root: safety.RootProgramData,
				path: filepath.Join(roots.ProgramData, `Microsoft\Windows\WER\ReportQueue`),
			})
		}
		if roots.Windows != "" {
			targets = append(targets,
				elevatedTarget{root: safety.RootWindows, path: filepath.Join(roots.Windows, "MEMORY.DMP"), deleteRoot: true},
				elevatedTarget{root: safety.RootWindows, path: filepath.Join(roots.Windows, "Minidump")},
			)
		}
		return cleanElevatedTargets(req, guard, targets, tracker)

	case ipc.ActionCleanWindowsOld:
		targets := []elevatedTarget{
			{root: safety.RootSystemDrive, path: filepath.Join(roots.SystemDrive, "Windows.old"), deleteRoot: true},
			{root: safety.RootSystemDrive, path: filepath.Join(roots.SystemDrive, "$WINDOWS.~BT"), deleteRoot: true},
		}
		return cleanElevatedTargets(req, guard, targets, tracker)

	case ipc.ActionCleanOEMSwSetup:
		targets := []elevatedTarget{
			{root: safety.RootSystemDrive, path: filepath.Join(roots.SystemDrive, "SWSetup"), deleteRoot: true},
		}
		return cleanElevatedTargets(req, guard, targets, tracker)

	case ipc.ActionCleanOEMDrivers:
		targets := []elevatedTarget{
			{root: safety.RootSystemDrive, path: filepath.Join(roots.SystemDrive, "DRIVERS"), deleteRoot: true},
		}
		return cleanElevatedTargets(req, guard, targets, tracker)

	case ipc.ActionCleanChromeUnpackers:
		var targets []elevatedTarget
		if roots.ProgramFiles != "" {
			if ents, err := os.ReadDir(winapi.ToExtendedPath(roots.ProgramFiles)); err == nil {
				for _, ent := range ents {
					if ent.IsDir() && strings.HasPrefix(ent.Name(), "chrome_Unpacker_BeginUnzipping") {
						targets = append(targets, elevatedTarget{
							root:       safety.RootProgramFiles,
							path:       filepath.Join(roots.ProgramFiles, ent.Name()),
							deleteRoot: true,
						})
					}
				}
			}
		}
		return cleanElevatedTargets(req, guard, targets, tracker)
	}

	return ipc.ActionResponse{OK: false, Action: req.Action, ErrorDetails: "unhandled action"}
}

type elevatedTarget struct {
	root       safety.ApprovedRootKind
	path       string
	deleteRoot bool
}

func runPowerCfg(req ipc.ActionRequest, roots winapi.KnownRoots, args ...string) ipc.ActionResponse {
	hibPath := filepath.Join(roots.SystemDrive, "hiberfil.sys")
	var est uint64
	if st, err := winapi.MeasureDirSafe(hibPath, 0, nil); err == nil {
		est = st.OnDiskBytes
		if req.Action == ipc.ActionHibernateReduced {
			est = est / 2
		}
	}
	if req.DryRun {
		return ipc.ActionResponse{
			OK:         true,
			Action:     req.Action,
			FreedBytes: est,
			Message:    "[DRY-RUN] Would run: powercfg " + strings.Join(args, " "),
		}
	}
	cmd := exec.Command("powercfg", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return ipc.ActionResponse{
			OK:           false,
			Action:       req.Action,
			ErrorDetails: fmt.Sprintf("powercfg failed: %v (%s)", err, strings.TrimSpace(string(out))),
		}
	}
	return ipc.ActionResponse{
		OK:         true,
		Action:     req.Action,
		FreedBytes: est,
		Message:    "Completed: powercfg " + strings.Join(args, " "),
	}
}

func cleanElevatedTargetWithService(req ipc.ActionRequest, guard *safety.Guardrails, root safety.ApprovedRootKind, target string, deleteRoot bool, svcName string, tracker *winapi.HardlinkTracker) ipc.ActionResponse {
	if req.DryRun {
		return cleanElevatedTargets(req, guard, []elevatedTarget{{root: root, path: target, deleteRoot: deleteRoot}}, tracker)
	}
	wasRunning := isServiceRunning(svcName)
	if wasRunning {
		_ = exec.Command("net", "stop", svcName).Run()
		defer func() {
			_ = exec.Command("net", "start", svcName).Run()
		}()
	}
	return cleanElevatedTargets(req, guard, []elevatedTarget{{root: root, path: target, deleteRoot: deleteRoot}}, tracker)
}

func cleanElevatedTargets(req ipc.ActionRequest, guard *safety.Guardrails, targets []elevatedTarget, tracker *winapi.HardlinkTracker) ipc.ActionResponse {
	var totalFreed uint64
	var msgs []string
	for _, t := range targets {
		if _, err := os.Stat(winapi.ToExtendedPath(t.path)); err != nil {
			continue
		}
		canon, err := guard.ValidateRuleTarget(t.root, t.path, false)
		if err != nil {
			msgs = append(msgs, "Blocked: "+err.Error())
			continue
		}
		if req.DryRun {
			st, merr := winapi.MeasureDirSafe(canon, 0, tracker)
			if merr == nil {
				totalFreed += st.OnDiskBytes
			}
			msgs = append(msgs, "[DRY-RUN] Verified target: "+canon)
			continue
		}
		stats, derr := winapi.DeleteTargetSafe(canon, winapi.DeleteOptions{
			DryRun:        false,
			DeleteRootDir: t.deleteRoot,
			GuardCheck: func(cand string, deletingItem bool) error {
				allowSelf := !deletingItem || t.deleteRoot
				return guard.ValidateDeletionCandidate(cand, canon, allowSelf)
			},
		})
		totalFreed += stats.DeletedBytes
		if derr != nil {
			msgs = append(msgs, derr.Error())
		} else {
			msgs = append(msgs, fmt.Sprintf("Cleaned %s (%d files)", canon, stats.DeletedFiles))
		}
	}
	return ipc.ActionResponse{
		OK:         true,
		Action:     req.Action,
		FreedBytes: totalFreed,
		Message:    strings.Join(msgs, "; "),
	}
}

func isServiceRunning(name string) bool {
	out, err := exec.Command("sc.exe", "query", name).CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "RUNNING")
}

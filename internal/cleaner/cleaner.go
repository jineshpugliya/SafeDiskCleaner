package cleaner

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jineshpuglia/safediskcleaner/internal/analyzer"
	"github.com/jineshpuglia/safediskcleaner/internal/ipc"
	"github.com/jineshpuglia/safediskcleaner/internal/rules"
	"github.com/jineshpuglia/safediskcleaner/internal/safety"
	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
)

// ScanReport is the full system scan output returned to CLI and GUI.
type ScanReport struct {
	Timestamp              string                 `json:"timestamp"`
	IsAdmin                bool                   `json:"isAdmin"`
	SystemDrive            string                 `json:"systemDrive"`
	TargetFreeGB           float64                `json:"targetFreeGB"`
	Drives                 []winapi.DriveInfo     `json:"drives"`
	Items                  []rules.DiscoveredItem `json:"items"`
	Tier1TotalGB           float64                `json:"tier1TotalGB"`
	Tier2TotalGB           float64                `json:"tier2TotalGB"`
	Tier3TotalGB           float64                `json:"tier3TotalGB"`
	GoalMetByTier1         bool                   `json:"goalMetByTier1"`
	HonestShortfallMessage string                 `json:"honestShortfallMessage,omitempty"`
}

// CleanRequest specifies which rules to run and whether to dry-run.
type CleanRequest struct {
	RuleIDs   []string `json:"ruleIds"`
	DryRun    bool     `json:"dryRun"`
	HelperExe string   `json:"helperExe,omitempty"`
	EmptyBins []string `json:"emptyBins,omitempty"`
}

// RuleCleanResult records the outcome of cleaning one rule.
type RuleCleanResult struct {
	RuleID           string                  `json:"ruleId"`
	Name             string                  `json:"name"`
	Tier             rules.Tier              `json:"tier"`
	DryRun           bool                    `json:"dryRun"`
	Status           string                  `json:"status"`
	Method           string                  `json:"method"`
	FreedBytes       uint64                  `json:"freedBytes"`
	FreedGB          float64                 `json:"freedGB"`
	DeletedFiles     uint64                  `json:"deletedFiles"`
	SkippedAgeFiles  uint64                  `json:"skippedAgeFiles"`
	SkippedCloud     uint64                  `json:"skippedCloud"`
	SkippedReparse   uint64                  `json:"skippedReparse"`
	LockedFiles      uint64                  `json:"lockedFiles"`
	LockingProcesses []winapi.LockingProcess `json:"lockingProcesses,omitempty"`
	GuardBlocked     uint64                  `json:"guardBlocked"`
	Notes            []string                `json:"notes,omitempty"`
	Error            string                  `json:"error,omitempty"`
}

// CleanReport summarizes the entire cleanup execution.
type CleanReport struct {
	Timestamp        string            `json:"timestamp"`
	DryRun           bool              `json:"dryRun"`
	SystemDrive      string            `json:"systemDrive"`
	BeforeFreeGB     float64           `json:"beforeFreeGB"`
	AfterFreeGB      float64           `json:"afterFreeGB"`
	DriveDeltaGB     float64           `json:"driveDeltaGB"`
	EstimatedFreedGB float64           `json:"estimatedFreedGB"`
	Results          []RuleCleanResult `json:"results"`
	LogFilePath      string            `json:"logFilePath,omitempty"`
}

// AuditLogSummary summarizes a saved cleanup/dry-run audit log.
type AuditLogSummary struct {
	FileName string  `json:"fileName"`
	Path     string  `json:"path"`
	Modified string  `json:"modified"`
	SizeKB   float64 `json:"sizeKB"`
}

// Service coordinates scanning, safe cleaning, space analysis, and audit logging.
type Service struct {
	roots        winapi.KnownRoots
	guard        *safety.Guardrails
	engine       *rules.Engine
	adminHandler func(ipc.ActionRequest) ipc.ActionResponse
}

// NewService constructs a Service using dynamically resolved Windows Known Folders.
func NewService(adminHandler func(ipc.ActionRequest) ipc.ActionResponse) (*Service, error) {
	roots := winapi.ResolveKnownRoots()
	guard := safety.NewGuardrails(roots)
	engine, err := rules.NewEngine(roots, guard)
	if err != nil {
		return nil, err
	}
	return &Service{
		roots:        roots,
		guard:        guard,
		engine:       engine,
		adminHandler: adminHandler,
	}, nil
}

// Roots returns the resolved KnownRoots.
func (s *Service) Roots() winapi.KnownRoots {
	return s.roots
}

// Guardrails returns the active Safety Guardrails instance.
func (s *Service) Guardrails() *safety.Guardrails {
	return s.guard
}

// Scan inspects drives and evaluates all Tier 1/2/3 rules safely.
func (s *Service) Scan(targetFreeGB float64) (ScanReport, error) {
	drives, err := winapi.ListFixedDrives(s.roots.SystemDrive)
	if err != nil {
		return ScanReport{}, err
	}
	items := s.engine.DiscoverAll()

	var t1, t2, t3 uint64
	var hibMax uint64
	for _, it := range items {
		switch it.Rule.Tier {
		case rules.Tier1SafeRegenerable:
			t1 += it.EstimatedSize
		case rules.Tier2OptionalApp:
			t2 += it.EstimatedSize
		case rules.Tier3AdminSystem:
			if it.Rule.ID == "hibernate-reduced" || it.Rule.ID == "hibernate-off" {
				if it.EstimatedSize > hibMax {
					hibMax = it.EstimatedSize
				}
				continue
			}
			t3 += it.EstimatedSize
		}
	}
	t3 += hibMax

	t1GB := toGB(t1)
	t2GB := toGB(t2)
	t3GB := toGB(t3)

	report := ScanReport{
		Timestamp:      time.Now().Format(time.RFC3339),
		IsAdmin:        winapi.IsAdmin(),
		SystemDrive:    s.roots.SystemDrive,
		TargetFreeGB:   targetFreeGB,
		Drives:         drives,
		Items:          items,
		Tier1TotalGB:   t1GB,
		Tier2TotalGB:   t2GB,
		Tier3TotalGB:   t3GB,
		GoalMetByTier1: targetFreeGB <= 0 || t1GB >= targetFreeGB,
	}

	if targetFreeGB > 0 && t1GB < targetFreeGB {
		report.HonestShortfallMessage = fmt.Sprintf(
			"Tier 1 safe regenerable caches can reclaim ~%.2f GB, which is below your %.2f GB goal. "+
				"We will NOT automatically select riskier items to hit that number. "+
				"Please review Tier 2 (optional app caches), Tier 3 (Windows Update/DISM/Windows.old), or open the read-only 'What's Using My Space' view.",
			t1GB, targetFreeGB,
		)
	}
	return report, nil
}

// AnalyzeSpace runs the read-only space analyzer.
func (s *Service) AnalyzeSpace(minLargeFileMB uint64, extraRoots ...string) analyzer.SpaceReport {
	return analyzer.AnalyzeSpace(s.roots, minLargeFileMB, extraRoots...)
}

// Clean executes selected cleanup rules (or dry-run simulation) safely.
// Tier 3 elevated actions run locally without UAC during DryRun, and batch into
// ONE UAC prompt when executing as a standard user.
func (s *Service) Clean(req CleanRequest) (CleanReport, error) {
	selected := make(map[string]bool, len(req.RuleIDs))
	for _, id := range req.RuleIDs {
		selected[id] = true
	}

	beforeFree := s.systemDriveFreeGB()
	items := s.engine.DiscoverFiltered(selected)

	report := CleanReport{
		Timestamp:    time.Now().Format(time.RFC3339),
		DryRun:       req.DryRun,
		SystemDrive:  s.roots.SystemDrive,
		BeforeFreeGB: beforeFree,
	}

	var totalEstBytes uint64
	var adminItems []rules.DiscoveredItem

	for _, it := range items {
		if !selected[it.Rule.ID] {
			continue
		}
		if it.Rule.Mode == rules.ModeAdminAction {
			adminItems = append(adminItems, it)
			continue
		}
		res := s.cleanItem(it, req.DryRun)
		totalEstBytes += res.FreedBytes
		report.Results = append(report.Results, res)
	}

	// Handle Tier 3 elevated items (DryRun without UAC; live batch in ONE UAC prompt)
	if len(adminItems) > 0 {
		adminResults := s.cleanAdminBatch(adminItems, req.DryRun, req.HelperExe)
		for _, res := range adminResults {
			totalEstBytes += res.FreedBytes
			report.Results = append(report.Results, res)
		}
	}

	for _, drv := range req.EmptyBins {
		if req.DryRun {
			report.Results = append(report.Results, RuleCleanResult{
				RuleID: "recycle-bin-" + drv,
				Name:   "Empty Recycle Bin (" + drv + ")",
				Tier:   rules.Tier2OptionalApp,
				DryRun: true,
				Status: "dry-run",
				Method: "SHEmptyRecycleBinW",
			})
			continue
		}
		rbBytes, rbItems, _ := winapi.QueryRecycleBin(drv)
		err := winapi.EmptyRecycleBin(drv)
		res := RuleCleanResult{
			RuleID:       "recycle-bin-" + drv,
			Name:         "Empty Recycle Bin (" + drv + ")",
			Tier:         rules.Tier2OptionalApp,
			DryRun:       false,
			Method:       "SHEmptyRecycleBinW",
			DeletedFiles: rbItems,
		}
		if err != nil {
			res.Status = "error"
			res.Error = err.Error()
		} else {
			res.Status = "cleaned"
			res.FreedBytes = rbBytes
			res.FreedGB = toGB(rbBytes)
			totalEstBytes += rbBytes
		}
		report.Results = append(report.Results, res)
	}

	afterFree := s.systemDriveFreeGB()
	report.AfterFreeGB = afterFree
	report.DriveDeltaGB = round2(afterFree - beforeFree)
	report.EstimatedFreedGB = toGB(totalEstBytes)

	if logPath, lerr := s.writeAuditLog(report); lerr == nil {
		report.LogFilePath = logPath
	}

	return report, nil
}

func (s *Service) cleanAdminBatch(items []rules.DiscoveredItem, dryRun bool, helperExe string) []RuleCleanResult {
	results := make([]RuleCleanResult, 0, len(items))
	reqs := make([]ipc.ActionRequest, len(items))
	for i, it := range items {
		reqs[i] = ipc.ActionRequest{
			Action: it.Rule.AdminAction,
			DryRun: dryRun,
		}
	}

	// DryRun or already elevated: execute locally via strict ActionID dispatcher without UAC!
	if (dryRun || winapi.IsAdmin()) && s.adminHandler != nil {
		for i, it := range items {
			resp := s.adminHandler(reqs[i])
			results = append(results, adminRespToResult(it, dryRun, resp, nil))
		}
		return results
	}

	// Batch all selected Tier 3 actions into ONE single UAC elevation session.
	batchResp, err := invokeElevatedHelperBatch(helperExe, reqs)
	if err != nil {
		for _, it := range items {
			results = append(results, adminRespToResult(it, dryRun, ipc.ActionResponse{}, err))
		}
		return results
	}

	for i, it := range items {
		var resp ipc.ActionResponse
		if i < len(batchResp.Responses) {
			resp = batchResp.Responses[i]
		} else {
			resp = ipc.ActionResponse{OK: false, ErrorDetails: "missing response from elevated helper"}
		}
		results = append(results, adminRespToResult(it, dryRun, resp, nil))
	}
	return results
}

func adminRespToResult(it rules.DiscoveredItem, dryRun bool, resp ipc.ActionResponse, callErr error) RuleCleanResult {
	res := RuleCleanResult{
		RuleID: it.Rule.ID,
		Name:   it.Rule.Name,
		Tier:   it.Rule.Tier,
		DryRun: dryRun,
		Method: "elevated-action:" + string(it.Rule.AdminAction),
	}
	if callErr != nil {
		res.Status = "error"
		res.Error = callErr.Error()
		return res
	}
	if !resp.OK {
		res.Status = "error"
		res.Error = resp.ErrorDetails
		if resp.Message != "" {
			res.Notes = append(res.Notes, resp.Message)
		}
		return res
	}
	if dryRun {
		res.Status = "dry-run"
	} else {
		res.Status = "cleaned"
	}
	res.FreedBytes = resp.FreedBytes
	res.FreedGB = toGB(resp.FreedBytes)
	if resp.Message != "" {
		res.Notes = append(res.Notes, resp.Message)
	}
	return res
}

func (s *Service) cleanItem(it rules.DiscoveredItem, dryRun bool) RuleCleanResult {
	res := RuleCleanResult{
		RuleID: it.Rule.ID,
		Name:   it.Rule.Name,
		Tier:   it.Rule.Tier,
		DryRun: dryRun,
	}

	// Native CLI tool cleanup preferred when available
	if len(it.Rule.NativeCommand) > 0 && it.NativeAvail {
		res.Method = "native-cli: " + strings.Join(it.Rule.NativeCommand, " ")
		if dryRun {
			res.Status = "dry-run"
			res.FreedBytes = it.EstimatedSize
			res.FreedGB = it.EstimatedGB
			res.Notes = append(res.Notes, "Would execute native tool: "+strings.Join(it.Rule.NativeCommand, " "))
			return res
		}
		cmd := exec.Command(it.Rule.NativeCommand[0], it.Rule.NativeCommand[1:]...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			res.Status = "error"
			res.Error = fmt.Sprintf("%v (%s)", err, strings.TrimSpace(string(out)))
			return res
		}
		res.Status = "cleaned"
		res.FreedBytes = it.EstimatedSize
		res.FreedGB = it.EstimatedGB
		if msg := strings.TrimSpace(string(out)); msg != "" {
			res.Notes = append(res.Notes, msg)
		}
		return res
	}

	if it.Rule.Mode == rules.ModeNativeCLIOnly {
		res.Method = "native-cli-only"
		res.Status = "skipped"
		res.Notes = append(res.Notes, it.Rule.NativeBinary+" not available; skipped to avoid breaking hardlinks/stores.")
		return res
	}

	res.Method = "allowlist-safe-delete"
	if len(it.Targets) == 0 {
		res.Status = "nothing-found"
		return res
	}

	var lockedSamples []string
	minAge := time.Duration(it.Rule.MinAgeHours) * time.Hour

	for _, t := range it.Targets {
		// Re-validate rule target before any deletion
		canonTarget, gerr := s.guard.ValidateRuleTarget(it.Rule.Root, t.Path, it.Rule.AllowEqualRoot)
		effectiveRoot := it.Rule.Root
		if gerr != nil {
			if it.Rule.Mode == rules.ModeChromiumProfiles && winapi.IsUnderRoot(t.Path, s.roots.RoamingAppData) {
				effectiveRoot = safety.RootRoamingAppData
				canonTarget, gerr = s.guard.ValidateRuleTarget(effectiveRoot, t.Path, false)
			}
			if it.Rule.Mode == rules.ModeClassicTeams && winapi.IsUnderRoot(t.Path, s.roots.RoamingAppData) {
				effectiveRoot = safety.RootRoamingAppData
				canonTarget, gerr = s.guard.ValidateRuleTarget(effectiveRoot, t.Path, false)
			}
		}
		if gerr != nil {
			res.GuardBlocked++
			res.Notes = append(res.Notes, "Guardrail blocked: "+gerr.Error())
			continue
		}

		stats, err := winapi.DeleteTargetSafe(canonTarget, winapi.DeleteOptions{
			DryRun:        dryRun,
			MinAge:        minAge,
			AllowReadOnly: t.AllowReadOnly,
			DeleteRootDir: t.DeleteRootDir,
			GuardCheck: func(cand string, deletingItem bool) error {
				allowSelf := !deletingItem || t.DeleteRootDir || it.Rule.AllowEqualRoot
				return s.guard.ValidateWalkStepFast(cand, canonTarget, allowSelf, deletingItem, effectiveRoot)
			},
		})
		res.FreedBytes += stats.DeletedBytes
		res.DeletedFiles += stats.DeletedFiles
		res.SkippedAgeFiles += stats.SkippedAgeFiles
		res.SkippedCloud += stats.SkippedCloudFiles
		res.SkippedReparse += stats.SkippedReparse
		res.LockedFiles += stats.LockedFiles
		res.GuardBlocked += stats.GuardBlocked
		if len(stats.LockedSamplePaths) > 0 && len(lockedSamples) < 25 {
			lockedSamples = append(lockedSamples, stats.LockedSamplePaths...)
		}
		if err != nil {
			res.Notes = append(res.Notes, err.Error())
		}
	}

	if len(lockedSamples) > 0 {
		if procs, rerr := winapi.FindLockingProcesses(lockedSamples); rerr == nil && len(procs) > 0 {
			res.LockingProcesses = procs
		}
	}

	res.FreedGB = toGB(res.FreedBytes)
	if dryRun {
		res.Status = "dry-run"
	} else if res.LockedFiles > 0 && res.DeletedFiles == 0 {
		res.Status = "locked"
	} else {
		res.Status = "cleaned"
	}
	return res
}

func invokeElevatedHelperBatch(helperExe string, reqs []ipc.ActionRequest) (ipc.BatchResponse, error) {
	if helperExe == "" {
		self, err := os.Executable()
		if err != nil {
			return ipc.BatchResponse{}, err
		}
		helperExe = filepath.Join(filepath.Dir(self), "SafeDiskCleaner-helper.exe")
	}
	if _, err := os.Stat(helperExe); err != nil {
		return ipc.BatchResponse{}, fmt.Errorf("elevated helper executable not found at %s", helperExe)
	}

	sid, err := winapi.CurrentUserSIDString()
	if err != nil {
		return ipc.BatchResponse{}, err
	}
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	nonce := hex.EncodeToString(rnd[:])
	pipeName := ipc.PipeNameForSession(nonce)

	args := fmt.Sprintf(`--pipe "%s" --sid "%s" --batch`, pipeName, sid)
	if err := winapi.LaunchElevated(helperExe, args, false); err != nil {
		return ipc.BatchResponse{}, fmt.Errorf("UAC elevation cancelled or failed: %w", err)
	}

	return ipc.CallHelperBatch(pipeName, reqs, 45*time.Second)
}

func (s *Service) systemDriveFreeGB() float64 {
	drives, err := winapi.ListFixedDrives(s.roots.SystemDrive)
	if err != nil {
		return 0
	}
	for _, d := range drives {
		if d.IsSystemDrive {
			return d.FreeGB
		}
	}
	return 0
}

// ListAuditLogs returns recent cleanup/dry-run audit log files in newest-first order.
func (s *Service) ListAuditLogs() ([]AuditLogSummary, error) {
	if s.roots.LocalAppData == "" {
		return nil, nil
	}
	logDir := filepath.Join(s.roots.LocalAppData, "SafeDiskCleaner", "logs")
	entries, err := os.ReadDir(logDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []AuditLogSummary
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		info, _ := ent.Info()
		mod := ""
		kb := 0.0
		if info != nil {
			mod = info.ModTime().Format("2006-01-02 15:04:05")
			kb = round2(float64(info.Size()) / 1024.0)
		}
		out = append(out, AuditLogSummary{
			FileName: ent.Name(),
			Path:     filepath.Join(logDir, ent.Name()),
			Modified: mod,
			SizeKB:   kb,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].FileName > out[j].FileName
	})
	if len(out) > 20 {
		out = out[:20]
	}
	return out, nil
}

func (s *Service) writeAuditLog(report CleanReport) (string, error) {
	if s.roots.LocalAppData == "" {
		return "", fmt.Errorf("LocalAppData unknown")
	}
	logDir := filepath.Join(s.roots.LocalAppData, "SafeDiskCleaner", "logs")
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return "", err
	}
	name := fmt.Sprintf("cleanup-%s.json", time.Now().Format("20060102-150405"))
	path := filepath.Join(logDir, name)
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, b, 0644); err != nil {
		return "", err
	}
	return path, nil
}

func toGB(bytes uint64) float64 {
	return round2(float64(bytes) / (1024 * 1024 * 1024))
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100.0
}

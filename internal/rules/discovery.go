package rules

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/jineshpuglia/safediskcleaner/internal/ipc"
	"github.com/jineshpuglia/safediskcleaner/internal/safety"
	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
	rootrules "github.com/jineshpuglia/safediskcleaner/rules"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// LoadManifest parses the embedded rules manifest.
func LoadManifest() ([]RuleDef, error) {
	var defs []RuleDef
	if err := json.Unmarshal(rootrules.DefaultRulesJSON, &defs); err != nil {
		return nil, err
	}
	return defs, nil
}

// Engine discovers cleanable targets and validates every single path against Guardrails.
type Engine struct {
	roots winapi.KnownRoots
	guard *safety.Guardrails
	defs  []RuleDef
}

// NewEngine creates a rule discovery engine with embedded rules and safety guardrails.
func NewEngine(roots winapi.KnownRoots, guard *safety.Guardrails) (*Engine, error) {
	defs, err := LoadManifest()
	if err != nil {
		return nil, err
	}
	return &Engine{
		roots: roots,
		guard: guard,
		defs:  defs,
	}, nil
}

// Rules returns the loaded declarative rule definitions.
func (e *Engine) Rules() []RuleDef {
	return e.defs
}

// Guardrails returns the engine's safety validator.
func (e *Engine) Guardrails() *safety.Guardrails {
	return e.guard
}

// DiscoverAll resolves and measures every rule safely.
func (e *Engine) DiscoverAll() []DiscoveredItem {
	return e.DiscoverFiltered(nil)
}

// DiscoverFiltered resolves and measures only rules whose ID is in selected (or all if nil).
func (e *Engine) DiscoverFiltered(selected map[string]bool) []DiscoveredItem {
	runningExes := listRunningProcessPaths()
	tracker := winapi.NewHardlinkTracker()
	items := make([]DiscoveredItem, 0, len(e.defs))

	for _, def := range e.defs {
		if selected != nil && !selected[def.ID] {
			continue
		}
		item := e.discoverRule(def, runningExes, tracker)
		items = append(items, item)
	}
	return items
}

// DiscoverRuleByID resolves and measures a single rule by ID.
func (e *Engine) DiscoverRuleByID(id string) (DiscoveredItem, bool) {
	runningExes := listRunningProcessPaths()
	tracker := winapi.NewHardlinkTracker()
	for _, def := range e.defs {
		if def.ID == id {
			return e.discoverRule(def, runningExes, tracker), true
		}
	}
	return DiscoveredItem{}, false
}

func (e *Engine) discoverRule(def RuleDef, runningExes map[string]bool, tracker *winapi.HardlinkTracker) DiscoveredItem {
	item := DiscoveredItem{Rule: def}
	if def.NativeBinary != "" {
		if _, err := exec.LookPath(def.NativeBinary); err == nil {
			item.NativeAvail = true
		}
	}

	switch def.Mode {
	case ModeStaticSubpaths:
		rootPath, err := e.guard.ResolveRoot(def.Root)
		if err == nil {
			for _, sub := range def.Subpaths {
				cand := rootPath
				if sub != "" && sub != "." {
					cand = filepath.Join(rootPath, sub)
				}
				e.addValidatedTarget(&item, def, cand, "")
			}
		}

	case ModeChromiumProfiles:
		e.discoverChromium(&item, def)

	case ModeFirefoxProfiles:
		e.discoverFirefox(&item, def)

	case ModeVSCodeForks:
		e.discoverVSCodeForks(&item, def)

	case ModeJetBrainsCaches:
		e.discoverJetBrains(&item, def)

	case ModeSquirrelOldApps:
		e.discoverSquirrelOldApps(&item, def, runningExes)

	case ModeClassicTeams:
		e.discoverClassicTeams(&item, def)

	case ModeNativeCLIOnly:
		if item.NativeAvail {
			item.Notes = append(item.Notes, "Uses native command: "+strings.Join(def.NativeCommand, " "))
		} else {
			item.Notes = append(item.Notes, def.NativeBinary+" CLI not detected on PATH")
		}

	case ModeAdminAction:
		e.estimateAdminAction(&item, def, tracker)
	}

	// Measure discovered targets safely once (using GetCompressedFileSize + hardlink dedup + GuardCheck)
	minAge := time.Duration(def.MinAgeHours) * time.Hour
	for _, t := range item.Targets {
		var guardFn func(string, bool) error
		if def.Mode != ModeAdminAction {
			canonTarget := t.Path
			allowRoot := t.DeleteRootDir || def.AllowEqualRoot
			rootKind := def.Root
			if def.Mode == ModeChromiumProfiles && winapi.IsUnderRoot(canonTarget, e.roots.RoamingAppData) {
				rootKind = safety.RootRoamingAppData
			}
			if def.Mode == ModeClassicTeams && winapi.IsUnderRoot(canonTarget, e.roots.RoamingAppData) {
				rootKind = safety.RootRoamingAppData
			}
			guardFn = func(cand string, deletingItem bool) error {
				allowSelf := !deletingItem || allowRoot
				return e.guard.ValidateWalkStepFast(cand, canonTarget, allowSelf, deletingItem, rootKind)
			}
		}
		st, err := winapi.MeasureDirGuarded(t.Path, minAge, tracker, guardFn)
		if err != nil {
			continue
		}
		item.EstimatedSize += st.OnDiskBytes
		item.FileCount += st.FileCount
		item.SkippedCloud += st.SkippedCloudFiles
		item.SkippedLinks += st.SkippedReparseDirs
		item.HardlinksDedup += st.SkippedHardlinks
	}
	if def.AdminAction == ipc.ActionHibernateReduced && item.EstimatedSize > 0 {
		item.EstimatedSize = item.EstimatedSize / 2
		item.Notes = append(item.Notes, "Estimated savings (~50% of current hiberfil.sys size).")
	}
	item.EstimatedGB = float64(int64(float64(item.EstimatedSize)/(1024*1024*1024)*100+0.5)) / 100.0
	return item
}

func (e *Engine) addValidatedTarget(item *DiscoveredItem, def RuleDef, cand, note string) {
	if _, err := os.Stat(winapi.ToExtendedPath(cand)); err != nil {
		return
	}
	canon, err := e.guard.ValidateRuleTarget(def.Root, cand, def.AllowEqualRoot)
	if err != nil {
		item.Notes = append(item.Notes, "Blocked by guardrail: "+err.Error())
		return
	}
	item.Targets = append(item.Targets, ResolvedTarget{
		Path:          canon,
		DeleteRootDir: def.DeleteRootDir,
		AllowReadOnly: def.AllowReadOnly,
		MinAgeHours:   def.MinAgeHours,
		Note:          note,
	})
}

func (e *Engine) discoverChromium(item *DiscoveredItem, def RuleDef) {
	if e.roots.LocalAppData != "" {
		userDataDirs := []string{
			filepath.Join(e.roots.LocalAppData, `Google\Chrome\User Data`),
			filepath.Join(e.roots.LocalAppData, `Microsoft\Edge\User Data`),
			filepath.Join(e.roots.LocalAppData, `BraveSoftware\Brave-Browser\User Data`),
			filepath.Join(e.roots.LocalAppData, `Vivaldi\User Data`),
		}
		for _, ud := range userDataDirs {
			entries, err := os.ReadDir(winapi.ToExtendedPath(ud))
			if err != nil {
				continue
			}
			for _, ent := range entries {
				if !ent.IsDir() {
					continue
				}
				name := ent.Name()
				if name == "Default" || strings.HasPrefix(name, "Profile ") || name == "System Profile" || name == "Guest Profile" {
					profDir := filepath.Join(ud, name)
					for _, sub := range def.ProfileSubdirs {
						e.addValidatedTarget(item, def, filepath.Join(profDir, sub), "")
					}
				}
			}
		}
	}

	// Opera stores profile data under Roaming AppData
	if e.roots.RoamingAppData != "" {
		operaRoot := filepath.Join(e.roots.RoamingAppData, `Opera Software`)
		if entries, err := os.ReadDir(winapi.ToExtendedPath(operaRoot)); err == nil {
			for _, ent := range entries {
				if !ent.IsDir() {
					continue
				}
				for _, sub := range def.ProfileSubdirs {
					cand := filepath.Join(operaRoot, ent.Name(), sub)
					if _, err := os.Stat(winapi.ToExtendedPath(cand)); err == nil {
						if canon, gerr := e.guard.ValidateRuleTarget(safety.RootRoamingAppData, cand, false); gerr == nil {
							item.Targets = append(item.Targets, ResolvedTarget{
								Path:          canon,
								DeleteRootDir: def.DeleteRootDir,
							})
						}
					}
				}
			}
		}
	}
}

func (e *Engine) discoverFirefox(item *DiscoveredItem, def RuleDef) {
	if e.roots.LocalAppData == "" {
		return
	}
	profsDir := filepath.Join(e.roots.LocalAppData, `Mozilla\Firefox\Profiles`)
	entries, err := os.ReadDir(winapi.ToExtendedPath(profsDir))
	if err != nil {
		return
	}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		for _, sub := range def.ProfileSubdirs {
			e.addValidatedTarget(item, def, filepath.Join(profsDir, ent.Name(), sub), "")
		}
	}
}

func (e *Engine) discoverVSCodeForks(item *DiscoveredItem, def RuleDef) {
	if e.roots.RoamingAppData == "" {
		return
	}
	forks := []string{"Code", "Cursor", "Windsurf", "VSCodium", "Antigravity IDE", "Antigravity"}
	for _, f := range forks {
		base := filepath.Join(e.roots.RoamingAppData, f)
		if _, err := os.Stat(winapi.ToExtendedPath(base)); err != nil {
			continue
		}
		for _, sub := range def.ProfileSubdirs {
			e.addValidatedTarget(item, def, filepath.Join(base, sub), f)
		}
	}
}

func (e *Engine) discoverJetBrains(item *DiscoveredItem, def RuleDef) {
	if e.roots.LocalAppData == "" {
		return
	}
	jbRoot := filepath.Join(e.roots.LocalAppData, "JetBrains")
	entries, err := os.ReadDir(winapi.ToExtendedPath(jbRoot))
	if err != nil {
		return
	}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		for _, sub := range []string{"caches", "tmp"} {
			e.addValidatedTarget(item, def, filepath.Join(jbRoot, ent.Name(), sub), ent.Name())
		}
	}
}

func (e *Engine) discoverSquirrelOldApps(item *DiscoveredItem, def RuleDef, runningExes map[string]bool) {
	if e.roots.LocalAppData == "" {
		return
	}
	candidates := []string{"GitHubDesktop", "Postman", "Discord", "Slack"}
	for _, app := range candidates {
		appRoot := filepath.Join(e.roots.LocalAppData, app)
		entries, err := os.ReadDir(winapi.ToExtendedPath(appRoot))
		if err != nil {
			continue
		}

		type appVer struct {
			name    string
			path    string
			ver     []int
			modTime time.Time
			hasDead bool
			running bool
		}
		var vers []appVer
		for _, ent := range entries {
			if !ent.IsDir() || !strings.HasPrefix(ent.Name(), "app-") {
				continue
			}
			full := filepath.Join(appRoot, ent.Name())
			info, _ := ent.Info()
			mod := time.Time{}
			if info != nil {
				mod = info.ModTime()
			}
			_, deadErr := os.Stat(winapi.ToExtendedPath(filepath.Join(full, ".dead")))
			isRun := false
			keyPrefix, _ := winapi.CanonicalKey(full)
			for exePath := range runningExes {
				if strings.HasPrefix(exePath, keyPrefix+`\`) {
					isRun = true
					break
				}
			}
			vers = append(vers, appVer{
				name:    ent.Name(),
				path:    full,
				ver:     parseSemVer(strings.TrimPrefix(ent.Name(), "app-")),
				modTime: mod,
				hasDead: deadErr == nil,
				running: isRun,
			})
		}

		if len(vers) > 1 {
			sort.Slice(vers, func(i, j int) bool {
				cmp := compareSemVer(vers[i].ver, vers[j].ver)
				if cmp != 0 {
					return cmp > 0
				}
				return vers[i].modTime.After(vers[j].modTime)
			})

			// Keep index 0 (newest) AND any running version AND the newest non-.dead version
			protected := map[string]bool{vers[0].path: true}
			for _, v := range vers {
				if v.running {
					protected[v.path] = true
				}
			}
			for _, v := range vers {
				if !v.hasDead {
					protected[v.path] = true
					break
				}
			}

			for _, v := range vers {
				if protected[v.path] {
					item.Notes = append(item.Notes, "Protected active/newest "+app+"\\"+v.name)
					continue
				}
				e.addValidatedTarget(item, def, v.path, "Old Squirrel version: "+app+"\\"+v.name)
			}
		}

		// Clean leftover .nupkg files in packages\ (never delete RELEASES)
		pkgDir := filepath.Join(appRoot, "packages")
		if pkgs, perr := os.ReadDir(winapi.ToExtendedPath(pkgDir)); perr == nil {
			for _, p := range pkgs {
				if !p.IsDir() && strings.HasSuffix(strings.ToLower(p.Name()), ".nupkg") {
					e.addValidatedTarget(item, def, filepath.Join(pkgDir, p.Name()), "Leftover Squirrel package")
				}
			}
		}
	}
}

func (e *Engine) discoverClassicTeams(item *DiscoveredItem, def RuleDef) {
	installed := isClassicTeamsInstalled(e.roots.LocalAppData)
	if installed {
		item.Notes = append(item.Notes, "Classic Teams installation detected; only cache subfolders should be cleared unless retiring it.")
		if e.roots.RoamingAppData != "" {
			for _, sub := range []string{`Microsoft\Teams\Cache`, `Microsoft\Teams\Code Cache`, `Microsoft\Teams\Service Worker`} {
				cand := filepath.Join(e.roots.RoamingAppData, sub)
				if _, err := os.Stat(winapi.ToExtendedPath(cand)); err == nil {
					if canon, gerr := e.guard.ValidateRuleTarget(safety.RootRoamingAppData, cand, false); gerr == nil {
						item.Targets = append(item.Targets, ResolvedTarget{Path: canon, DeleteRootDir: false})
					}
				}
			}
		}
		return
	}

	item.Notes = append(item.Notes, "Classic Teams appears retired/uninstalled; leftover folders can be removed cleanly.")
	if e.roots.LocalAppData != "" {
		e.addValidatedTarget(item, def, filepath.Join(e.roots.LocalAppData, `Microsoft\Teams`), "Retired Classic Teams Local")
	}
	if e.roots.RoamingAppData != "" {
		cand := filepath.Join(e.roots.RoamingAppData, `Microsoft\Teams`)
		if _, err := os.Stat(winapi.ToExtendedPath(cand)); err == nil {
			if canon, gerr := e.guard.ValidateRuleTarget(safety.RootRoamingAppData, cand, false); gerr == nil {
				item.Targets = append(item.Targets, ResolvedTarget{
					Path:          canon,
					DeleteRootDir: true,
					Note:          "Retired Classic Teams Roaming",
				})
			}
		}
	}
}

func (e *Engine) estimateAdminAction(item *DiscoveredItem, def RuleDef, tracker *winapi.HardlinkTracker) {
	var paths []string
	switch def.AdminAction {
	case ipc.ActionHibernateReduced, ipc.ActionHibernateOff:
		if e.roots.SystemDrive != "" {
			paths = append(paths, filepath.Join(e.roots.SystemDrive, "hiberfil.sys"))
		}
	case ipc.ActionCleanWindowsOld:
		if e.roots.SystemDrive != "" {
			paths = append(paths,
				filepath.Join(e.roots.SystemDrive, "Windows.old"),
				filepath.Join(e.roots.SystemDrive, "$WINDOWS.~BT"),
			)
		}
	case ipc.ActionCleanWUDownloads:
		if e.roots.Windows != "" {
			paths = append(paths, filepath.Join(e.roots.Windows, `SoftwareDistribution\Download`))
		}
	case ipc.ActionCleanDeliveryOpt:
		if e.roots.Windows != "" {
			paths = append(paths, filepath.Join(e.roots.Windows, `SoftwareDistribution\DeliveryOptimization`))
		}
		if e.roots.ProgramData != "" {
			paths = append(paths, filepath.Join(e.roots.ProgramData, `Microsoft\Windows\DeliveryOptimization\Cache`))
		}
	case ipc.ActionCleanWERAndDumps:
		if e.roots.ProgramData != "" {
			paths = append(paths, filepath.Join(e.roots.ProgramData, `Microsoft\Windows\WER\ReportQueue`))
		}
		if e.roots.Windows != "" {
			paths = append(paths,
				filepath.Join(e.roots.Windows, "MEMORY.DMP"),
				filepath.Join(e.roots.Windows, "Minidump"),
			)
		}
	case ipc.ActionCleanOEMSwSetup:
		if e.roots.SystemDrive != "" {
			paths = append(paths, filepath.Join(e.roots.SystemDrive, "SWSetup"))
		}
	case ipc.ActionCleanOEMDrivers:
		if e.roots.SystemDrive != "" {
			paths = append(paths, filepath.Join(e.roots.SystemDrive, "DRIVERS"))
		}
	case ipc.ActionCleanChromeUnpackers:
		if e.roots.ProgramFiles != "" {
			if ents, err := os.ReadDir(winapi.ToExtendedPath(e.roots.ProgramFiles)); err == nil {
				for _, ent := range ents {
					if ent.IsDir() && strings.HasPrefix(ent.Name(), "chrome_Unpacker_BeginUnzipping") {
						paths = append(paths, filepath.Join(e.roots.ProgramFiles, ent.Name()))
					}
				}
			}
		}
	case ipc.ActionRunDISMComponentCleanup:
		if e.roots.Windows != "" {
			item.Notes = append(item.Notes, "DISM reclaims superseded backups inside WinSxS safely (size varies, typically 1–5 GB).")
		}
		return
	}

	for _, p := range paths {
		if _, err := os.Stat(winapi.ToExtendedPath(p)); err != nil {
			continue
		}
		item.Targets = append(item.Targets, ResolvedTarget{Path: p, Note: "Elevated read-only preview"})
	}
}

func isClassicTeamsInstalled(localAppData string) bool {
	if localAppData != "" {
		if _, err := os.Stat(filepath.Join(localAppData, `Microsoft\Teams\current\Teams.exe`)); err == nil {
			return true
		}
	}
	// If Teams.exe does not exist on disk, check whether Uninstall entry still points to an existing executable
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Uninstall\Teams`, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		if loc, _, lerr := k.GetStringValue("InstallLocation"); lerr == nil && loc != "" {
			if _, serr := os.Stat(filepath.Join(loc, `current\Teams.exe`)); serr == nil {
				return true
			}
		}
	}
	return false
}

func parseSemVer(s string) []int {
	parts := strings.Split(s, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			n = 0
		}
		out = append(out, n)
	}
	return out
}

func compareSemVer(a, b []int) int {
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av > bv {
			return 1
		}
		if av < bv {
			return -1
		}
	}
	return 0
}

func listRunningProcessPaths() map[string]bool {
	out := make(map[string]bool)
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return out
	}
	for {
		pid := pe.ProcessID
		if pid > 4 {
			if h, oerr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid); oerr == nil {
				buf := make([]uint16, 1024)
				sz := uint32(len(buf))
				if qerr := windows.QueryFullProcessImageName(h, 0, &buf[0], &sz); qerr == nil {
					p := windows.UTF16ToString(buf[:sz])
					if k, kerr := winapi.CanonicalKey(p); kerr == nil {
						out[k] = true
					}
				}
				_ = windows.CloseHandle(h)
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return out
}

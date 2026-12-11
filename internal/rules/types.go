package rules

import (
	"github.com/jineshpuglia/safediskcleaner/internal/ipc"
	"github.com/jineshpuglia/safediskcleaner/internal/safety"
)

// Tier represents the safety & privilege tier of a cleanup rule.
type Tier int

const (
	Tier1SafeRegenerable Tier = 1
	Tier2OptionalApp     Tier = 2
	Tier3AdminSystem     Tier = 3
)

// DiscoveryMode specifies how targets are resolved for a rule.
type DiscoveryMode string

const (
	ModeStaticSubpaths   DiscoveryMode = "static"
	ModeChromiumProfiles DiscoveryMode = "chromium_profiles"
	ModeFirefoxProfiles  DiscoveryMode = "firefox_profiles"
	ModeVSCodeForks      DiscoveryMode = "vscode_forks"
	ModeJetBrainsCaches  DiscoveryMode = "jetbrains_caches"
	ModeSquirrelOldApps  DiscoveryMode = "squirrel_old_apps"
	ModeClassicTeams     DiscoveryMode = "classic_teams"
	ModeNativeCLIOnly    DiscoveryMode = "native_cli_only"
	ModePatternRoot      DiscoveryMode = "pattern_root"
	ModeAdminAction      DiscoveryMode = "admin_action"
)

// RuleDef defines a declarative cleanup rule in rules/default_rules.json.
type RuleDef struct {
	ID              string                  `json:"id"`
	Name            string                  `json:"name"`
	Category        string                  `json:"category"`
	Tier            Tier                    `json:"tier"`
	DefaultSelected bool                    `json:"defaultSelected"`
	Mode            DiscoveryMode           `json:"mode"`
	Root            safety.ApprovedRootKind `json:"root"`
	Subpaths        []string                `json:"subpaths,omitempty"`
	ProfileSubdirs  []string                `json:"profileSubdirs,omitempty"`
	PatternPrefix   string                  `json:"patternPrefix,omitempty"`
	MinAgeHours     int                     `json:"minAgeHours,omitempty"`
	DeleteRootDir   bool                    `json:"deleteRootDir,omitempty"`
	AllowEqualRoot  bool                    `json:"allowEqualRoot,omitempty"`
	AllowReadOnly   bool                    `json:"allowReadOnly,omitempty"`
	NativeCommand   []string                `json:"nativeCommand,omitempty"`
	NativeBinary    string                  `json:"nativeBinary,omitempty"`
	AdminAction     ipc.ActionID            `json:"adminAction,omitempty"`
	Description     string                  `json:"description"`
	Warning         string                  `json:"warning,omitempty"`
	ProcessHints    []string                `json:"processHints,omitempty"`
}

// ResolvedTarget represents a concrete validated path (or native command / admin action)
// discovered on the local machine for a given rule.
type ResolvedTarget struct {
	Path          string
	DeleteRootDir bool
	AllowReadOnly bool
	MinAgeHours   int
	Note          string
}

// DiscoveredItem is the scan-ready descriptor produced by Discovery for a RuleDef.
type DiscoveredItem struct {
	Rule          RuleDef          `json:"rule"`
	Targets       []ResolvedTarget `json:"targets"`
	NativeAvail   bool             `json:"nativeAvail"`
	EstimatedSize uint64           `json:"estimatedSize"`
	EstimatedGB   float64          `json:"estimatedGB"`
	FileCount     uint64           `json:"fileCount"`
	SkippedCloud  uint64           `json:"skippedCloud"`
	SkippedLinks  uint64           `json:"skippedLinks"`
	HardlinksDedup uint64          `json:"hardlinksDedup"`
	Notes         []string         `json:"notes,omitempty"`
}

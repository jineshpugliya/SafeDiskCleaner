package safety

import (
	"fmt"
	"strings"

	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
)

// ApprovedRootKind enumerates the only root directories a standard rule may operate under.
type ApprovedRootKind string

const (
	RootLocalAppData    ApprovedRootKind = "LOCALAPPDATA"
	RootRoamingAppData  ApprovedRootKind = "APPDATA"
	RootTemp            ApprovedRootKind = "TEMP"
	RootUserProfile     ApprovedRootKind = "USERPROFILE"
	RootProgramData     ApprovedRootKind = "PROGRAMDATA"
	RootWindows         ApprovedRootKind = "WINDOWS"
	RootProgramFiles    ApprovedRootKind = "PROGRAMFILES"
	RootProgramFilesX86 ApprovedRootKind = "PROGRAMFILESX86"
	RootSystemDrive     ApprovedRootKind = "SYSTEMDRIVE"
)

// Guardrails enforces the Allowlist-First + Immutable Blocklist + Reparse-Point safety model.
type Guardrails struct {
	roots     winapi.KnownRoots
	blocklist *Blocklist
	// Optional additional test roots (used in unit tests with temp sandboxes)
	extraApprovedRoots map[ApprovedRootKind]string
}

// NewGuardrails creates a Guardrails instance using dynamically resolved KnownRoots.
func NewGuardrails(roots winapi.KnownRoots) *Guardrails {
	return &Guardrails{
		roots:              roots,
		blocklist:          NewBlocklist(roots),
		extraApprovedRoots: make(map[ApprovedRootKind]string),
	}
}

// WithTestApprovedRoot registers a temporary sandbox root during testing only.
func (g *Guardrails) WithTestApprovedRoot(kind ApprovedRootKind, path string) {
	if c, err := winapi.CanonicalizePath(path); err == nil {
		g.extraApprovedRoots[kind] = c
	}
}

// ResolveRoot returns the canonical directory for an ApprovedRootKind.
func (g *Guardrails) ResolveRoot(kind ApprovedRootKind) (string, error) {
	if custom, ok := g.extraApprovedRoots[kind]; ok && custom != "" {
		return custom, nil
	}
	var p string
	switch kind {
	case RootLocalAppData:
		p = g.roots.LocalAppData
	case RootRoamingAppData:
		p = g.roots.RoamingAppData
	case RootTemp:
		p = g.roots.Temp
	case RootUserProfile:
		p = g.roots.UserProfile
	case RootProgramData:
		p = g.roots.ProgramData
	case RootWindows:
		p = g.roots.Windows
	case RootProgramFiles:
		p = g.roots.ProgramFiles
	case RootProgramFilesX86:
		p = g.roots.ProgramFilesX86
	case RootSystemDrive:
		p = g.roots.SystemDrive
	default:
		return "", fmt.Errorf("unknown approved root kind: %s", kind)
	}
	if p == "" {
		return "", fmt.Errorf("approved root %s is not resolved on this machine", kind)
	}
	return winapi.CanonicalizePath(p)
}

// ValidateRuleTarget verifies that a rule's resolved target path:
// 1. Canonicalizes cleanly (resolving 8.3 short names, trailing dots/spaces, \\?\).
// 2. Is strictly inside (not equal to) its declared ApprovedRoot.
// 3. Passes the immutable Blocklist.
// 4. If it exists on disk, is NOT a junction/symlink or cloud placeholder.
func (g *Guardrails) ValidateRuleTarget(rootKind ApprovedRootKind, targetPath string, allowEqualToRoot bool) (string, error) {
	approvedRoot, err := g.ResolveRoot(rootKind)
	if err != nil {
		return "", err
	}
	canonTarget, err := winapi.CanonicalizePath(targetPath)
	if err != nil {
		return "", fmt.Errorf("invalid target path %q: %w", targetPath, err)
	}

	if !winapi.IsUnderRoot(canonTarget, approvedRoot) {
		return "", fmt.Errorf("allowlist violation: %q is not under approved root %s (%q)", canonTarget, rootKind, approvedRoot)
	}

	tk, _ := winapi.CanonicalKey(canonTarget)
	rk, _ := winapi.CanonicalKey(approvedRoot)
	if tk == rk && !allowEqualToRoot {
		return "", fmt.Errorf("allowlist violation: rule cannot target entire root %q", canonTarget)
	}

	// Blocklist always runs AFTER canonicalization and cannot be overridden.
	if berr := g.blocklist.Check(canonTarget); berr != nil {
		// Special case: TEMP root itself when allowEqualToRoot is true (empties contents inside TEMP, not TEMP dir itself)
		if !(allowEqualToRoot && rootKind == RootTemp && tk == rk) {
			return "", berr
		}
	}

	// If target exists, verify it is not a reparse point or cloud placeholder
	if attrs, tag, _, merr := winapi.InspectPathMetadata(canonTarget); merr == nil {
		if winapi.IsCloudPlaceholder(attrs, tag) {
			return "", fmt.Errorf("refusing cloud placeholder target: %s", canonTarget)
		}
		if winapi.IsJunctionOrSymlink(attrs, tag) {
			return "", fmt.Errorf("refusing junction/symlink target: %s", canonTarget)
		}
	}

	return canonTarget, nil
}

// ValidateDeletionCandidate validates every individual file or subdirectory immediately
// before traversal or deletion: must be inside ruleTarget, pass blocklist, and not be a link/cloud file.
func (g *Guardrails) ValidateDeletionCandidate(candidatePath, ruleTarget string, allowTargetRoot bool) error {
	return g.ValidateDeletionStep(candidatePath, ruleTarget, allowTargetRoot, true, "")
}

// ValidateDeletionStep enforces path containment and blocklist checks, distinguishing
// directory traversal entry (deletingItem=false) from actual deletion (deletingItem=true).
func (g *Guardrails) ValidateDeletionStep(candidatePath, ruleTarget string, allowTargetRoot, deletingItem bool, rootKind ApprovedRootKind) error {
	canonCand, err := winapi.CanonicalizePath(candidatePath)
	if err != nil {
		return fmt.Errorf("canonicalize candidate failed: %w", err)
	}
	canonRule, err := winapi.CanonicalizePath(ruleTarget)
	if err != nil {
		return fmt.Errorf("canonicalize rule failed: %w", err)
	}
	return g.validateCanonStep(candidatePath, canonCand, canonRule, allowTargetRoot, deletingItem, rootKind)
}

// ValidateWalkStepFast validates entries enumerated directly from FindFirstFileW inside an
// already-canonicalized ruleTarget directory without repeating GetLongPathNameW per file.
func (g *Guardrails) ValidateWalkStepFast(candidatePath, preCanonRule string, allowTargetRoot, deletingItem bool, rootKind ApprovedRootKind) error {
	if strings.Contains(candidatePath, "..") || strings.Contains(candidatePath, "~") {
		return g.ValidateDeletionStep(candidatePath, preCanonRule, allowTargetRoot, deletingItem, rootKind)
	}
	return g.validateCanonStep(candidatePath, candidatePath, preCanonRule, allowTargetRoot, deletingItem, rootKind)
}

func (g *Guardrails) validateCanonStep(rawCand, canonCand, canonRule string, allowTargetRoot, deletingItem bool, rootKind ApprovedRootKind) error {
	// Prevent Windows paths with suspicious trailing dot/space anomalies
	if strings.HasSuffix(rawCand, " ") || strings.HasSuffix(rawCand, ".") {
		return fmt.Errorf("suspicious trailing space/dot in path: %q", rawCand)
	}

	ck := strings.ToLower(strings.TrimRight(canonCand, `\`))
	if len(canonCand) <= 3 && strings.HasSuffix(canonCand, `\`) {
		ck = strings.ToLower(canonCand)
	}
	rk := strings.ToLower(strings.TrimRight(canonRule, `\`))
	if len(canonRule) <= 3 && strings.HasSuffix(canonRule, `\`) {
		rk = strings.ToLower(canonRule)
	}

	under := ck == rk || strings.HasPrefix(ck, strings.TrimRight(rk, `\`)+`\`)
	if !under {
		return fmt.Errorf("escape blocked: %q is outside rule target %q", canonCand, canonRule)
	}

	if ck == rk && !allowTargetRoot {
		return fmt.Errorf("cannot delete rule target root directly when contents-only is set: %q", canonCand)
	}

	if berr := g.blocklist.CheckCanonicalKey(ck); berr != nil {
		tempKey, _ := winapi.CanonicalKey(g.roots.Temp)
		if !(!deletingItem && allowTargetRoot && rootKind == RootTemp && ck == rk && ck == tempKey) {
			return berr
		}
	}

	return nil
}

// Blocklist exposes the underlying immutable blocklist for direct checks/tests.
func (g *Guardrails) Blocklist() *Blocklist {
	return g.blocklist
}

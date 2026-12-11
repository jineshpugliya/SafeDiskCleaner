package safety

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
)

// Blocklist holds immutable protected paths and sensitive filenames that
// rules can NEVER delete or override.
type Blocklist struct {
	roots              winapi.KnownRoots
	protectedPrefixes  []string // canonical lowercase paths whose entire subtrees are off-limits
	protectedExactOnly []string // canonical lowercase root paths that cannot themselves be deleted
	protectedFileNames map[string]struct{}
}

// NewBlocklist constructs the immutable OS & user-data safety blocklist from KnownRoots.
func NewBlocklist(roots winapi.KnownRoots) *Blocklist {
	b := &Blocklist{
		roots: roots,
		protectedFileNames: map[string]struct{}{
			"login data":         {},
			"login data-journal": {},
			"bookmarks":          {},
			"bookmarks.bak":      {},
			"cookies":            {},
			"cookies-journal":    {},
			"web data":           {},
			"history":            {},
			"favicons":           {},
			"top sites":          {},
			"places.sqlite":      {},
			"logins.json":        {},
			"key4.db":            {},
			"cert9.db":           {},
			"cookies.sqlite":     {},
			"ntuser.dat":         {},
			"usrclass.dat":       {},
			"bootmgr":            {},
			"bootnxt":            {},
			"pagefile.sys":       {},
			"swapfile.sys":       {},
			"hiberfil.sys":       {},
		},
	}

	// Protected OS subtrees (never allow direct file deletion)
	if roots.Windows != "" {
		for _, sub := range []string{
			"WinSxS", "Installer", "System32", "SysWOW64",
			"Boot", "servicing", "SystemApps", "SystemResources",
			"Fonts", "INF", "Microsoft.NET", "assembly", "Globalization", "PolicyDefinitions",
		} {
			b.addPrefix(filepath.Join(roots.Windows, sub))
		}
		b.addExact(roots.Windows)
	}
	if roots.System32 != "" {
		b.addPrefix(roots.System32)
	}
	if roots.SysWOW64 != "" {
		b.addPrefix(roots.SysWOW64)
	}

	// Personal user folders must never be wiped by rules
	for _, personal := range []string{roots.Documents, roots.Desktop, roots.Pictures, roots.Videos, roots.Music} {
		if personal != "" {
			b.addPrefix(personal)
		}
	}

	// Top-level roots can never themselves be targeted
	for _, exact := range []string{
		roots.SystemDrive,
		roots.UserProfile,
		roots.LocalAppData,
		roots.RoamingAppData,
		roots.Temp,
		roots.ProgramFiles,
		roots.ProgramFilesX86,
		roots.ProgramData,
		roots.Downloads,
	} {
		if exact != "" {
			b.addExact(exact)
		}
	}

	return b
}

func (b *Blocklist) addPrefix(p string) {
	if k, err := winapi.CanonicalKey(p); err == nil && k != "" {
		b.protectedPrefixes = append(b.protectedPrefixes, k)
	}
}

func (b *Blocklist) addExact(p string) {
	if k, err := winapi.CanonicalKey(p); err == nil && k != "" {
		b.protectedExactOnly = append(b.protectedExactOnly, k)
	}
}

// Check returns a non-nil error if the given path hits any protected prefix,
// protected exact root, or sensitive file name.
func (b *Blocklist) Check(path string) error {
	ck, err := winapi.CanonicalKey(path)
	if err != nil {
		return fmt.Errorf("blocklist canonicalize failed: %w", err)
	}
	return b.CheckCanonicalKey(ck)
}

// CheckCanonicalKey checks an already-canonicalized lowercase path against the immutable blocklist
// without extra disk syscalls (used inside verified directory walks).
func (b *Blocklist) CheckCanonicalKey(ck string) error {
	// Reject drive roots like "c:\"
	if len(ck) <= 3 && strings.HasSuffix(ck, `:\`) {
		return fmt.Errorf("blocked: drive root %s", ck)
	}

	for _, ex := range b.protectedExactOnly {
		if ck == ex {
			return fmt.Errorf("blocked protected root: %s", ck)
		}
	}

	for _, pref := range b.protectedPrefixes {
		if ck == pref || strings.HasPrefix(ck, strings.TrimRight(pref, `\`)+`\`) {
			return fmt.Errorf("blocked protected OS/user subtree (%s): %s", pref, ck)
		}
	}

	base := strings.ToLower(filepath.Base(ck))
	if _, forbidden := b.protectedFileNames[base]; forbidden {
		return fmt.Errorf("blocked protected file name (%s): %s", base, ck)
	}

	return nil
}

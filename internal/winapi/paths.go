package winapi

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// KnownRoots holds dynamically resolved system and user root directories.
// Never hardcodes "C:\".
type KnownRoots struct {
	SystemDrive     string
	Windows         string
	System32        string
	SysWOW64        string
	ProgramFiles    string
	ProgramFilesX86 string
	ProgramData     string
	UserProfile     string
	LocalAppData    string
	RoamingAppData  string
	Temp            string
	Downloads       string
	Documents       string
	Desktop         string
	Pictures        string
	Videos          string
	Music           string
}

// ResolveKnownRoots queries Windows Known Folders (SHGetKnownFolderPath) and
// environment fallbacks so redirected folders and non-C: Windows drives work properly.
func ResolveKnownRoots() KnownRoots {
	r := KnownRoots{
		Windows:         knownOrEnv(windows.FOLDERID_Windows, "SystemRoot", `C:\Windows`),
		System32:        knownOrEnv(windows.FOLDERID_System, "", ""),
		SysWOW64:        knownOrEnv(windows.FOLDERID_SystemX86, "", ""),
		ProgramFiles:    knownOrEnv(windows.FOLDERID_ProgramFiles, "ProgramFiles", ""),
		ProgramFilesX86: knownOrEnv(windows.FOLDERID_ProgramFilesX86, "ProgramFiles(x86)", ""),
		ProgramData:     knownOrEnv(windows.FOLDERID_ProgramData, "ProgramData", ""),
		UserProfile:     knownOrEnv(windows.FOLDERID_Profile, "USERPROFILE", ""),
		LocalAppData:    knownOrEnv(windows.FOLDERID_LocalAppData, "LOCALAPPDATA", ""),
		RoamingAppData:  knownOrEnv(windows.FOLDERID_RoamingAppData, "APPDATA", ""),
		Downloads:       knownOrEnv(windows.FOLDERID_Downloads, "", ""),
		Documents:       knownOrEnv(windows.FOLDERID_Documents, "", ""),
		Desktop:         knownOrEnv(windows.FOLDERID_Desktop, "", ""),
		Pictures:        knownOrEnv(windows.FOLDERID_Pictures, "", ""),
		Videos:          knownOrEnv(windows.FOLDERID_Videos, "", ""),
		Music:           knownOrEnv(windows.FOLDERID_Music, "", ""),
	}

	if r.Windows != "" {
		vol := filepath.VolumeName(r.Windows)
		if vol != "" {
			r.SystemDrive = vol + `\`
		}
		if r.System32 == "" {
			r.System32 = filepath.Join(r.Windows, "System32")
		}
		if r.SysWOW64 == "" {
			r.SysWOW64 = filepath.Join(r.Windows, "SysWOW64")
		}
	}
	if r.SystemDrive == "" {
		if sd := os.Getenv("SystemDrive"); sd != "" {
			r.SystemDrive = strings.TrimRight(sd, `\`) + `\`
		}
	}

	tmp := os.Getenv("TEMP")
	if tmp == "" {
		tmp = os.Getenv("TMP")
	}
	if tmp == "" && r.LocalAppData != "" {
		tmp = filepath.Join(r.LocalAppData, "Temp")
	}
	if tmp != "" {
		if canon, err := CanonicalizePath(tmp); err == nil {
			r.Temp = canon
		} else {
			r.Temp = tmp
		}
	}

	if r.Downloads == "" && r.UserProfile != "" {
		r.Downloads = filepath.Join(r.UserProfile, "Downloads")
	}
	return r
}

func knownOrEnv(id *windows.KNOWNFOLDERID, envName, fallback string) string {
	if id != nil {
		if p, err := windows.KnownFolderPath(id, 0); err == nil && p != "" {
			if canon, cerr := CanonicalizePath(p); cerr == nil {
				return canon
			}
			return p
		}
	}
	if envName != "" {
		if v := os.Getenv(envName); v != "" {
			if canon, cerr := CanonicalizePath(v); cerr == nil {
				return canon
			}
			return v
		}
	}
	if fallback != "" {
		if canon, cerr := CanonicalizePath(fallback); cerr == nil {
			return canon
		}
	}
	return fallback
}

// StripExtendedPrefix removes \\?\ or converts \\?\UNC\ to \\ for display/matching.
func StripExtendedPrefix(p string) string {
	if strings.HasPrefix(p, `\\?\UNC\`) {
		return `\\` + strings.TrimPrefix(p, `\\?\UNC\`)
	}
	if strings.HasPrefix(p, `\\?\`) {
		return strings.TrimPrefix(p, `\\?\`)
	}
	return p
}

// ToExtendedPath adds \\?\ (or \\?\UNC\) so Win32 APIs handle paths > 260 chars safely.
func ToExtendedPath(p string) string {
	if p == "" {
		return p
	}
	if strings.HasPrefix(p, `\\?\`) {
		return p
	}
	if strings.HasPrefix(p, `\\`) {
		return `\\?\UNC\` + strings.TrimPrefix(p, `\\`)
	}
	return `\\?\` + p
}

// CanonicalizePath normalizes a Windows path:
// 1. Resolves relative segments, trailing dots/spaces via GetFullPathNameW.
// 2. Resolves 8.3 short names (e.g. PROGRA~1, JINESH~1) via GetLongPathNameW
//    (walking up to the nearest existing ancestor if the leaf does not exist yet).
// 3. Strips \\?\ prefix and normalizes separators and trailing backslashes.
func CanonicalizePath(input string) (string, error) {
	if strings.TrimSpace(input) == "" {
		return "", fmt.Errorf("empty path")
	}
	cleaned := strings.ReplaceAll(strings.TrimSpace(input), "/", `\`)
	cleaned = StripExtendedPrefix(cleaned)

	full, err := getFullPathName(ToExtendedPath(cleaned))
	if err != nil {
		full, err = getFullPathName(cleaned)
		if err != nil {
			return "", err
		}
	}
	full = StripExtendedPrefix(full)

	// Resolve 8.3 short names cleanly, even when leaf doesn't exist yet.
	longPath := resolveLongWithExistingPrefix(full)
	longPath = StripExtendedPrefix(longPath)

	// Strip trailing backslashes except drive root like "C:\"
	vol := filepath.VolumeName(longPath)
	if len(longPath) > len(vol)+1 {
		longPath = strings.TrimRight(longPath, `\`)
	} else if vol != "" && len(longPath) == len(vol) {
		longPath += `\`
	}
	return longPath, nil
}

// CanonicalKey returns a case-folded canonical path for exact Windows comparison.
func CanonicalKey(input string) (string, error) {
	c, err := CanonicalizePath(input)
	if err != nil {
		return "", err
	}
	return strings.ToLower(c), nil
}

// IsUnderRoot returns true if child equals root or is strictly inside root,
// using canonicalized, case-folded, separator-boundary comparison.
func IsUnderRoot(child, root string) bool {
	if child == "" || root == "" {
		return false
	}
	ck, err := CanonicalKey(child)
	if err != nil {
		return false
	}
	rk, err := CanonicalKey(root)
	if err != nil {
		return false
	}
	if ck == rk {
		return true
	}
	if strings.HasSuffix(rk, `\`) {
		return strings.HasPrefix(ck, rk)
	}
	return strings.HasPrefix(ck, rk+`\`)
}

func getFullPathName(path string) (string, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 4096)
	n, err := windows.GetFullPathName(p16, uint32(len(buf)), &buf[0], nil)
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", syscall.GetLastError()
	}
	if int(n) >= len(buf) {
		buf = make([]uint16, n+1)
		n, err = windows.GetFullPathName(p16, uint32(len(buf)), &buf[0], nil)
		if err != nil {
			return "", err
		}
	}
	return windows.UTF16ToString(buf[:n]), nil
}

func getLongPathName(path string) (string, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 4096)
	n, err := windows.GetLongPathName(p16, &buf[0], uint32(len(buf)))
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", syscall.GetLastError()
	}
	if int(n) >= len(buf) {
		buf = make([]uint16, n+1)
		n, err = windows.GetLongPathName(p16, &buf[0], uint32(len(buf)))
		if err != nil {
			return "", err
		}
	}
	return windows.UTF16ToString(buf[:n]), nil
}

func resolveLongWithExistingPrefix(full string) string {
	ext := ToExtendedPath(full)
	if lp, err := getLongPathName(ext); err == nil && lp != "" {
		return lp
	}

	// Walk up until an existing parent is found, resolve its short names, then re-append tail.
	var tail []string
	cur := full
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if lp, err := getLongPathName(ToExtendedPath(cur)); err == nil && lp != "" {
			res := StripExtendedPrefix(lp)
			for _, seg := range tail {
				// Strip trailing dots/spaces from synthetic non-existent segments
				seg = strings.TrimRight(seg, ". ")
				if seg != "" {
					res = filepath.Join(res, seg)
				}
			}
			return res
		}
	}
	_ = unsafe.Sizeof(0)
	return full
}

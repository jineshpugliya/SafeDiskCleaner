package winapi

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// IsAdmin returns true if the current process token is UAC-elevated.
func IsAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// CurrentUserSIDString returns the string SID (e.g. "S-1-5-21-...") of the current user.
func CurrentUserSIDString() (string, error) {
	token := windows.GetCurrentProcessToken()
	tu, err := token.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("GetTokenUser: %w", err)
	}
	return tu.User.Sid.String(), nil
}

// LaunchElevated invokes an executable with UAC ("runas") elevation.
func LaunchElevated(exePath, args string, show bool) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	var argPtr *uint16
	if args != "" {
		argPtr, err = windows.UTF16PtrFromString(args)
		if err != nil {
			return err
		}
	}
	var showCmd int32 = windows.SW_HIDE
	if show {
		showCmd = windows.SW_SHOWNORMAL
	}
	return windows.ShellExecute(0, verb, file, argPtr, nil, showCmd)
}

package ipc

import "fmt"

// ActionID is a fixed enum accepted by the elevated UAC helper.
// Security invariant: The helper NEVER accepts file paths over IPC or CLI.
type ActionID string

const (
	ActionRunDISMComponentCleanup ActionID = "RUN_DISM_COMPONENT_CLEANUP"
	ActionHibernateOff            ActionID = "HIBERNATE_OFF"
	ActionHibernateReduced        ActionID = "HIBERNATE_REDUCED"
	ActionCleanWUDownloads        ActionID = "CLEAN_WU_DOWNLOADS"
	ActionCleanDeliveryOpt        ActionID = "CLEAN_DELIVERY_OPT"
	ActionCleanWERAndDumps        ActionID = "CLEAN_WER_AND_DUMPS"
	ActionCleanWindowsOld         ActionID = "CLEAN_WINDOWS_OLD"
	ActionCleanOEMSwSetup         ActionID = "CLEAN_OEM_SWSETUP"
	ActionCleanOEMDrivers         ActionID = "CLEAN_OEM_DRIVERS"
	ActionCleanChromeUnpackers    ActionID = "CLEAN_CHROME_UNPACKERS"
)

// ValidAction returns true only if action matches one of the fixed allowlisted enum constants.
func ValidAction(action ActionID) bool {
	switch action {
	case ActionRunDISMComponentCleanup,
		ActionHibernateOff,
		ActionHibernateReduced,
		ActionCleanWUDownloads,
		ActionCleanDeliveryOpt,
		ActionCleanWERAndDumps,
		ActionCleanWindowsOld,
		ActionCleanOEMSwSetup,
		ActionCleanOEMDrivers,
		ActionCleanChromeUnpackers:
		return true
	default:
		return false
	}
}

// ActionRequest is the strict IPC payload sent to the elevated helper.
type ActionRequest struct {
	Action ActionID `json:"action"`
	DryRun bool     `json:"dryRun"`
}

// ActionResponse is returned by the elevated helper.
type ActionResponse struct {
	OK           bool     `json:"ok"`
	Action       ActionID `json:"action"`
	Message      string   `json:"message"`
	FreedBytes   uint64   `json:"freedBytes"`
	ExitCode     int      `json:"exitCode"`
	ErrorDetails string   `json:"errorDetails,omitempty"`
}

// BatchRequest wraps one or more strict ActionRequest enums in a single UAC session.
type BatchRequest struct {
	Requests []ActionRequest `json:"requests"`
}

// BatchResponse returns responses aligned with BatchRequest.Requests.
type BatchResponse struct {
	OK           bool             `json:"ok"`
	Responses    []ActionResponse `json:"responses"`
	ErrorDetails string           `json:"errorDetails,omitempty"`
}

func ParseAction(s string) (ActionID, error) {
	a := ActionID(s)
	if !ValidAction(a) {
		return "", fmt.Errorf("rejected unknown or disallowed elevated action: %q", s)
	}
	return a, nil
}

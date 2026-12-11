package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/jchv/go-webview2"
	"github.com/jineshpuglia/safediskcleaner/internal/cleaner"
	"github.com/jineshpuglia/safediskcleaner/internal/helperexec"
	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
)

//go:embed ui/index.html
var uiHTML string

type safetyInfo struct {
	IsAdmin          bool                       `json:"isAdmin"`
	Roots            winapi.KnownRoots          `json:"roots"`
	ProtectedSummary []string                   `json:"protectedSummary"`
	AuditLogs        []cleaner.AuditLogSummary  `json:"auditLogs"`
}

func main() {
	svc, err := cleaner.NewService(helperexec.ExecuteElevatedAction)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to initialize SafeDiskCleaner: %v\n", err)
		os.Exit(1)
	}

	dataPath := ""
	if svc.Roots().LocalAppData != "" {
		dataPath = filepath.Join(svc.Roots().LocalAppData, "SafeDiskCleaner", "WebView2")
		_ = os.MkdirAll(dataPath, 0755)
	}

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  "SafeDiskCleaner — Safe Windows Storage Cleaner",
			Width:  1160,
			Height: 800,
			Center: true,
		},
	})
	if w == nil {
		fmt.Fprintln(os.Stderr, "Microsoft Edge WebView2 Runtime is required to run the GUI. Use SafeDiskCleaner-cli.exe or install WebView2 Runtime.")
		os.Exit(1)
	}
	defer w.Destroy()

	var jobMu sync.Mutex
	var jobBusy bool

	beginJob := func() error {
		jobMu.Lock()
		defer jobMu.Unlock()
		if jobBusy {
			return fmt.Errorf("another operation is currently in progress")
		}
		jobBusy = true
		return nil
	}
	endJob := func() {
		jobMu.Lock()
		jobBusy = false
		jobMu.Unlock()
	}

	emitResult := func(callbackName string, payload any, opErr error) {
		var argBytes []byte
		if opErr != nil {
			b, _ := json.Marshal(map[string]string{"error": opErr.Error()})
			argBytes = b
		} else {
			b, mErr := json.Marshal(payload)
			if mErr != nil {
				b, _ = json.Marshal(map[string]string{"error": mErr.Error()})
			}
			argBytes = b
		}
		js := fmt.Sprintf("window.%s && window.%s(%s);", callbackName, callbackName, string(argBytes))
		w.Dispatch(func() {
			w.Eval(js)
		})
	}

	_ = w.Bind("apiGetSafetyInfo", func() (safetyInfo, error) {
		r := svc.Roots()
		logs, _ := svc.ListAuditLogs()
		return safetyInfo{
			IsAdmin:   winapi.IsAdmin(),
			Roots:     r,
			AuditLogs: logs,
			ProtectedSummary: []string{
				filepath.Join(r.Windows, "WinSxS"),
				filepath.Join(r.Windows, "Installer"),
				filepath.Join(r.Windows, "System32"),
				filepath.Join(r.Windows, "SysWOW64"),
				r.Documents,
				r.Desktop,
				r.Pictures,
				r.Videos,
				r.Music,
				"Browser Login Data / Bookmarks / Cookies / History",
			},
		}, nil
	})

	// Non-blocking async bindings so WebView2 UI thread never freezes during scans/DISM
	_ = w.Bind("apiStartScan", func(targetGB float64) error {
		if err := beginJob(); err != nil {
			return err
		}
		go func() {
			defer endJob()
			rep, serr := svc.Scan(targetGB)
			emitResult("__onScanResult", rep, serr)
		}()
		return nil
	})

	_ = w.Bind("apiStartClean", func(ruleIDs []string, dryRun bool) error {
		if err := beginJob(); err != nil {
			return err
		}
		go func() {
			defer endJob()
			rep, cerr := svc.Clean(cleaner.CleanRequest{
				RuleIDs: ruleIDs,
				DryRun:  dryRun,
			})
			emitResult("__onCleanResult", rep, cerr)
		}()
		return nil
	})

	_ = w.Bind("apiStartAnalyzeSpace", func(minMB uint64, extraPath string) error {
		if err := beginJob(); err != nil {
			return err
		}
		go func() {
			defer endJob()
			var extras []string
			if extraPath != "" {
				extras = append(extras, extraPath)
			}
			rep := svc.AnalyzeSpace(minMB, extras...)
			emitResult("__onAnalyzeResult", rep, nil)
		}()
		return nil
	})

	_ = w.Bind("apiStartEmptyRecycleBin", func(driveRoot string) error {
		if err := beginJob(); err != nil {
			return err
		}
		go func() {
			defer endJob()
			berr := winapi.EmptyRecycleBin(driveRoot)
			emitResult("__onEmptyBinResult", map[string]string{"drive": driveRoot}, berr)
		}()
		return nil
	})

	w.SetHtml(uiHTML)
	w.Run()
}

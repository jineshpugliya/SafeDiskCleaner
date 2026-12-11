package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/jineshpuglia/safediskcleaner/internal/helperexec"
	"github.com/jineshpuglia/safediskcleaner/internal/ipc"
	"github.com/jineshpuglia/safediskcleaner/internal/winapi"
)

func main() {
	pipeName := flag.String("pipe", "", "Named pipe path for elevated action IPC")
	allowedSID := flag.String("sid", "", "User SID allowed to connect to pipe")
	batchMode := flag.Bool("batch", false, "Serve a batch of fixed ActionID enums in one elevated session")
	flag.Parse()

	if *pipeName == "" || *allowedSID == "" {
		fmt.Fprintln(os.Stderr, "Usage: SafeDiskCleaner-helper.exe --pipe <pipe> --sid <user-sid> [--batch]")
		os.Exit(2)
	}

	if !winapi.IsAdmin() {
		fmt.Fprintln(os.Stderr, "Error: SafeDiskCleaner-helper must run elevated (Administrator).")
		os.Exit(5)
	}

	var err error
	if *batchMode {
		err = ipc.ServeBatchRequests(*pipeName, *allowedSID, 45*time.Second, helperexec.ExecuteElevatedAction)
	} else {
		err = ipc.ServeSingleRequest(*pipeName, *allowedSID, 45*time.Second, helperexec.ExecuteElevatedAction)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Helper error: %v\n", err)
		os.Exit(1)
	}
}

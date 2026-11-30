// SPDX-License-Identifier: EUPL-1.2

// Command relikey-fetch is the updater's unprivileged fetcher (decision 0029 point 7): one refresh of the core's
// mirror of the vendor's TUF repository, spooled for the privileged unit, which verifies it again on its own. A timer
// runs it; it holds no power beyond withholding.
//
//	relikey-fetch -url https://<edge-host>/updates/v1/ -root /etc/relikey/updates/root.json \
//	    -cache /var/lib/relikey-fetch -spool /var/lib/relikey-updates/spool -profile compose
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"relikey/agent/updater/internal/fetch"
)

func main() {
	var c fetch.Config
	flag.StringVar(&c.MetadataURL, "url", "", "the core's mirror of the update metadata (https)")
	flag.StringVar(&c.RootFile, "root", "", "the root installed with the edge")
	flag.StringVar(&c.CacheDir, "cache", "", "the fetcher's own state directory")
	flag.StringVar(&c.SpoolDir, "spool", "", "the spool directory the privileged unit reads")
	flag.StringVar(&c.Profile, "profile", "", "the edge profile: compose or hosted")
	flag.DurationVar(&c.Timeout, "timeout", 2*time.Minute, "the timeout of each download")
	flag.Parse()
	if c.MetadataURL == "" || c.RootFile == "" || c.CacheDir == "" || c.SpoolDir == "" || c.Profile == "" {
		fmt.Fprintln(os.Stderr, "relikey-fetch: -url, -root, -cache, -spool and -profile are required")
		os.Exit(2)
	}
	res, err := fetch.Refresh(c)
	if err != nil {
		// why, and what completes it: the installed release keeps running; the next timer run tries again
		fmt.Fprintf(os.Stderr, "relikey-fetch: %v\nThe installed release keeps running and the spool holds the last good refresh; "+
			"the next run tries again. If this persists, check the core's update mirror (decision 0029 point 1) and this edge's "+
			"reach to it.\n", err)
		os.Exit(1)
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}

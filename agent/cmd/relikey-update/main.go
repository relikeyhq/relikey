// SPDX-License-Identifier: EUPL-1.2

// Command relikey-update is the updater's privileged unit (decision 0029 point 7). It verifies the fetcher's refresh
// again with ReliKey's own TUF verifier, keeps the updater's state and writes update-status.json for the agent.
//
//	relikey-update init   -state /var/lib/relikey-updates/state -root /etc/relikey/updates/root.json \
//	                      -root-sha256 HEX -serial 4 -version 0.4.0 [-manifest installed-release.json]
//	relikey-update check  -state ... -spool /var/lib/relikey-updates/spool -profile compose -core 0.5.0 \
//	                      -status /var/lib/relikey-updates/update-status.json
//	relikey-update status -state ...
//
// check prints the release this edge may install, if any, and the targets of its profile it refused. Installing (the
// journal, the compose switch and the gate) follows in the next change; until then nothing here changes the edge.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"relikey/agent/internal/clock"
	"relikey/agent/internal/tuf"
	"relikey/agent/internal/update"
)

// version is set at release builds (-ldflags "-X main.version=..."); a target's min_updater is compared with it.
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = initCmd(os.Args[2:])
	case "check":
		err = checkCmd(os.Args[2:])
	case "status":
		err = statusCmd(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "relikey-update %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: relikey-update init|check|status [flags]; -h after a command lists its flags")
	os.Exit(2)
}

func initCmd(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	state := fs.String("state", "", "the updater's state directory")
	rootFile := fs.String("root", "", "the update root the edge was installed with")
	rootHash := fs.String("root-sha256", "", "the root's SHA-256 in hex, as the installer was given it (decision 0029 "+
		"point 11): a root file that does not match is refused")
	serial := fs.Int64("serial", 0, "the serial of the release this edge runs")
	version := fs.String("version", "", "the version of the release this edge runs")
	manifest := fs.String("manifest", "", "the release manifest of the release this edge runs (optional: without it the "+
		"first install cannot roll back)")
	_ = fs.Parse(args)
	if *state == "" || *rootFile == "" || *rootHash == "" || *serial < 1 || *version == "" {
		return errors.New("-state, -root, -root-sha256, -serial and -version are required")
	}
	root, err := os.ReadFile(*rootFile)
	if err != nil {
		return err
	}
	if err := update.CheckRootPin(root, *rootHash); err != nil {
		return fmt.Errorf("%s: %w", *rootFile, err)
	}
	v, err := tuf.RootVersion(root)
	if err != nil {
		return fmt.Errorf("the root %s: %w", *rootFile, err)
	}
	in := update.Installed{Serial: *serial, Version: *version}
	if *manifest != "" {
		b, err := os.ReadFile(*manifest)
		if err != nil {
			return err
		}
		if !json.Valid(b) {
			return fmt.Errorf("the manifest %s is not JSON", *manifest)
		}
		in.Manifest = b
	}
	if err := (update.Store{Dir: *state}).Init(root, v, in); err != nil {
		return err
	}
	fmt.Printf("initialised: root %d, serial %d (%s), floor %d\n", v, *serial, *version, *serial)
	return nil
}

func checkCmd(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	state := fs.String("state", "", "the updater's state directory")
	spool := fs.String("spool", "", "the spool the fetcher writes")
	profile := fs.String("profile", "", "this edge's profile: compose or hosted")
	core := fs.String("core", "", "the version of the ReliKey core this edge reaches")
	status := fs.String("status", "", "where to write update-status.json for the agent (optional)")
	_ = fs.Parse(args)
	if *state == "" || *spool == "" || (*profile != update.ProfileCompose && *profile != update.ProfileHosted) {
		return errors.New("-state, -spool and -profile (compose or hosted) are required")
	}
	s, plan, now, err := update.CheckClock(update.Store{Dir: *state}, *spool,
		update.Edge{Profile: *profile, CoreVersion: *core, UpdaterVersion: version}, clock.System{})
	if s != nil && *status != "" {
		if werr := update.WriteStatus(*status, update.StatusOf(s, plan, err, now)); werr != nil {
			return errors.Join(err, werr)
		}
	}
	if err != nil {
		if errors.Is(err, tuf.ErrExpired) {
			return fmt.Errorf("%w\nThe installed release keeps running. The core's mirror serves stale metadata or this edge "+
				"has been offline: check the fetcher (relikey-fetch) and the core's update mirror", err)
		}
		return fmt.Errorf("%w\nNothing was installed and the installed release keeps running. The spool holds the "+
			"fetcher's last refresh; if the error names a signature or a version, report it to the vendor", err)
	}
	b, _ := json.MarshalIndent(plan, "", " ")
	fmt.Println(string(b))
	return nil
}

func statusCmd(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	state := fs.String("state", "", "the updater's state directory")
	_ = fs.Parse(args)
	if *state == "" {
		return errors.New("-state is required")
	}
	s, _, err := (update.Store{Dir: *state}).Load()
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(update.StatusOf(s, nil, nil, time.Now().UTC()), "", " ")
	fmt.Println(string(b))
	return nil
}

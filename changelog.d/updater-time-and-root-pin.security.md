- The updater checks metadata expiry on its own time: a wall clock set back can no longer make expired update
  metadata pass, and a clock set forward does not move its record ahead. `update-status.json` reports when the
  check's time was not the wall clock.
- `relikey-update init` requires the first root's SHA-256 (`-root-sha256`) and refuses a root file that does not
  match it.

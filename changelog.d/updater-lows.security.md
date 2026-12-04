- The updater caps release manifests at 64 KiB, refuses a target that needs a newer updater or carries unknown
  fields, orders pre-releases by SemVer, gives up on a held spool lock after 30 seconds, refuses a spool swapped
  while it is opened, and renews `last_good_refresh` only on a new timestamp. A rotated targets key now resets the
  trusted targets version, and the floor resets to the last release that passed.

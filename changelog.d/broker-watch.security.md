- The core watches its broker between upgrades. A new `watch` service reads the sign-in settings `realm.py upgrade`
  restores every 5 minutes as a read-only client, logs each difference once, and is unhealthy while it finds any,
  while the setup client stays on between uses, or while the broker cannot be read. It changes nothing.
- An edge whose Warpgate cannot be read reports it: the fleet page shows the drift code `bastion_unreadable` until
  Warpgate answers again (before, only the `observe_errors` counter showed it).

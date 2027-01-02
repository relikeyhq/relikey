- The first people are handed over one at a time. `install.py first-password --person <username>` shows one person's
  temporary password once and erases it from `people.json`; a second request is refused. `realm.py first-people` lists
  each first person's passkeys with the time each was registered, and exits 1 until each holds exactly one with nothing
  left to do. The core's README asks for that check before the bootstrap admin is removed.

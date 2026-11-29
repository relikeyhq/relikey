- The edge installer makes the node's phoned-unlock key (P-256, `keys/unlock.key`), prints its public half to name in
  the enrolment statement (`--unlock-key`), and pins the desk's unlock key from `--desk-unlock-key`, which the core's
  installer now prints; `install.py unlock-key --desk-unlock-key KEY` does both for an edge installed before (then a
  rotation statement names the new key). Phoned unlock is on only when both keys are set.

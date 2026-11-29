- `agent/mutants.py` restores a stopped run's mutant only when the file still holds that exact mutant; an old record
  no longer puts an old file over a newer one (it turned a rebased `agent.go` back into its version before edge
  protocol 1.5), and stops with what to check instead.

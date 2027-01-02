- A spare in enforce mode checks its recorded promotion again at start: the statement must verify against the pinned
  site key for this edge and name this node, so a hand-written activation no longer lets it enforce. `relikey-agent
  promote` shows how old the spare's last verified bundle is and refuses one over an hour old unless given
  `-stale-ok`, so a takeover does not bring back leases revoked while the spare could not pull.

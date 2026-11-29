- `relikey-agent promote -statement FILE` makes a spare the edge's active node by hand (decision 0028): it checks the
  site key's promotion statement (`kc-edge-site-v2`, edge protocol 1.6) against the new `pins.site_key`, this edge and
  this node, and the agent then reports a break-glass activation, which the desk records with its incident. The check
  is tested against KeyClerk's own reference. A spare needs KeyClerk 0.30.0 at the core, whose desk can enrol a second
  node and the site key; the takeover is walked then.

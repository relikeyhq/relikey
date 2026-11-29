- KeyClerk 0.29.1 at the core (advisory GHSA-w97c-fx4c-36wv): a phoned unlock binds only one of the person's enrolled
  FIDO hardware keys, its type read from the key itself, never from the line's label. Before, the key named in an
  unlock was free text. The agent reads a key the same way, and agrees with KeyClerk on all its fingerprint cases
  (vectors at v0.29.1).

- The core runs KeyClerk 0.29.0 (signed tag c611f71): the checking signer holds the edges' bundle key and computes
  every phoned unlock code, and leases name bastion accounts only from the reconciler's sealed identity map. The
  installer writes `identity.pub` (the public half of `mark.key`), which the signer pins with `--identity-key`.
  Upgrading a core: update the checkout, then run `install.py upgrade-0.29` before starting the new images; it moves
  the desk's bundle and unlock keys into the signer (enrolled edges keep their pins), then starts the reconciler, the
  signer and the desk in that order. Until the reconciler's first map, leases name no bastion account and the desk
  raises `identity_map_missing` per edge; bundles and revocations keep flowing. A single-node core needs no trustee
  set (KeyClerk requires one only for high availability and the commit witness).

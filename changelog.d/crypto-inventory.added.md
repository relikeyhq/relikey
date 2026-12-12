- `docs/crypto.toml` lists every place ReliKey signs, verifies, exchanges keys, encrypts to a public key or speaks
  TLS, with its post-quantum position: the agent's TLS is already hybrid (X25519MLKEM768); the fleet protocol is
  planned to follow KeyClerk's hybrid Ed25519 plus ML-DSA format; the rest names what blocks a move. The test suite
  checks that no use goes unlisted.

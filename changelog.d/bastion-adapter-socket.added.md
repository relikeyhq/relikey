- A bastion's adapter can run as its own process (decision 0035): `bastion.kind: "adapter"` with `adapter_socket`, and
  the agent drives it over `relikey-bastion-v1` (docs/bastion-adapter-protocol.md), one JSON line each way on a Unix
  socket. The agent's own dependencies do not change. Warpgate's adapter stays built in. A bastion without single
  sign-on leaves `sso_provider` empty: the agent then binds no address and people sign in with keys.

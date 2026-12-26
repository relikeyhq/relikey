- A bastion's adapter can run as its own process (decision 0035): `bastion.kind: "adapter"` with `adapter_socket`, and
  the agent drives it over `relikey-bastion-v1` (docs/bastion-adapter-protocol.md), one JSON line each way on a Unix
  socket. The agent's own dependencies do not change. Warpgate's adapter stays built in. A bastion without single
  sign-on leaves `sso_provider` empty: the agent then binds no address and people sign in with keys.
- On a bastion without single sign-on, a lease's SSH key (edge protocol 1.9) is installed on its account, the key types
  being those a visit lease may install; a lease without a usable key is reported in the drift.

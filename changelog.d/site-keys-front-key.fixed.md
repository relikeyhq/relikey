- `install.py site-keys --out` works on a docker edge. There the front's key belongs to the container's root with mode
  0600, so the installing user could not read it, and the operator guide's first spare step failed with a permission
  error. It now reads the key through the engine when it cannot read it directly, and reads everything before it
  creates the directory, so a refusal leaves nothing to clear.

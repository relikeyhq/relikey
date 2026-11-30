- `install.py config show` and `config set KEY=VALUE` change the settings the guides ask for: mode, the site key's
  pin, the metrics directory, the phoned-unlock options, a key rotation's staged files, and the desk's certificate
  pin. `agent.json` belongs to the agent's user (0600, a mapped subuid under rootless podman), so the guides' "edit
  agent.json" steps failed for the installing user on both engines. Each value is checked, the file is written whole
  and given back to the agent, and the enrolment's keys and pins are never set this way.

- Upgrading a core needs one step at the broker. Keycloak 26.8.2 takes an admin API token only with the new
  `kc-admin-api` scope, so KeyClerk's writer and reader and the setup client get it as a default scope; without it
  they are refused with 401. Back up the broker's database, recreate the broker from the new image, then run
  `realm.py upgrade` as the bootstrap admin (`podman compose --env-file deploy/secrets/core.env -f
  deploy/core/compose.yaml run --rm --no-deps setup upgrade`), or add the scope to the three clients in the
  admin console. The same step
  removes offline tokens from an existing realm and lists the one protocol mapper type the setup client may now
  create (the fleet page's); without it adding the fleet page fails with 403.
- A person removed at the desk keeps their sign-in session at the broker until it runs out (8 hours at most); the
  guides now say so and how to disable an account at once (operations, Remove a person).

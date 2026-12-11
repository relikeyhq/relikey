- The broker's account console is closed (in the realm and at the core's front): a person's passkey, password and
  linked identities are managed at the desk and by the realm's administrators only. The first sign-in's password works
  only at the desk, where a new person registers their passkey; every edge's Warpgate client and the fleet page refuse
  a sign-in below the passkey level, whatever the request asks for. A sign-in without a passkey no longer carries the
  passkey's level. A passkey sign-in keeps its level for one hour instead of ten. SCIM is no longer reachable through
  the front. `realm.py upgrade` brings an existing realm to all of it.
- The realm's setup client is off between uses: adding an edge, a vendor or the fleet page turns it on as the
  bootstrap admin (or the permanent admin turns it on in the admin console) and turns it off when the step ends. The
  full setup and `realm.py upgrade` restore the sign-in settings it could weaken and name each one they repaired.

- `realm.py vendor` requires https for the organisation's provider whatever the environment: any `KC_URL` used to
  turn off the issuer's https check, and the discovery document's endpoints were never checked. The issuer and its
  authorization, token and key endpoints must be https; no redirect is followed and at most 1 MiB is read. A lab
  with a plain-http provider says so with `RELIKEY_LAB_PLAIN_IDP=1`.
- Signing out of ReliKey now signs out of a vendor's provider too, when its discovery document names an
  `end_session_endpoint` (https, like its other endpoints); `realm.py vendor` prints the return address the vendor
  must allow. Before, the vendor's session outlived the sign-out, and the next person at that browser who chose the
  vendor was signed in there as the last one (ReliKey's passkey step still held). A provider with no sign-out
  endpoint is asked for a fresh sign-in every time.

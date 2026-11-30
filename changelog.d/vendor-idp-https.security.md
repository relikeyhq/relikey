- `realm.py vendor` requires https for the organisation's provider whatever the environment: any `KC_URL` used to
  turn off the issuer's https check, and the discovery document's endpoints were never checked. The issuer and its
  authorization, token and key endpoints must be https; no redirect is followed and at most 1 MiB is read. A lab
  with a plain-http provider says so with `RELIKEY_LAB_PLAIN_IDP=1`.

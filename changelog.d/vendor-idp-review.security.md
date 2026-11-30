- `realm.py vendor` run again replaces the provider's whole configuration: settings an earlier setup or a hand edit
  left (a disabled nonce check, a wide clock skew) no longer survive. A vendor's sign-out address with a query or a
  fragment is refused, as its issuer is.

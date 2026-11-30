- The crypto model and the CBOM state two links that were unverified, as measured on a lab core and edge. The
  facade's admin API (F-08) is plain HTTP on loopback; it is not used yet, and contract C-03 chooses lldap's TLS or a
  stated loopback-only plain link when it is built. The broker's link to an organisation's IdP (F-12) is classical:
  Keycloak 26.8.2's JDK offers no hybrid group, and x25519 is negotiated even with an IdP that offers hybrid.

- The broker is Keycloak 26.8.2 (image 26.8.2-3, pinned by digest), which fixes about 30 vulnerabilities in 26.8.1,
  among them a stored cross-site scripting on the login page and an account takeover through a race in
  authentication; image build 3 also carries the fixed JDK (Keycloak's Java4Shell advisory). The broker issues no
  offline tokens any more: an offline token outlives every sign-out.

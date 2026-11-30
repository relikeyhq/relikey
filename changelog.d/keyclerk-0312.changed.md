- The core runs KeyClerk 0.31.2 (signed tag 20456c2, edge protocol 1.7). Its desk enrols a high-availability edge's
  second node and the site key through its own changes (its API contract takes `node2`, `site_key` and `site_pin`),
  and judges each phoned unlock by the edge's sealed ceiling. Upgrading: upgrade every edge's agent first. An agent
  before edge protocol 1.7 refuses a ceiling with unlock rules, and with it every lease. Phoned unlock stays off after
  the upgrade until the edge officer seals a ceiling with unlock rules.
- KeyClerk's tags carry its policies as source from 0.31 on. The core installer compiles them the way KeyClerk's
  release does (its pinned OPA, checked by sha256, then each policy checked against its record) before it builds
  the image, and refuses to build a desk that would lack them. The install needs github.com once for OPA, and an
  amd64 host.

- The core runs KeyClerk 0.31.0 (signed tag 91bf4bf, edge protocol 1.7). Its desk enrols a high-availability edge's
  second node and the site key through its own changes (its API contract takes `node2`, `site_key` and `site_pin`
  since 0.31.0), and judges each phoned unlock by the edge's sealed ceiling. Upgrading: upgrade every edge's agent
  first. An agent before edge protocol 1.7 refuses a ceiling with unlock rules, and with it every lease. Phoned unlock
  stays off after the upgrade until the edge officer seals a ceiling with unlock rules.

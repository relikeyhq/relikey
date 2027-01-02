- The core runs KeyClerk 0.32.0 (signed tag e24a185, edge protocol 1.9). Upgrading: upgrade every edge's agent first.
  An agent before 1.8 refuses a ceiling with `rolling`, and one before 1.9 a ceiling with `bindings`, and with it every
  lease; nothing changes for an edge until its officer seals such a ceiling.

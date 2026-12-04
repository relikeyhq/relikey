- The edge runs Warpgate 0.31.1 (was 0.30.4). It fixes an RDP issue, SSO logout by a plain link, SSH key offers that
  skipped lock-outs and self-service tickets that outlived their role, among others (GHSA-6g78-qqp6-mhcv). Its SSH
  client no longer offers SHA-1 key exchange unless a target allows insecure algorithms. It can match single sign-on
  by the identity provider's subject, which ReliKey uses once a lease carries the subject (#247). Upgrading: run the
  edge's compose again; Warpgate migrates its own database. The agent's live tests pass on 0.31.1.

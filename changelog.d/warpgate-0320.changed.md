- The edge runs Warpgate 0.32.0 (was 0.30.4). 0.32.0 caps connections that have not signed in yet
  (GHSA-crrq-jm9w-rv67, high) and bounds a VNC viewer's input (GHSA-rjg6-g84c-6286). 0.31.1, passed on the way, fixes
  an RDP issue, SSO logout by a plain link, SSH key offers that skipped lock-outs and self-service tickets that
  outlived their role, among others (GHSA-6g78-qqp6-mhcv). The SSH client no longer offers SHA-1 key exchange unless a
  target allows legacy algorithms. Warpgate can match single sign-on by the identity provider's subject, which ReliKey
  uses once a lease carries the subject (#247). An edge that already has users keeps its SSH host keys as they are;
  Warpgate makes a post-quantum one and leaves it off. Upgrading: run the edge's compose again; Warpgate migrates its
  own database. The agent's live tests pass on 0.32.0.

- A spare node in shadow mode (one that pins the site key) keeps its own Warpgate hardened: no self-service
  credentials, no password SSH, API tokens of at most an hour. Before, it only reported them until promoted. It still
  applies no lease. A node in shadow mode that is not a spare, such as a trial beside an existing bastion, still
  changes nothing.

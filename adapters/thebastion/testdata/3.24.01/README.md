# Recorded answers, The Bastion 3.24.01

Raw output of `--json-greppable --osh` commands, recorded on 2026-12-03 from `ovhcom/the-bastion:sandbox`
(`sha256:e2ebd9d0af81279ef18e71d841e54b39d40e0f66b02deb97bf88101386a74d42`) as an administrator account. Each file is
named after the command it answers, then the case; `adminSudo-<inner>-<case>` files answer the inner command through
adminSudo. Account, group and host names are the lab's throwaway ones.

One change from the recording: in `groupDelMember-ok.txt` the bastion's internal file path in the message is replaced
by `<allowkeeper file>` (the repository's public-text check refuses home paths). The adapter does not read messages.

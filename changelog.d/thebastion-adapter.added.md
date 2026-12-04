- The Bastion (OVHcloud) has an adapter, `relikey-thebastion` (adapters/thebastion, decision 0035): its own Go module
  and process behind `relikey-bastion-v1`, built and tested against The Bastion 3.24.01. A role is a group and a grant
  a guest access with a TTL to each of the group's servers, which the bastion ends by itself; open sessions are listed
  per account and closed by freezing the account. No single sign-on: people sign in with their lease's key, one key per
  account, placed when the account is made. Its gaps are listed in its README.

- The fleet's enrolment route counts presentations per source address and per slot before its fleet-wide cap, so
  one source can no longer keep every enrolment at 429.
- The core's README says to recreate the broker after emptying `broker-admin.env`: a running broker keeps the
  bootstrap admin's password in its environment until then.
- The core's front no longer serves dynamic client registration on the broker's name, beside the account console and
  SCIM.
- Once the fleet's officer registry is anchored, an edge listed in `fleet.json` that no officer has activated (by
  enrolment by code, or by approving its key rotation) has its reports refused and is shown as refused on the page;
  before the anchor it is shown as unanchored.

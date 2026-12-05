- The broker role as a contract (decision 0036): `model/broker-contract.yaml` lists what ReliKey and its clerk need from
  whoever signs people in (B1 to B17), with Keycloak's binding and the code each binding rests on. `check_model.py`
  fails when that code no longer holds the binding. Microsoft Entra ID's binding is recorded as a candidate, unverified
  until a tenant test. The reference page `docs/reference/broker-contract.md` is generated from it.

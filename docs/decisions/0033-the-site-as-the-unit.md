# 0033: The site as the unit: one appliance per site, the core as parent

- Status: accepted (maintainer, decide loop 2026-12-03), draft 2. Draft 1 also gave the site a local issuer; its red
  team and prior-art pass the same day showed that was the wrong mechanism, so cut-off access moved to 0034 (dormant
  leases) and this decision keeps only the deployment shape.
- Date: 2026-12-03
- Builds on: 0005 (a small edge and a shared core), 0013 (the witness on site), 0026 (tiers: the site relay,
  tighten-only), 0028 (the spare); the holistic review of 2026-12-03.
- Amends: 0005 point 1 (the recommended shape is one edge per site, not per system).

## Context
The holistic review of 2026-12-03 found the design heavy for the sites it serves and proposed making the site, not
the system, the unit. An edge already serves many targets (deploy/edge/targets.py): what changes is the recommended
shape and what the site's box also does, not the edge itself.

## Decision (proposed)
1. **One site appliance per site** runs the edge (Warpgate, the facade, the agent) for every system at the site, the
   site relay of 0026 point 4 (the cache of signed bundles and releases, store-and-forward of evidence, the witness of
   0013) and the dormant leases of 0034. The core is the parent: identity, the catalogue, policy, the officer registry,
   the evidence store and the fleet. The guides recommend this shape and stop recommending an edge per system.
2. **The blast radius is stated, not hidden.** The appliance holds Warpgate's full administration (0007), every
   target's credentials at the site, the unlock key and any break-glass material: its compromise is the site's. The
   assured profile (TPM) is recommended for it, and required for 0034's dormant leases.
3. **Two appliances where criticality is mixed.** A site whose systems differ in criticality, or that holds a live and
   a fallback service in one building (the 112 centre), keeps one appliance per zone (IEC 62443's zones and conduits),
   each with its own ceiling. The spare (0028) stays an option per appliance.
4. **The core stays one per organisation**, as 0005 says; a full site core (0026 point 4) stays the exception for
   long-isolated sites.

## Considered options
- **An edge per system** (the shape 0005 left open): more enrolments and boxes, no gain in isolation beyond what
  zones give.
- **A site issuer on the appliance** (draft 1): moved out; see 0034's considered options.

## Decided in the loop (2026-12-03)
5. **Evidence of absence comes from outside the appliance.** Root on the appliance could delete a wake record before
   rejoin, and a witness on the same box cannot prove a record is missing. Each wake proof carries the hardware key's
   signature counter; the core compares it with the counter of that key's next proof, so a gap shows a hidden wake.
   Where a site has a spare, it witnesses the active appliance's chain head (0013). Detection is partial with keys
   that keep one global counter or report zero: stated, not hidden.
6. **The assured profile is required where the appliance holds dormant or visit leases** (0007 already requires it
   for visit leases), and recommended everywhere else; a basic appliance still serves a site with connected access.

## Consequences
- The guides and the model describe the site appliance as the deployment unit; footprint.yaml's 1 GB board becomes
  the reference profile, the switch profile a stretch (its gap is past its date).
- 0005 point 1 amended.

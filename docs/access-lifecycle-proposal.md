# Access lifecycle: proposed synthetic pilot

Status: concrete proposal for the remaining phase-7/8 decisions, 10 September 2026.
This is not implemented, an accepted migration design, or executor activation.
The existing person-link pilot and cross-source approval guards remain unchanged.

## Pilot scope to confirm

Proposed first catalog item: one explicitly selected direct Keycloak realm role
for an active human provider account in the existing synthetic realm. Group-derived,
composite, cross-source and workload permissions are excluded until collection and
verification can distinguish their underlying grants. Catalog publication requires
a resource owner, eligible independent reviewer and operator, and a documented
verification method. No catalog item is enabled merely by importing a role.

Proposed defaults: seven-day requests, a thirty-day maximum, monthly review
campaigns, and manual fulfillment. These are pending product decisions, not policy
already enforced by Athena. Production identity authority and requested permission
subset must be approved separately.

## Terms and evidence boundaries

- An access request records the desired account, exact permission, reason and
  requested validity period. It does not establish access or approval.
- A validity period bounds approved intent. Its expiry creates correction work;
  it does not prove the provider removed access.
- An exception records an independently approved, time-bounded departure from a
  named control, with compensating controls and an owner. It cannot override an
  OPA denial or authorize a provider write.
- A campaign records a fixed review population and cutoff, including exclusions
  and unknown evidence. Its completion means all review items reached their
  specified review disposition, not that every correction was verified.

For example, if an operator reports removal on day seven but fresh collection
still finds the role, approved validity has ended and correction remains open.
A second group path prevents a claim of no effective access even if the direct
assignment is gone. A changed person link invalidates stale reviewer eligibility.

## Proposed persistence and API

Add forward-only migrations after design approval. All new tables have tenant
foreign keys, forced RLS, composite uniqueness and restricted runtime privileges.
Append-only events hold principal issuer/subject, expected revision, target digest,
policy version, event time and reason. Mutable projections contain only derived
status and revision; runtime cannot alter original targets or erase events.

| Aggregate | Evidence and projection | Proposed API |
|---|---|---|
| Catalog item | Versioned exact provider role, owner, eligibility, duration limits and collection coverage | Administrator publishes versions; tenant-scoped paginated read |
| Request | Exact catalog version and account/person binding; submitted, assigned, approved/rejected, cancelled events | Submit, inspect, assign, decide and cancel with expected revision |
| Fulfillment | Named operator and due date, externally authorized completion reference, fresh observation and outcome | Separate completion and verification endpoints; collection remains asynchronous |
| Exception | Named control/version, rationale, compensating controls, accountable owner, expiry | Propose, independently approve/reject, revoke and inspect |
| Campaign | Immutable population cutoff and per-account target snapshots, excluded/unknown counts, per-item review references | Preview population, launch exact preview, inspect progress and cancel |

Reuse eligible reviewer bindings and person-link revision checks. Do not route a
new grant request through the existing revoke-oriented review service without an
explicit action contract. The requester/target cannot approve their own request,
the operator differs from the approver, and administrative role does not erase
these boundaries. Old reviews and approvals retain their original meaning.

Campaign launch uses an idempotency key scoped to tenant and population digest;
concurrent launches cannot duplicate items. Recurrence creates a new campaign
with fresh evidence rather than reopening or rewriting an old campaign. Expiry
jobs use a durable key per validity/exception revision. Retry and process restart
must not duplicate correction cases. Reassignment, account departure, stale
evidence and changed links require reevaluation before any decision.

## Implementation sequence and acceptance

1. Confirm the role subset, durations, reviewer/operator ownership and recurrence.
2. Review the additive data/API/auth contract and migration against synthetic
   PostgreSQL; demonstrate RLS, immutable events and concurrency before UI rollout.
3. Implement catalog/request review and manual fulfillment with explicit observed
   outcomes; prove rejection, self-review, stale target and alternate-path cases.
4. Implement expiry/exception correction work and campaign snapshots. Exercise
   repeat delivery, crash recovery, paused campaigns and changed membership.
5. Complete signed-in keyboard/visual acceptance with separate synthetic actors.

Each step needs actual behavioral tests, PostgreSQL migration/drift checks, Rego
and security-gate checks, and a case evidence packet. A plan or passing unit tests
does not establish that these lifecycle features are complete.

## Separately authorized execution proposal

The first candidate automated action should be removal of one direct role from
one synthetic Keycloak account, only after the exact assignment collection
contract is demonstrated. Before implementing or activating it, confirm the
operation and environment, approver/executor ownership, approved credential scope,
kill switch and recovery authority. Existing read-only collector credentials must
remain read-only; a writer must be a separate adapter and runtime identity.

An execution envelope must bind tenant, immutable provider account and role IDs,
approved review/evidence/person-link revisions, action, expiry and idempotency key.
The executor revalidates before acting, records an ambiguous response as unknown,
and performs independent read-back before claiming success. Crash-after-success,
duplicate delivery, changed target, expired approval and alternate paths are
mandatory tests. No production endpoint or writer credential is selected here.

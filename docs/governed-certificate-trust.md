# Certificate verification through the selected TrustProfile

The native passport adapter resolves certificate policy from the active
PresentationPolicy's `trust_profile_id`. The active policy and its deployment
organization are captured in one runtime snapshot. A successful result carries
the exact profile reference, organization, purpose, effective-policy digest, and
trust-material digest returned by Core. The presentation-policy evaluator accepts
this as profile evidence only when the protocol and certificate chain succeed and
the returned provenance matches the resolved policy.

The certificate-policy contract is proposed in
[Marty-Protocol/Marty-Protocol#52](https://github.com/Marty-Protocol/Marty-Protocol/pull/52).
Source qualification uses the proposal's reviewed immutable revision.

## Selection and owner binding

For passport scans the kiosk reads the current canonical owner response
from `GET /v1/presentation-policies/{id}`. It retains that raw document, checks its
active status and deployment organization, and projects supported requirements
into Core's `ServicePresentationPolicy`. Core evaluates the actual adapter facts;
the kiosk does not implement a second claim/constraint evaluator.

The supported local policy has inline `required_claims`, one global
`trust_profile_id`, and optionally the owner's equivalent `protocol-inline`
`credential_requirements` entry for the public `ICAO_EMRTD` format. Its requirement may repeat
the global profile ID. The public wire fixture at
`crates/marty-sync/tests/fixtures/canonical-passport-policy.json` demonstrates
this ordinary owner response, including its display and version metadata.
The requirement must explicitly select `ICAO_EMRTD`. A policy whose owner
generated the default `MDOC` requirement needs migration; an accepted type label
such as `emrtd` does not change the requirement's authenticated payload format.
The adapter currently projects only `credential_format: ICAO_EMRTD` as a claim.
It does not manufacture `document_type: passport`, a holder name, or document
expiry from the scan label. Requirements for these values fail until Core
provides the corresponding authenticated DG1/MRZ claims.

Canonical `ICAO_DTC` requires an ASN.1 DER `DTCContentInfo` payload. The current
DTC helper accepts a legacy JSON representation and cannot establish that
format. Governed native DTC scans therefore fail explicitly before policy
resolution. The JSON helper and its fixture tools remain available for legacy
compatibility checks; they do not satisfy the canonical public format. This
branch does not invent a custom format alias or reinterpret JSON as ASN.1.

Multiple credentials, alternatives, conflicting requirement-level profiles,
catalog-template identity, holder/presentation proofs, linked compliance or
prerequisite authority, and unavailable issuance/status freshness fail explicitly.
Predicate rules are passed to Core, which rejects required authenticated predicate
proofs it cannot evaluate. A raw-value fallback is governed by the policy's
explicit predicate fallback. Unknown future policy controls also fail closed.

Deployment synchronization must supply `organization_id`. Legacy deployment
caches without that field require a successful refresh before certificate
verification. Native device synchronization now requires the same authenticated
owner transport and access token as profile reads. Replacing a device assignment
also replaces or clears its prior deployment, organization, lane, and selected
defaults. The organization is never
inferred from the fetched TrustProfile.

An already provisioned `deployment_profile_id` is refreshed through
`GET /v1/deployment-profiles/{id}`. The owner must report an active deployment,
and its selected default/lane policy must belong to `presentation_policy_ids`.
A configured lane must belong to that deployment and contain the configured
device ID in its owner-reported assignment list. Without a lane selector, the
owner must report exactly one lane containing that device; absent or ambiguous
membership is rejected. The owner assignment is required even when the
deployment has a default policy. Local IDs are selectors, not device-authentication
evidence. The current owner API has no device-to-deployment
configuration lookup corresponding to the retired kiosk `/api/v1/devices/{id}/config`
route. A completely unprovisioned device therefore fails with a deployment
bootstrap error; this change does not manufacture an assignment or introduce a
new fleet authority endpoint.

The selected profile is read from the existing authenticated owner resource
`GET /v1/trust-profiles/{id}`, under the configured `MARTY_API_ENDPOINT` prefix.
The same owner is queried at `GET /v1/trust-profiles/{id}/issuers`, and its
relationship list must be empty. This separate authorized response establishes
that the kiosk is not omitting owner issuer-relationship obligations; the profile
digest alone does not prove that absence. A nonempty, malformed, or denied
relationship response fails verification and invalidates the earlier cache.
The request requires `MARTY_SYNC_ACCESS_TOKEN`, uses HTTPS except for loopback
development, and does not follow redirects. Both the profile ID and its
organization must match the independently selected deployment context. The
governed profile transport is native-only; portable browser builds return an
explicit unsupported error for this transport.

The raw owner JSON is retained for Core's strict duplicate-member validation.
The existing profile reference is content-addressed: `content_digest` is
`sha256:<64 hexadecimal characters>` and `version` is the same 64 characters
without the prefix. A digest records the evaluated content; it is not a substitute
for authentication of the owner read.

## Profile migration

Governed certificate profiles use the existing top-level
`min_key_size_rsa`, `min_key_size_ec`, `require_key_usage`, `max_chain_depth`, and
`allow_self_signed` controls. Core applies their documented protocol defaults
when omitted. Migration requires an explicit closed `certificate_policy` object:

| Field | Explicit choices |
| --- | --- |
| `trust_anchor_validity` | `SUPPLIED_ONLY` or `ALWAYS` |
| `trust_anchor_constraints` | `SUPPLIED_ONLY` or `ALWAYS` |
| `direct_pin_self_signature` | `REQUIRE` or `NOT_REQUIRED` |

Core owns these semantics. This certificate consumer requires
`require_key_usage: true`; `false` produces an unsupported-policy error before
verification. The owner must explicitly update the selected profile to use this
consumer. Stored values and other consumers' JWK behavior are unchanged; the
kiosk never silently promotes `false` to `true`. Chain depth counts the complete
selected path, including a configured anchor omitted by the presenter. Direct
certificate pins identify the complete target DER; allowing a self-issued target
never establishes trust on its own.

This integration targets the next Marty Core minor release (`0.3`). Core's generic
certificate API adopts upstream certval's requirement for KeyUsage on
intermediate CAs. Deployment remains gated on checking the actual supported
attestation and status-list chains; a direct-root passport fixture does not
establish compatibility for those separate consumers.

The supported initial sources are inline certificate material in `ROOT_CA` and
`PINNED_ISSUER` sources. Unresolved external registries fail with a configuration
error. Credential-supplied anchors and the unscoped local CSCA store cannot supply
authority to the governed adapters. Profile issuer allow/deny lists, issuer
relationships, or a linked owner authorization policy also fail explicitly on
the kiosk, because it has no evaluator for those TrustProfile obligations.

Time, algorithms, and revocation remain in the existing TrustProfile fields.
For passport passive authentication alone, `time_policy.require_not_before` and
`time_policy.require_expiration` must explicitly be `false`: this adapter does not
extract authenticated credential validity timestamps, and it does not treat a
signer certificate's dates as passport validity. A required credential-age or
freshness check without authenticated issuance evidence fails. Certificate
validity is still enforced according to the selected certificate policy.

Current credential status and certificate revocation are separate obligations.
The document signer's certificate status never becomes a passport lifecycle
status in Core's presentation-policy facts. This adapter reports the latter as
unknown because it has no authenticated passport-status source.
Required checks fail when the configured evidence is unavailable. A permitted
soft failure remains unknown/unchecked and its warning is returned. Network
connectivity alone never proves that a live revocation check occurred.

## Offline behavior

The existing encrypted application database stores the canonical PresentationPolicy
and both TrustProfile owner responses with their digests, source, organization,
selected IDs, and fetch times. Offline
reuse verifies every binding and the deployment's `offline_cache_ttl_hours`;
future timestamps, zero TTL, changed content, and expired records fail. Core
independently enforces the profile's time and revocation-evidence requirements.
Credential freshness is not reinterpreted as the profile-cache TTL.

`Online` deployments require an owner read. `Hybrid` deployments use a valid
cache when the connectivity state is offline; a failed online read is returned
as an error rather than automatically becoming cache success. `Offline`
deployments use a valid cache. Explicit device synchronization can provision the
selected canonical policy and profile cache even for an offline deployment.
Deployment cache limits are currently stored in whole hours; an additional
`environment_config.offline_cache_ttl_seconds` limit must have whole-hour precision
and the stricter of the two configured limits applies.

An authoritative 401, 403, 404, or 410, a malformed owner response, or a nonempty
issuer-relationship list removes the selected cached profile. A
newly read inactive or unsupported owner document replaces the old cache before
resolution, so its previous active revision cannot remain usable offline.

## Focused regression coverage

Tests exercise owner/organization/profile mismatches, changed cache content and
TTL boundaries, authenticated owner routing, deployment reassignment, unsupported
requirement-level selection, exact success provenance, and a signed passport
fixture through the governed adapter. These source tests must run against the
pinned Core revision containing the governed certificate APIs; the dependency
pin and lockfile are part of the integration change.

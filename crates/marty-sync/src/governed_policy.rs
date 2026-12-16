//! Current owner PresentationPolicy intake for a single offline certificate scan.
//! This module projects the public wire contract; Core owns policy evaluation.

use crate::{http::SyncHttpClient, normalize_trust_profile_endpoint, SyncError};
use chrono::{DateTime, Utc};
use marty_verification::{
    governance::{canonical_digest_json, ProfileReference},
    policy::{service::*, validate_service_policy},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedPresentationPolicy {
    source: String,
    organization_id: String,
    policy_id: String,
    fetched_at: DateTime<Utc>,
    content_digest: String,
    document: String,
}

impl CachedPresentationPolicy {
    fn from_owner(
        source: String,
        organization_id: &str,
        policy_id: &str,
        document: String,
    ) -> Result<Self, SyncError> {
        let content_digest = canonical_digest_json(&document).map_err(SyncError::ParseError)?;
        let value: Value =
            serde_json::from_str(&document).map_err(|e| SyncError::ParseError(e.to_string()))?;
        if organization_id.is_empty()
            || policy_id.is_empty()
            || value["id"].as_str() != Some(policy_id)
            || value["organization_id"].as_str() != Some(organization_id)
        {
            return Err(SyncError::ParseError("PresentationPolicy does not match the selected deployment organization and policy ID".into()));
        }
        Ok(Self {
            source,
            organization_id: organization_id.into(),
            policy_id: policy_id.into(),
            fetched_at: Utc::now(),
            content_digest,
            document,
        })
    }
    pub fn source(&self) -> &str {
        &self.source
    }
    pub fn organization_id(&self) -> &str {
        &self.organization_id
    }
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }
    pub fn selected_trust_profile_id(&self) -> Result<String, SyncError> {
        let owner: OwnerPolicy = serde_json::from_str(&self.document)
            .map_err(|e| SyncError::ParseError(e.to_string()))?;
        if owner.status != "active" {
            return Err(SyncError::ParseError(
                "Selected PresentationPolicy is not active".into(),
            ));
        }
        owner
            .trust_profile_id
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                SyncError::ParseError("Selected policy has no global TrustProfile".into())
            })
    }
    pub fn validate_cached_binding(
        &self,
        source: &str,
        organization_id: &str,
        policy_id: &str,
        now: DateTime<Utc>,
        ttl_hours: u32,
    ) -> Result<(), SyncError> {
        if self.source != source
            || self.organization_id != organization_id
            || self.policy_id != policy_id
            || canonical_digest_json(&self.document).map_err(SyncError::ParseError)?
                != self.content_digest
        {
            return Err(SyncError::ParseError(
                "Cached PresentationPolicy binding changed".into(),
            ));
        }
        let value: Value = serde_json::from_str(&self.document)
            .map_err(|e| SyncError::ParseError(e.to_string()))?;
        if value["id"].as_str() != Some(policy_id)
            || value["organization_id"].as_str() != Some(organization_id)
        {
            return Err(SyncError::ParseError(
                "Cached PresentationPolicy owner changed".into(),
            ));
        }
        let age = now.signed_duration_since(self.fetched_at);
        if ttl_hours == 0
            || age < chrono::Duration::zero()
            || age >= chrono::Duration::hours(i64::from(ttl_hours))
        {
            return Err(SyncError::ParseError(
                "Cached PresentationPolicy is stale; synchronize the selected policy".into(),
            ));
        }
        Ok(())
    }
    pub fn resolve_for_certificate(
        &self,
        format: &str,
    ) -> Result<ResolvedPresentationPolicy, SyncError> {
        let owner: OwnerPolicy = serde_json::from_str(&self.document).map_err(|e| {
            SyncError::ParseError(format!("Unsupported owner PresentationPolicy: {e}"))
        })?;
        let reference = ProfileReference {
            id: self.policy_id.clone(),
            version: owner.version.to_string(),
            content_digest: self.content_digest.clone(),
        };
        let policy = owner.into_core(format).map_err(SyncError::ParseError)?;
        Ok(ResolvedPresentationPolicy { reference, policy })
    }
}

#[derive(Clone, Debug)]
pub struct ResolvedPresentationPolicy {
    reference: ProfileReference,
    policy: ServicePresentationPolicy,
}
impl ResolvedPresentationPolicy {
    pub fn reference(&self) -> &ProfileReference {
        &self.reference
    }
    pub fn policy(&self) -> &ServicePresentationPolicy {
        &self.policy
    }
    pub fn trust_profile_id(&self) -> &str {
        self.policy
            .trust_profile_id
            .as_deref()
            .expect("resolved profile is selected")
    }
}

pub struct GovernedPolicySyncProvider {
    source: String,
    http: SyncHttpClient,
}
impl GovernedPolicySyncProvider {
    pub fn new(endpoint: String, token: String) -> Result<Self, SyncError> {
        if token.is_empty() {
            return Err(SyncError::NetworkError(
                "Authenticated policy synchronization requires an access token".into(),
            ));
        }
        let source = normalize_trust_profile_endpoint(&endpoint)?;
        let http = SyncHttpClient::new_governed(source.clone(), token)?;
        Ok(Self { source, http })
    }
    pub async fn fetch_selected(
        &self,
        organization_id: &str,
        policy_id: &str,
    ) -> Result<CachedPresentationPolicy, SyncError> {
        let document = self
            .http
            .get_document(
                &["v1", "presentation-policies", policy_id],
                "selected PresentationPolicy",
            )
            .await?;
        CachedPresentationPolicy::from_owner(
            self.source.clone(),
            organization_id,
            policy_id,
            document,
        )
    }
}

// The public owner response has presentation/display metadata in addition to
// the kernel contract. Every security-relevant field is either projected or
// explicitly rejected; future unknown controls fail closed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerPolicy {
    id: String,
    organization_id: String,
    name: String,
    status: String,
    version: u64,
    #[serde(default)]
    required_claims: Vec<OwnerClaim>,
    #[serde(default)]
    accepted_credential_types: Vec<String>,
    #[serde(default)]
    credential_requirements: Vec<OwnerRequirement>,
    #[serde(default)]
    alternative_requirements: Vec<Value>,
    trust_profile_id: Option<String>,
    holder_binding: OwnerHolder,
    freshness: Option<OwnerFreshness>,
    issuer_constraints: Option<Value>,
    compliance_profile_id: Option<Value>,
    prerequisite_evidence_profile: Option<Value>,
    #[serde(default)]
    supported_circuits: Vec<String>,
    #[serde(default)]
    fallback_policy: ServicePredicateFallback,
    #[serde(default)]
    presentation_proof_required: bool,
    // Selection/display controls do not change a single credential's decision.
    #[serde(rename = "prefer_predicates")]
    _prefer_predicates: bool,
    #[serde(rename = "credential_ranking_strategy")]
    _ranking: String,
    #[serde(rename = "credential_ranking_weights")]
    _weights: Option<Value>,
    #[serde(rename = "description")]
    _description: Option<String>,
    #[serde(rename = "purpose")]
    _purpose: Option<String>,
    #[serde(rename = "display_metadata")]
    _display: Option<Value>,
    #[serde(rename = "policy_revision")]
    _revision: Option<Value>,
    #[serde(rename = "created_at")]
    _created_at: String,
    #[serde(rename = "updated_at")]
    _updated_at: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerHolder {
    required: bool,
    binding_methods: Option<Value>,
    proof_profiles: Option<Value>,
    proof_freshness: Option<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerFreshness {
    max_age_seconds: Option<u64>,
    #[serde(default)]
    require_not_revoked: bool,
    revocation_grace_seconds: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerClaim {
    claim_name: String,
    credential_type: Option<String>,
    value_constraint: Option<Value>,
    predicate_spec: Option<Value>,
}
impl OwnerClaim {
    fn into_core(self) -> ServiceRequestedClaim {
        let constraints = self
            .value_constraint
            .map(|value| ServiceClaimConstraint {
                claim_name: self.claim_name.clone(),
                constraint_type: ServiceConstraintType::Equals,
                value: Some(value),
            })
            .into_iter()
            .collect();
        ServiceRequestedClaim {
            claim_name: self.claim_name,
            credential_type: self.credential_type,
            required: true,
            selective_disclosure: true,
            accept_derived: true,
            predicate_spec: self.predicate_spec,
            constraints,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerRequestedClaim {
    claim_name: String,
    required: bool,
    selective_disclosure: bool,
    accept_derived: bool,
    predicate_spec: Option<Value>,
    constraints: Vec<OwnerConstraint>,
    description: Option<String>,
    #[serde(rename = "display_name")]
    _display: String,
}
impl OwnerRequestedClaim {
    fn into_core(self) -> ServiceRequestedClaim {
        ServiceRequestedClaim {
            credential_type: self
                .description
                .as_deref()
                .and_then(|text| text.strip_prefix("credential_type:"))
                .map(str::to_owned),
            claim_name: self.claim_name,
            required: self.required,
            selective_disclosure: self.selective_disclosure,
            accept_derived: self.accept_derived,
            predicate_spec: self.predicate_spec,
            constraints: self
                .constraints
                .into_iter()
                .map(|c| ServiceClaimConstraint {
                    claim_name: c.claim_name,
                    constraint_type: c.constraint_type,
                    value: c.value,
                })
                .collect(),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerConstraint {
    claim_name: String,
    constraint_type: ServiceConstraintType,
    value: Option<Value>,
    #[serde(rename = "description")]
    _description: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerRequirement {
    credential_template_id: String,
    required: bool,
    credential_payload_format: String,
    requested_claims: Vec<OwnerRequestedClaim>,
    trust_profile_id: Option<String>,
    max_age_seconds: Option<u64>,
    require_fresh_issuance: bool,
    expected_securing_profile: Option<Value>,
    #[serde(rename = "display_name")]
    _display: String,
    #[serde(rename = "description")]
    _description: Option<String>,
}

impl OwnerPolicy {
    fn into_core(self, format: &str) -> Result<ServicePresentationPolicy, String> {
        if format == "dtc" {
            return Err("Canonical ICAO_DTC requires ASN.1 DER DTCContentInfo; this verifier's legacy JSON adapter does not implement that encoding".into());
        }
        if format != "emrtd" {
            return Err("Governed local certificate policy supports ICAO_EMRTD only".into());
        }
        if self.status != "active" || self.version == 0 {
            return Err("Selected PresentationPolicy must be active and versioned".into());
        }
        if !self.alternative_requirements.is_empty() || self.credential_requirements.len() > 1 {
            return Err(
                "This verifier cannot establish alternative or multiple credential requirements"
                    .into(),
            );
        }
        if self.holder_binding.required
            || self.presentation_proof_required
            || self.holder_binding.binding_methods.is_some()
            || self.holder_binding.proof_profiles.is_some()
            || self.holder_binding.proof_freshness.is_some()
        {
            return Err(
                "The certificate adapter cannot establish the configured holder/presentation proof"
                    .into(),
            );
        }
        if self.issuer_constraints.is_some()
            || self.compliance_profile_id.is_some()
            || self.prerequisite_evidence_profile.is_some()
        {
            return Err("The selected policy requires unavailable issuer, compliance or prerequisite authority".into());
        }
        if self.freshness.as_ref().is_some_and(|f| {
            f.max_age_seconds.is_some()
                || f.require_not_revoked
                || f.revocation_grace_seconds.is_some()
        }) {
            return Err(
                "The local adapter cannot establish PresentationPolicy issuance/status freshness"
                    .into(),
            );
        }
        let profile = self
            .trust_profile_id
            .filter(|id| !id.is_empty())
            .ok_or("The selected PresentationPolicy must select a global TrustProfile")?;
        let claims: Vec<_> = self
            .required_claims
            .into_iter()
            .map(OwnerClaim::into_core)
            .collect();
        if claims.is_empty() {
            return Err("Local certificate policy requires authenticated inline claims; catalog template identity is unavailable".into());
        }
        let (claims, payload_format) = if let Some(requirement) =
            self.credential_requirements.into_iter().next()
        {
            let template_is_inline = requirement.credential_template_id == "protocol-inline"
                || self.accepted_credential_types.first()
                    == Some(&requirement.credential_template_id);
            if !template_is_inline
                || !requirement.required
                || requirement.expected_securing_profile.is_some()
            {
                return Err("The certificate adapter cannot establish the requested catalog/securing profile".into());
            }
            if requirement
                .trust_profile_id
                .as_ref()
                .is_some_and(|id| id != &profile)
            {
                return Err("Requirement-level TrustProfile overrides are unsupported by this local adapter".into());
            }
            if requirement.max_age_seconds.is_some() || requirement.require_fresh_issuance {
                return Err(
                    "The local adapter cannot establish requirement issuance freshness".into(),
                );
            }
            if requirement.credential_payload_format != "ICAO_EMRTD" {
                return Err(
                    "The selected requirement does not authorize this credential format".into(),
                );
            }
            let requested: Vec<_> = requirement
                .requested_claims
                .into_iter()
                .map(OwnerRequestedClaim::into_core)
                .collect();
            if serde_json::to_value(&requested).map_err(|e| e.to_string())?
                != serde_json::to_value(&claims).map_err(|e| e.to_string())?
            {
                return Err("Inline credential requirement and required_claims disagree".into());
            }
            (requested, Some(requirement.credential_payload_format))
        } else {
            (claims, None)
        };
        let policy = ServicePresentationPolicy {
            id: self.id.clone(),
            name: self.name,
            organization_id: self.organization_id,
            credential_requirements: vec![ServiceCredentialRequirement {
                id: format!("{}:inline", self.id),
                credential_template_id: String::new(),
                required: true,
                credential_payload_format: payload_format,
                requested_claims: claims,
                trust_profile_id: Some(profile.clone()),
                max_age_seconds: None,
                require_fresh_issuance: false,
            }],
            alternative_requirements: vec![],
            trust_profile_id: Some(profile),
            fallback_policy: self.fallback_policy,
            supported_circuits: self.supported_circuits,
            accepted_credential_types: self.accepted_credential_types,
            holder_binding: ServiceHolderBinding::default(),
            freshness: None,
            issuer_constraints: None,
            allowed_issuers: vec![],
            single_presentation: true,
            presentation_proof_required: false,
        };
        validate_service_policy(&policy).map_err(|e| e.to_string())?;
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const POLICY: &str = "00000000-0000-0000-0000-000000000001";
    const ORG: &str = "00000000-0000-0000-0000-000000000002";
    const PROFILE: &str = "00000000-0000-0000-0000-000000000003";
    const WIRE: &str = include_str!("../tests/fixtures/canonical-passport-policy.json");

    fn cached(document: String) -> CachedPresentationPolicy {
        CachedPresentationPolicy::from_owner("https://owner.example/".into(), ORG, POLICY, document)
            .unwrap()
    }

    // This is a policy-kernel boundary fixture, not a claim to verify a signed
    // passport here. Native adapter tests establish the cryptographic facts.
    #[test]
    fn canonical_owner_inline_policy_uses_core_and_actual_profile_facts() {
        let selected = cached(WIRE.into())
            .resolve_for_certificate("emrtd")
            .unwrap();
        assert_eq!(selected.trust_profile_id(), PROFILE);
        assert_eq!(selected.reference().version, "1");
        let request = json!({
            "policy": selected.policy(),
            "credentials": [{
                "credential_id":"verified-passport", "credential_template_ids":[], "credential_types":["emrtd"],
                "credential_format":"ICAO_EMRTD", "claims":{"credential_format":"ICAO_EMRTD"}, "issuer_id":"verified-dsc-subject",
                "signature_verified":true, "trust_profile_verified":true, "trust_profile_id":PROFILE,
                "compliance_statuses":[], "accreditations":[], "credential_status":"unknown", "warnings":[]
            }],
            "evaluation_time_epoch_seconds":1797120000, "presentation_verified":false,
            "holder_binding_verified":false, "challenge_verified":false, "audience_verified":false,
            "replay_check_verified":false, "presentation_count":1
        });
        let evaluate =
            |value: Value| evaluate_service_policy(serde_json::from_value(value).unwrap()).unwrap();
        assert_eq!(evaluate(request.clone()).decision, ServiceDecision::Allow);
        let mut wrong_profile = request.clone();
        wrong_profile["credentials"][0]["trust_profile_id"] = json!("other-profile");
        assert_eq!(evaluate(wrong_profile).decision, ServiceDecision::Deny);
        let mut missing_claim = request;
        missing_claim["credentials"][0]["claims"] = json!({});
        assert_eq!(evaluate(missing_claim).decision, ServiceDecision::Deny);
    }

    #[test]
    fn unsupported_owner_obligations_are_rejected_before_local_verification() {
        for (pointer, value) in [
            ("/alternative_requirements", json!([{}])),
            ("/holder_binding/required", json!(true)),
            ("/issuer_constraints", json!({"min_trust_level":1})),
            ("/freshness/require_not_revoked", json!(true)),
            (
                "/credential_requirements/0/trust_profile_id",
                json!("other-profile"),
            ),
            (
                "/credential_requirements/0/credential_template_id",
                json!("00000000-0000-0000-0000-000000000004"),
            ),
            (
                "/credential_requirements/0/require_fresh_issuance",
                json!(true),
            ),
            (
                "/credential_requirements/0/credential_payload_format",
                json!("MDOC"),
            ),
            (
                "/credential_requirements/0/requested_claims/0/constraints/0/value",
                json!("different"),
            ),
            ("/status", json!("suspended")),
        ] {
            let mut document: Value = serde_json::from_str(WIRE).unwrap();
            if let Some(slot) = document.pointer_mut(pointer) {
                *slot = value;
            } else {
                document[pointer.trim_start_matches('/')] = value;
            }
            assert!(
                cached(document.to_string())
                    .resolve_for_certificate("emrtd")
                    .is_err(),
                "{pointer}"
            );
        }
        let mut future: Value = serde_json::from_str(WIRE).unwrap();
        future["unrecognized_authorization_gate"] = json!(true);
        assert!(cached(future.to_string())
            .resolve_for_certificate("emrtd")
            .is_err());
        assert!(cached(WIRE.into()).resolve_for_certificate("dtc").is_err());
    }

    #[test]
    fn canonical_policy_cache_is_scoped_and_expires() {
        let record = cached(WIRE.into());
        assert!(record
            .validate_cached_binding("https://owner.example/", ORG, POLICY, record.fetched_at, 1)
            .is_ok());
        for (source, org, id, now) in [
            ("https://other.example/", ORG, POLICY, record.fetched_at),
            (
                "https://owner.example/",
                "other-org",
                POLICY,
                record.fetched_at,
            ),
            (
                "https://owner.example/",
                ORG,
                "other-policy",
                record.fetched_at,
            ),
            (
                "https://owner.example/",
                ORG,
                POLICY,
                record.fetched_at + chrono::Duration::hours(1),
            ),
        ] {
            assert!(record
                .validate_cached_binding(source, org, id, now, 1)
                .is_err());
        }
        assert!(CachedPresentationPolicy::from_owner(
            "https://owner.example/".into(),
            "other-org",
            POLICY,
            WIRE.into()
        )
        .is_err());
    }
}

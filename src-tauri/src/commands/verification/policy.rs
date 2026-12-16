//! Bind the configured policy to protocol-verified facts and delegate decisions to Core.

use crate::commands::profile_sync::{
    sync_selected_presentation_policy, sync_selected_trust_profile,
};
use crate::runtime_config::ConfigSnapshot;
use marty_sync::{normalize_trust_profile_endpoint, ResolvedPresentationPolicy};
use marty_verification::certificate_policy::{
    resolve_certificate_policy_json, CertificatePolicyContext, CertificatePolicyProvenance,
    ResolvedCertificatePolicy,
};
use marty_verification::governance::ProfileReference;
use marty_verification::policy::service::{
    evaluate_service_policy, CredentialLifecycleStatus, ServiceDecision,
    ServicePolicyEvaluationRequest, VerifiedCredentialFacts,
};
use marty_verification::policy::{PolicyEvaluationInput, PolicyEvaluationResult, PolicyEvaluator};

use super::{
    AppError, AppResult, AppState, HashMap, PresentationPolicy, RevocationStatus, Value,
    VerificationResult, VerificationStatus,
};

pub(super) enum ActivePresentationPolicy {
    Legacy(PresentationPolicy),
    Governed(ResolvedPresentationPolicy),
}
impl ActivePresentationPolicy {
    pub(super) fn certificate_trust_profile_id(&self) -> AppResult<&str> {
        match self {
            Self::Governed(policy) => Ok(policy.trust_profile_id()),
            Self::Legacy(_) => Err(AppError::Config(
                "Certificate verification requires the canonical owner PresentationPolicy".into(),
            )),
        }
    }
}

/// Resolve the active policy from one runtime-configuration snapshot. A policy
/// accepting the same format is not a substitute for the configured policy.
pub(super) async fn load_active_policy(
    state: &AppState,
    format: &str,
    is_online: bool,
) -> AppResult<(ActivePresentationPolicy, ConfigSnapshot)> {
    let configuration = state.runtime_config.snapshot().await;
    if format == "dtc" {
        return Err(AppError::Verification("Canonical ICAO_DTC requires ASN.1 DER DTCContentInfo; the available legacy JSON adapter cannot satisfy the selected public format".into()));
    }
    if format == "emrtd" {
        let org = configuration
            .organization_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                AppError::Config(
                    "Synchronize the provisioned deployment before certificate verification".into(),
                )
            })?;
        let id = configuration.active_policy_id.as_deref().filter(|id| configuration.presentation_policy_ids.iter().any(|allowed| allowed.as_str() == *id)).ok_or_else(|| AppError::Config("The active policy must belong to the synchronized deployment presentation_policy_ids".into()))?;
        let endpoint =
            std::env::var("MARTY_API_ENDPOINT").unwrap_or_else(|_| "http://localhost:8000".into());
        let source = normalize_trust_profile_endpoint(&endpoint)?;
        let document = if configuration.network_mode == "Offline" || !is_online {
            if configuration.network_mode == "Online" {
                return Err(AppError::Offline(
                    "The deployment requires an online PresentationPolicy owner read".into(),
                ));
            }
            let cached = state.storage.get_governed_presentation_policy(&source, org, id).await?.ok_or_else(|| AppError::Config("Synchronize the selected canonical PresentationPolicy before offline verification".into()))?;
            cached.validate_cached_binding(
                &source,
                org,
                id,
                chrono::Utc::now(),
                configuration.offline_cache_ttl_hours,
            )?;
            cached
        } else {
            let token = std::env::var("MARTY_SYNC_ACCESS_TOKEN").unwrap_or_default();
            sync_selected_presentation_policy(&state.storage, &source, &token, org, id).await?
        };
        let policy = document.resolve_for_certificate(format)?;
        return Ok((ActivePresentationPolicy::Governed(policy), configuration));
    }
    let policies = state
        .storage
        .get_presentation_policies(configuration.deployment_profile_id.as_deref())
        .await
        .map_err(|error| AppError::Config(error.to_string()))?;

    let policy = select_active_policy(configuration.active_policy_id.as_deref(), policies)?;
    Ok((ActivePresentationPolicy::Legacy(policy), configuration))
}

/// Resolve the saved policy's selected profile inside the same deployment snapshot.
/// This never accepts trust configuration from the scan payload or an unscoped store.
pub(super) async fn load_active_certificate_policy(
    state: &AppState,
    profile_id: &str,
    configuration: &ConfigSnapshot,
    is_online: bool,
) -> AppResult<ResolvedCertificatePolicy> {
    let organization_id = configuration.organization_id.as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::Config(
            "Synchronize the deployment profile to establish its organization before certificate verification".into(),
        ))?;
    if profile_id.is_empty() {
        return Err(AppError::Config(
            "The active policy must select a TrustProfile".into(),
        ));
    }
    let endpoint =
        std::env::var("MARTY_API_ENDPOINT").unwrap_or_else(|_| "http://localhost:8000".into());
    let source = normalize_trust_profile_endpoint(&endpoint)?;
    let use_cache = configuration.network_mode == "Offline" || !is_online;
    let profile = if use_cache {
        if configuration.network_mode == "Online" {
            return Err(AppError::Offline(
                "The deployment requires an online trust profile read".into(),
            ));
        }
        let cached = state.storage.get_certificate_trust_profile(&source, organization_id, profile_id)
            .await?
            .ok_or_else(|| AppError::Config(
                "Synchronize the selected TrustProfile from its owner before offline certificate verification".into(),
            ))?;
        cached.validate_cached_binding(
            &source,
            organization_id,
            profile_id,
            chrono::Utc::now(),
            configuration.offline_cache_ttl_hours,
        )?;
        cached
    } else {
        let token = std::env::var("MARTY_SYNC_ACCESS_TOKEN").unwrap_or_default();
        sync_selected_trust_profile(&state.storage, &source, &token, organization_id, profile_id)
            .await?
    };
    let version = profile
        .content_digest()
        .strip_prefix("sha256:")
        .ok_or_else(|| AppError::Config("TrustProfile digest has an unsupported format".into()))?;
    let context = CertificatePolicyContext {
        organization_id: organization_id.into(),
        purpose: "CREDENTIAL_ISSUER".into(),
        profile: ProfileReference {
            id: profile_id.into(),
            version: version.into(),
            content_digest: profile.content_digest().into(),
        },
    };
    let resolved =
        resolve_certificate_policy_json(profile.document(), context).map_err(|error| {
            AppError::Config(format!(
                "Selected TrustProfile cannot govern this certificate verification: {error}"
            ))
        })?;
    resolved.require_no_external_authorization().map_err(|error| {
        AppError::Config(format!(
            "Selected TrustProfile requires an owner authorization evaluator unavailable on this verifier: {error}"
        ))
    })?;
    Ok(resolved)
}

/// Provenance is positive trust evidence only after the adapter has succeeded
/// under exactly the resolved profile, effective policy, and trust material.
pub(super) fn validated_certificate_provenance(
    protocol_valid: bool,
    chain_valid: bool,
    actual: Option<CertificatePolicyProvenance>,
    expected: &CertificatePolicyProvenance,
) -> AppResult<Option<CertificatePolicyProvenance>> {
    if !protocol_valid || !chain_valid {
        return Ok(None);
    }
    match actual {
        Some(actual) if actual == *expected => Ok(Some(actual)),
        _ => Err(AppError::Verification(
            "Certificate verification did not establish the selected TrustProfile binding".into(),
        )),
    }
}

fn select_active_policy(
    active_policy_id: Option<&str>,
    policies: Vec<PresentationPolicy>,
) -> AppResult<PresentationPolicy> {
    let active_policy_id = active_policy_id
        .filter(|id| !id.is_empty())
        .ok_or_else(|| AppError::Config("No active presentation policy is configured".into()))?;
    let mut selected = policies
        .into_iter()
        .filter(|policy| policy.id == active_policy_id);
    let policy = selected.next().ok_or_else(|| {
        AppError::Config(format!(
            "Active presentation policy {active_policy_id} is unavailable for this deployment profile"
        ))
    })?;
    if selected.next().is_some() {
        return Err(AppError::Config(format!(
            "Active presentation policy {active_policy_id} is ambiguous"
        )));
    }
    Ok(policy)
}

/// Project only facts established by a successful protocol adapter. In
/// particular, request labels, display timestamps, online connectivity and the
/// placeholder biometric adapters do not prove policy requirements.
fn verified_policy_input(
    result: &VerificationResult,
    evaluation_time_epoch_seconds: u64,
) -> PolicyEvaluationInput {
    let mut credential_types = Vec::new();
    let mut claims = HashMap::new();
    let mut presentation_count = 0;

    if result.status == VerificationStatus::Valid {
        // Take protocol evidence from the verified adapter details.
        let protocol = if result.emrtd_details.is_some() {
            Some("emrtd")
        } else if result.dtc_details.is_some() {
            Some("dtc")
        } else if result.open_badge_details.is_some() {
            Some("open-badge")
        } else {
            None
        };
        if let Some(protocol) = protocol {
            credential_types.push(protocol.to_owned());
            presentation_count = 1;
        }
        if let Some(values) = result.disclosed_claims.as_object() {
            claims.extend(values.clone());
        }
        // Open Badge display claims intentionally contain only a small summary.
        // Core's normalized subject contains the authenticated claim values.
        if let Some(subject) = result
            .open_badge_details
            .as_ref()
            .and_then(|details| details.normalized.as_ref())
            .and_then(|normalized| normalized.get("credential_subject"))
            .and_then(Value::as_object)
        {
            claims.extend(subject.clone());
        }
    }

    let certificate_profile = result
        .certificate_policy
        .as_ref()
        .filter(|_| result.status == VerificationStatus::Valid && result.trust_chain.valid);

    PolicyEvaluationInput {
        credential_types,
        claims,
        issuer_id: result
            .issuer
            .as_ref()
            .and_then(|issuer| issuer.subject.clone())
            .unwrap_or_default(),
        trust_profile_verified: certificate_profile.is_some(),
        trust_profile_id: certificate_profile.map(|evidence| evidence.profile.id.clone()),
        issued_at_epoch_seconds: None,
        proof_epoch_seconds: None,
        evaluation_time_epoch_seconds,
        holder_binding_verified: false,
        // Cached authenticated status can establish a known revocation state;
        // it does not establish that the policy's live check was performed.
        revocation_checked: false,
        not_revoked: match result.revocation_status {
            RevocationStatus::Valid | RevocationStatus::CachedValid => Some(true),
            RevocationStatus::Revoked => Some(false),
            RevocationStatus::Unknown => None,
        },
        presentation_count,
    }
}

pub(super) fn evaluate_policy_constraints(
    policy: &PresentationPolicy,
    result: &VerificationResult,
    evaluation_time_epoch_seconds: u64,
) -> PolicyEvaluationResult {
    PolicyEvaluator::new(policy.clone()).evaluate(&verified_policy_input(
        result,
        evaluation_time_epoch_seconds,
    ))
}

pub(super) fn apply_presentation_policy(
    policy: &PresentationPolicy,
    result: &mut VerificationResult,
    evaluation_time_epoch_seconds: u64,
) {
    // Policy evaluation must never promote a failed protocol verification.
    if result.status != VerificationStatus::Valid {
        return;
    }
    let evaluation = evaluate_policy_constraints(policy, result, evaluation_time_epoch_seconds);
    tracing::info!(
        policy_id = %policy.id,
        policy_version = policy.version,
        satisfied = evaluation.is_satisfied,
        "Evaluated active presentation policy"
    );
    if !evaluation.is_satisfied {
        result.status = VerificationStatus::Invalid;
        result
            .warnings
            .extend(evaluation.errors.into_iter().map(|error| error.message));
    }
    result.warnings.extend(evaluation.warnings);
}

pub(super) fn apply_selected_presentation_policy(
    policy: &ActivePresentationPolicy,
    result: &mut VerificationResult,
    evaluation_time: u64,
) {
    let ActivePresentationPolicy::Governed(selected) = policy else {
        if let ActivePresentationPolicy::Legacy(policy) = policy {
            apply_presentation_policy(policy, result, evaluation_time);
        }
        return;
    };
    if result.status != VerificationStatus::Valid {
        return;
    }
    let facts = verified_policy_input(result, evaluation_time);
    if result.emrtd_details.is_none() {
        result.status = VerificationStatus::Invalid;
        result.warnings.push(
            "Canonical certificate policy lacks authenticated ICAO_EMRTD format evidence".into(),
        );
        return;
    }
    let credential = VerifiedCredentialFacts {
        credential_id: result.verification_id.clone(),
        credential_template_ids: vec![],
        credential_types: facts.credential_types,
        credential_format: "ICAO_EMRTD".into(),
        claims: facts.claims,
        issuer_id: facts.issuer_id,
        signature_verified: true,
        signature_failure_reason: None,
        trust_profile_verified: facts.trust_profile_verified,
        trust_profile_id: facts.trust_profile_id,
        trust_failure_reason: None,
        external_authorization: None,
        trust_level: None,
        compliance_statuses: vec![],
        accreditations: vec![],
        issued_at_epoch_seconds: None,
        revocation_checked_at_epoch_seconds: None,
        // eMRTD certificate revocation concerns the document signer. It cannot
        // establish whether the passport itself is active, suspended or revoked.
        not_revoked: None,
        credential_status: Some(CredentialLifecycleStatus::Unknown),
        warnings: vec![],
    };
    let evaluation = evaluate_service_policy(ServicePolicyEvaluationRequest {
        policy: selected.policy().clone(),
        credentials: vec![credential],
        evaluation_time_epoch_seconds: evaluation_time,
        presentation_verified: false,
        holder_binding_verified: false,
        holder_binding_method: None,
        proof_profile: None,
        challenge_verified: false,
        audience_verified: false,
        replay_check_verified: false,
        proof_epoch_seconds: None,
        external_authorization: None,
        presentation_count: Some(1),
    });
    tracing::info!(policy_id = %selected.reference().id, policy_version = %selected.reference().version, policy_digest = %selected.reference().content_digest, "Evaluated canonical owner PresentationPolicy");
    match evaluation {
        Ok(evaluation) => {
            if evaluation.decision != ServiceDecision::Allow {
                result.status = VerificationStatus::Invalid;
                result
                    .warnings
                    .extend(evaluation.errors.into_iter().map(|error| error.message));
            }
            result.warnings.extend(evaluation.warnings);
        }
        Err(error) => {
            result.status = VerificationStatus::Invalid;
            result.warnings.push(format!(
                "Selected PresentationPolicy could not be evaluated: {error}"
            ));
        }
    }
}

#[cfg(test)]
mod tests;

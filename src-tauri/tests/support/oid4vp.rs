//! Holder-proof adapter for the offline conformance vectors.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use marty_oid4vci::verifier::{
    PresentationDefinition, PresentationSubmission, VerificationCheckStatus as Oid4vpCheckStatus,
    VerificationEngine, VerificationResult as Oid4vpCoreVerificationResult,
    VerificationScope as Oid4vpScope,
};
use marty_verifier::{
    commands::verification::{
        RevocationStatus, TrustChainStatus, VerificationResult, VerificationStatus,
    },
    error::{AppError, AppResult},
};
use serde_json::Value;

pub(super) fn verify_oid4vp_offline(
    credential_data_json: &str,
    verifier_id: &str,
    response_uri: &str,
) -> AppResult<VerificationResult> {
    let raw = serde_json::from_str(credential_data_json).map_err(|error| {
        AppError::Verification(format!("OID4VP credential data must be JSON: {error}"))
    })?;

    let vp_token = presentation_token(&raw)?;
    let engine = VerificationEngine::new(verifier_id.to_owned(), response_uri.to_owned());
    Ok(verify_local_presentation(&raw, vp_token, &engine, "oid4vp"))
}

fn presentation_token(raw: &Value) -> AppResult<&str> {
    raw.get("vp_token")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::Verification("OID4VP payload missing 'vp_token' field".into()))
}

fn verify_local_presentation(
    raw: &Value,
    vp_token: &str,
    engine: &VerificationEngine,
    credential_type: &str,
) -> VerificationResult {
    let nonce = raw.get("nonce").and_then(Value::as_str).unwrap_or("");
    let token_result = engine.verify_vp_token(vp_token, nonce);

    // Optional structural check when neither PEX object is present; fail closed
    // when the pair is partial or malformed.
    let holder_proof_valid = oid4vp_presentation_proof_passed(&token_result);
    let structural_errors = if holder_proof_valid {
        oid4vp_presentation_exchange_errors(engine, raw, vp_token)
    } else {
        vec![]
    };

    let holder_presentation_valid = holder_proof_valid && structural_errors.is_empty();

    let mut warnings =
        vec!["OID4VP offline mode — revocation and trust anchoring not available".to_owned()];
    warnings.extend(structural_errors.iter().cloned());
    for err in &token_result.errors {
        warnings.push(format!("Verification error: {}", err));
    }

    if holder_presentation_valid {
        warnings.push(
            "Holder presentation proof is valid, but embedded credential issuer proofs, trust, and status were not verified"
                .into(),
        );
    }

    VerificationResult {
        verification_id: uuid::Uuid::new_v4().to_string(),
        status: if holder_presentation_valid {
            VerificationStatus::Failed
        } else {
            VerificationStatus::Invalid
        },
        credential_type: credential_type.to_owned(),
        issuer: None,
        disclosed_claims: serde_json::json!({}),
        trust_chain: TrustChainStatus {
            valid: false,
            chain_type: "oid4vp".to_string(),
            trust_anchor: None,
            offline_verified: true,
        },
        revocation_status: RevocationStatus::Unknown,
        verified_at: chrono::Utc::now().to_rfc3339(),
        warnings,
        certificate_policy: None,
        emrtd_details: None,
        dtc_details: None,
        open_badge_details: None,
        liveness: None,
        face_match: None,
    }
}

fn oid4vp_presentation_proof_passed(result: &Oid4vpCoreVerificationResult) -> bool {
    result.check_valid
        && result.scope == Oid4vpScope::PresentationProof
        && result.evidence.presentation_proof == Oid4vpCheckStatus::Passed
        && result.evidence.transaction_binding == Oid4vpCheckStatus::Passed
}

fn oid4vp_presentation_exchange_passed(result: &Oid4vpCoreVerificationResult) -> bool {
    result.check_valid
        && result.scope == Oid4vpScope::PresentationExchange
        && result.evidence.presentation_structure == Oid4vpCheckStatus::Passed
        && result.evidence.presentation_constraints == Oid4vpCheckStatus::Passed
}

fn oid4vp_presentation_exchange_errors(
    engine: &VerificationEngine,
    raw: &serde_json::Value,
    vp_token: &str,
) -> Vec<String> {
    let submission = raw.get("presentation_submission");
    let definition = raw.get("presentation_definition");

    let (submission, definition) = match (submission, definition) {
        (None, None) => return vec![],
        (Some(_), None) | (None, Some(_)) => {
            return vec![
                "OID4VP presentation_submission and presentation_definition must be provided together"
                    .into(),
            ];
        }
        (Some(submission), Some(definition)) => (submission, definition),
    };

    let submission: PresentationSubmission = match serde_json::from_value(submission.clone()) {
        Ok(submission) => submission,
        Err(_) => return vec!["OID4VP presentation_submission is malformed".into()],
    };
    let definition: PresentationDefinition = match serde_json::from_value(definition.clone()) {
        Ok(definition) => definition,
        Err(_) => return vec!["OID4VP presentation_definition is malformed".into()],
    };

    // The payload is consumed only after verify_vp_token authenticated the JWT.
    let vp_payload = decode_vp_token_payload(vp_token);
    let result = engine.verify_presentation(&definition, &submission, vp_payload.as_ref());
    if oid4vp_presentation_exchange_passed(&result) {
        return vec![];
    }

    let mut errors: Vec<String> = result
        .errors
        .into_iter()
        .chain(
            result
                .descriptor_results
                .into_iter()
                .filter(|descriptor| !descriptor.valid)
                .filter_map(|descriptor| descriptor.error),
        )
        .collect();
    if errors.is_empty() {
        errors.push("OID4VP presentation exchange checks did not pass".into());
    }
    errors
}

/// Decode the JWT payload segment of a compact VP token (or any JWT) without
/// signature verification.  Returns `None` if the string is not a valid
/// three-part compact JWT with base64url-encoded JSON in the second segment.
fn decode_vp_token_payload(token: &str) -> Option<serde_json::Value> {
    let mut parts = token.splitn(4, '.');
    parts.next(); // header
    let payload_b64 = parts.next()?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    serde_json::from_slice(&bytes).ok()
}

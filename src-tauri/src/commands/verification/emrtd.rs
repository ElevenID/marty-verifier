//! Emrtd verification operations.

use super::{
    validated_certificate_provenance, verify_emrtd, AppError, AppResult, CscaRegistry,
    EmrtdDetails, EmrtdPayload, HashMap, IssuerInfo, ResolvedCertificatePolicy, RevocationStatus,
    SecurityObject, TrustChainStatus, VerificationResult, VerificationStatus, VerifyRequest,
    BASE64_STANDARD,
};
use base64::Engine;

/// Testable offline entry point for eMRTD verification (no `AppState`).
///
/// Accepts the same JSON shape as `verify_credential` for `credential_type == "emrtd"`:
/// ```json
/// { "sod_base64": "<base64 SOD DER>", "data_groups": {"DG1": "<b64>"}, "country": "DEU" }
/// ```
///
/// Uses an **empty** CSCA registry (no trust anchors loaded), so chain validation will
/// return `ChainStatus::Invalid` on any real credential.  This is intentional — the
/// function is designed for testing JSON parsing, error paths, and `VerificationResult`
/// shape without a running database or Tauri runtime.
pub fn verify_emrtd_offline(
    credential_data_json: &str,
) -> crate::error::AppResult<VerificationResult> {
    let payload: EmrtdPayload = serde_json::from_str(credential_data_json)
        .map_err(|e| AppError::Verification(format!("Invalid eMRTD payload JSON: {}", e)))?;

    if payload.sod_base64.trim().is_empty() {
        return Err(AppError::Verification(
            "eMRTD payload missing or empty sod_base64".to_string(),
        ));
    }

    let sod_bytes = BASE64_STANDARD
        .decode(payload.sod_base64.as_bytes())
        .map_err(|e| AppError::Verification(format!("Invalid SOD base64: {}", e)))?;

    let security_object = SecurityObject::from_sod_der(&sod_bytes, payload.country.clone())
        .map_err(|e| AppError::Verification(format!("Failed to parse SOD: {}", e)))?;

    let mut dg_map: HashMap<u8, Vec<u8>> = HashMap::new();
    for (dg_name, b64) in payload.data_groups {
        let num = dg_name
            .trim_start_matches("DG")
            .parse::<u8>()
            .map_err(|_| AppError::Verification(format!("Invalid data group name: {}", dg_name)))?;
        if num == 0 {
            return Err(AppError::Verification(format!(
                "Invalid data group name: {} (DG0 is not defined in ICAO 9303)",
                dg_name
            )));
        }
        let dg_bytes = BASE64_STANDARD.decode(b64.as_bytes()).map_err(|e| {
            AppError::Verification(format!("Invalid base64 for {}: {}", dg_name, e))
        })?;
        dg_map.insert(num, dg_bytes);
    }

    // Empty registry — chain will show Invalid, but all other fields are populated
    let registry = CscaRegistry::new();
    let verification = verify_emrtd(&security_object, &dg_map, &registry);

    let status = if verification.verified {
        VerificationStatus::Valid
    } else if verification
        .errors
        .iter()
        .any(|e| e.contains("expired") || e.contains("not yet valid"))
    {
        VerificationStatus::Invalid
    } else {
        VerificationStatus::Failed
    };

    let issuer_subject = security_object
        .signer_certificate
        .certificate
        .tbs_certificate
        .subject
        .to_string();

    let country = security_object
        .signer_certificate
        .country
        .or(verification.country.clone());

    Ok(VerificationResult {
        verification_id: uuid::Uuid::new_v4().to_string(),
        status,
        credential_type: "emrtd".to_string(),
        issuer: Some(IssuerInfo {
            name: Some("Passport Issuer".to_string()),
            jurisdiction: country.clone(),
            subject: Some(issuer_subject),
        }),
        disclosed_claims: serde_json::json!({}),
        trust_chain: TrustChainStatus {
            valid: verification.dsc_chain_status
                == marty_verification::verification::emrtd::ChainStatus::Valid,
            chain_type: "csca".to_string(),
            trust_anchor: country,
            offline_verified: true,
        },
        revocation_status: RevocationStatus::Unknown,
        verified_at: chrono::Utc::now().to_rfc3339(),
        warnings: {
            let mut w = vec!["Verified offline with empty CSCA registry".to_string()];
            w.extend(verification.errors.clone());
            w
        },
        certificate_policy: None,
        emrtd_details: Some(EmrtdDetails {
            dsc_chain_status: format!("{:?}", verification.dsc_chain_status),
            sod_signature_status: format!("{:?}", verification.sod_signature_status),
            dg_hash_status: format!("{:?}", verification.dg_hash_status),
            errors: verification.errors,
        }),
        dtc_details: None,
        open_badge_details: None,
        liveness: None,
        face_match: None,
    })
}

pub(super) async fn verify_emrtd_payload(
    request: &VerifyRequest,
    certificate_policy: &ResolvedCertificatePolicy,
    is_online: bool,
    verification_time: time::OffsetDateTime,
) -> AppResult<VerificationResult> {
    // NFC-only mode with no payload currently not implemented
    if request.use_nfc && request.credential_data.trim().is_empty() {
        return Err(AppError::Verification(
            "NFC read requested but no reader integration is configured yet. Provide an eMRTD payload or disable use_nfc.".to_string(),
        ));
    }

    let payload: EmrtdPayload = serde_json::from_str(&request.credential_data)
        .map_err(|e| AppError::Verification(format!("Invalid eMRTD payload JSON: {}", e)))?;

    let sod_bytes = BASE64_STANDARD
        .decode(payload.sod_base64.as_bytes())
        .map_err(|e| AppError::Verification(format!("Invalid SOD base64: {}", e)))?;

    // Build security object from SOD
    let security_object = SecurityObject::from_sod_der(&sod_bytes, payload.country.clone())
        .map_err(|e| {
            AppError::Verification(format!("Failed to parse SOD for verification: {}", e))
        })?;

    // Decode DGs
    let mut dg_map: HashMap<u8, Vec<u8>> = HashMap::new();
    for (dg_name, b64) in payload.data_groups {
        let num = dg_name
            .trim_start_matches("DG")
            .parse::<u8>()
            .map_err(|_| AppError::Verification(format!("Invalid data group name: {}", dg_name)))?;
        let dg_bytes = BASE64_STANDARD.decode(b64.as_bytes()).map_err(|e| {
            AppError::Verification(format!("Invalid base64 for {}: {}", dg_name, e))
        })?;
        dg_map.insert(num, dg_bytes);
    }

    // Both acquisition modes use the same bound profile for the actual proof.
    let verification = marty_verification::verification::emrtd::verify_emrtd_with_policy_at(
        &security_object,
        &dg_map,
        certificate_policy,
        verification_time,
    );
    let certificate_provenance = validated_certificate_provenance(
        verification.verified,
        verification.dsc_chain_status
            == marty_verification::verification::emrtd::ChainStatus::Valid,
        verification.certificate_policy.clone(),
        certificate_policy.provenance(),
    )?;

    let status = if verification.verified {
        VerificationStatus::Valid
    } else if verification
        .errors
        .iter()
        .any(|e| e.contains("expired") || e.contains("not yet valid"))
    {
        VerificationStatus::Invalid
    } else {
        VerificationStatus::Failed
    };

    let mut warnings = verification.warnings.clone();
    if !is_online {
        warnings.push("Passport verification used the cached selected TrustProfile".into());
    }
    warnings.extend(verification.errors.clone());

    let issuer_subject = security_object
        .signer_certificate
        .certificate
        .tbs_certificate
        .subject
        .to_string();

    let country = security_object
        .signer_certificate
        .country
        .or(verification.country.clone());

    Ok(VerificationResult {
        verification_id: request
            .credential_data
            .get(0..12)
            .map(|s| s.to_string())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        status,
        credential_type: request.credential_type.clone(),
        issuer: Some(IssuerInfo {
            name: Some("Passport Issuer".to_string()),
            jurisdiction: country.clone(),
            subject: Some(issuer_subject),
        }),
        // Passive authentication establishes the verified format. Document
        // type and personal MRZ claims need an authenticated DG1 projection;
        // the request label alone cannot establish that this is a passport.
        disclosed_claims: if verification.verified {
            serde_json::json!({ "credential_format": "ICAO_EMRTD" })
        } else {
            serde_json::json!({})
        },
        trust_chain: TrustChainStatus {
            valid: verification.dsc_chain_status
                == marty_verification::verification::emrtd::ChainStatus::Valid,
            chain_type: "csca".to_string(),
            trust_anchor: country,
            offline_verified: !is_online,
        },
        revocation_status: RevocationStatus::Unknown,
        verified_at: chrono::Utc::now().to_rfc3339(),
        warnings,
        certificate_policy: certificate_provenance,
        emrtd_details: Some(EmrtdDetails {
            dsc_chain_status: format!("{:?}", verification.dsc_chain_status),
            sod_signature_status: format!("{:?}", verification.sod_signature_status),
            dg_hash_status: format!("{:?}", verification.dg_hash_status),
            errors: verification.errors,
        }),
        dtc_details: None,
        open_badge_details: None,
        liveness: None,
        face_match: None,
    })
}

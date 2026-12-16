//! Fetch the selected TrustProfile from its authenticated owner and bind its cache.

use crate::{http::SyncHttpClient, SyncError};
use chrono::{DateTime, Utc};
use marty_verification::governance::canonical_digest_json;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Exact owner response retained for an operation or bounded offline use.
/// The digest detects changed content; authentication comes from the owner read.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedCertificateTrustProfile {
    source: String,
    organization_id: String,
    profile_id: String,
    fetched_at: DateTime<Utc>,
    content_digest: String,
    document: String,
    issuer_relationships_document: String,
    issuer_relationships_digest: String,
}

impl CachedCertificateTrustProfile {
    fn from_owner_response(
        source: String,
        organization_id: &str,
        profile_id: &str,
        fetched_at: DateTime<Utc>,
        document: String,
        issuer_relationships_document: String,
    ) -> Result<Self, SyncError> {
        check_identity(&document, organization_id, profile_id)?;
        check_no_issuer_relationships(&issuer_relationships_document)?;
        let content_digest = digest(&document)?;
        let issuer_relationships_digest = digest(&issuer_relationships_document)?;
        Ok(Self {
            source,
            organization_id: organization_id.into(),
            profile_id: profile_id.into(),
            fetched_at,
            content_digest,
            document,
            issuer_relationships_document,
            issuer_relationships_digest,
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }
    pub fn organization_id(&self) -> &str {
        &self.organization_id
    }
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }
    pub fn content_digest(&self) -> &str {
        &self.content_digest
    }
    pub fn document(&self) -> &str {
        &self.document
    }

    /// Independently bind cache origin, tenant, selected ID, content, and age.
    pub fn validate_cached_binding(
        &self,
        source: &str,
        organization_id: &str,
        profile_id: &str,
        now: DateTime<Utc>,
        offline_cache_ttl_hours: u32,
    ) -> Result<(), SyncError> {
        if self.source != source
            || self.organization_id != organization_id
            || self.profile_id != profile_id
        {
            return Err(SyncError::ParseError(
                "Cached trust profile does not match its owner, organization, and selected ID"
                    .into(),
            ));
        }
        check_identity(&self.document, organization_id, profile_id)?;
        if self.content_digest != digest(&self.document)? {
            return Err(SyncError::ParseError(
                "Cached trust profile content changed".into(),
            ));
        }
        check_no_issuer_relationships(&self.issuer_relationships_document)?;
        if self.issuer_relationships_digest != digest(&self.issuer_relationships_document)? {
            return Err(SyncError::ParseError(
                "Cached TrustProfile issuer-relationship response changed".into(),
            ));
        }
        let age = now.signed_duration_since(self.fetched_at);
        let maximum_age = i64::from(offline_cache_ttl_hours) * 3600;
        if age < chrono::Duration::zero()
            || maximum_age == 0
            || age >= chrono::Duration::seconds(maximum_age)
        {
            return Err(SyncError::ParseError(
                "Cached trust profile is stale; synchronize the selected profile before verification".into(),
            ));
        }
        Ok(())
    }
}

fn check_identity(
    raw_document: &str,
    organization_id: &str,
    profile_id: &str,
) -> Result<(), SyncError> {
    let document: Value = serde_json::from_str(raw_document)
        .map_err(|error| SyncError::ParseError(error.to_string()))?;
    if organization_id.is_empty()
        || profile_id.is_empty()
        || document.get("organization_id").and_then(Value::as_str) != Some(organization_id)
        || document.get("id").and_then(Value::as_str) != Some(profile_id)
    {
        return Err(SyncError::ParseError(
            "Trust profile does not match the independently selected organization and profile ID"
                .into(),
        ));
    }
    Ok(())
}

fn digest(document: &str) -> Result<String, SyncError> {
    canonical_digest_json(document).map_err(SyncError::ParseError)
}

fn check_no_issuer_relationships(document: &str) -> Result<(), SyncError> {
    let relationships: Value =
        serde_json::from_str(document).map_err(|error| SyncError::ParseError(error.to_string()))?;
    if !relationships.as_array().is_some_and(Vec::is_empty) {
        return Err(SyncError::ParseError(
            "Selected TrustProfile requires issuer-relationship authorization unavailable on this verifier".into(),
        ));
    }
    Ok(())
}

/// Normalize the configured owner URL, permitting HTTP only for loopback development.
pub fn normalize_trust_profile_endpoint(endpoint: &str) -> Result<String, SyncError> {
    let mut url = reqwest::Url::parse(endpoint)
        .map_err(|error| SyncError::NetworkError(error.to_string()))?;
    let local = url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback())
            || host == "[::1]"
    });
    if !(url.scheme() == "https" || url.scheme() == "http" && local)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(SyncError::NetworkError(
            "Trust profile owner must be HTTPS (or loopback HTTP) without credentials, query, or fragment".into(),
        ));
    }
    let path = format!("{}/", url.path().trim_end_matches('/'));
    url.set_path(&path);
    Ok(url.to_string())
}

/// Uses the existing TrustProfile resource; no process-owned policy is introduced.
pub struct TrustProfileSyncProvider {
    source: String,
    http: SyncHttpClient,
}

impl TrustProfileSyncProvider {
    pub fn new(endpoint: String, access_token: String) -> Result<Self, SyncError> {
        if access_token.is_empty() {
            return Err(SyncError::NetworkError(
                "Authenticated trust profile synchronization requires an access token".into(),
            ));
        }
        let source = normalize_trust_profile_endpoint(&endpoint)?;
        let http = SyncHttpClient::new_governed(source.clone(), access_token)?;
        Ok(Self { source, http })
    }

    pub async fn fetch_selected(
        &self,
        organization_id: &str,
        profile_id: &str,
    ) -> Result<CachedCertificateTrustProfile, SyncError> {
        // Bound both owner observations from the start of this fetch, rather
        // than extending the first response's cache life by a later request.
        let fetched_at = Utc::now();
        let document = self
            .http
            .get_document(
                &["v1", "trust-profiles", profile_id],
                "selected trust profile",
            )
            .await?;
        check_identity(&document, organization_id, profile_id)?;
        // The public profile projection does not contain issuer relationships.
        // Query the existing owner resource explicitly; absence cannot be inferred
        // from the profile digest. The first page must be empty, so no pagination
        // can hide an obligation beyond a page of accepted relationships.
        let issuer_relationships_document = self
            .http
            .get_document(
                &["v1", "trust-profiles", profile_id, "issuers"],
                "selected trust profile issuer relationships",
            )
            .await?;
        CachedCertificateTrustProfile::from_owner_response(
            self.source.clone(),
            organization_id,
            profile_id,
            fetched_at,
            document,
            issuer_relationships_document,
        )
    }

    /// An authoritative replacement or denial cannot retain an older usable
    /// offline decision. A transport outage alone is not an owner revocation.
    pub fn invalidates_cache(error: &SyncError) -> bool {
        matches!(
            error,
            SyncError::HttpError(401 | 403 | 404 | 410, _) | SyncError::ParseError(_)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};
    use serde_json::json;

    fn cached() -> CachedCertificateTrustProfile {
        CachedCertificateTrustProfile::from_owner_response(
            "https://owner.example/".into(),
            "org-a",
            "profile-a",
            Utc.timestamp_opt(1_000_000, 0).unwrap(),
            json!({"id":"profile-a", "organization_id":"org-a", "status":"active"}).to_string(),
            "[]".into(),
        )
        .unwrap()
    }

    #[test]
    fn selected_profile_must_match_independent_tenant_and_id() {
        for document in [
            json!({"id":"profile-a", "organization_id":"org-b"}),
            json!({"id":"profile-b", "organization_id":"org-a"}),
        ] {
            assert!(CachedCertificateTrustProfile::from_owner_response(
                "https://owner.example/".into(),
                "org-a",
                "profile-a",
                Utc::now(),
                document.to_string(),
                "[]".into(),
            )
            .is_err());
        }
    }

    #[test]
    fn issuer_relationship_absence_requires_an_explicit_bound_owner_response() {
        let record = cached();
        for document in ["null", "{}", "not JSON", r#"[{"issuer_id":"restricted"}]"#] {
            let error = CachedCertificateTrustProfile::from_owner_response(
                record.source.clone(),
                &record.organization_id,
                &record.profile_id,
                record.fetched_at,
                record.document.clone(),
                document.into(),
            )
            .unwrap_err();
            assert!(TrustProfileSyncProvider::invalidates_cache(&error));
        }
        let mut changed = record.clone();
        changed.issuer_relationships_document = r#"[{"issuer_id":"restricted"}]"#.into();
        changed.issuer_relationships_digest =
            digest(&changed.issuer_relationships_document).unwrap();
        assert!(changed
            .validate_cached_binding(
                &record.source,
                &record.organization_id,
                &record.profile_id,
                record.fetched_at,
                1
            )
            .is_err());
        let mut changed = record.clone();
        changed.issuer_relationships_digest = record.content_digest.clone();
        assert!(changed
            .validate_cached_binding(
                &record.source,
                &record.organization_id,
                &record.profile_id,
                record.fetched_at,
                1
            )
            .is_err());
        let mut old = serde_json::to_value(&record).unwrap();
        old.as_object_mut()
            .unwrap()
            .remove("issuer_relationships_document");
        assert!(serde_json::from_value::<CachedCertificateTrustProfile>(old).is_err());
    }

    #[test]
    fn authoritative_rejections_invalidate_cache_without_treating_outages_as_revocation() {
        for status in [401, 403, 404, 410] {
            assert!(TrustProfileSyncProvider::invalidates_cache(
                &SyncError::HttpError(status, "owner rejection".into())
            ));
        }
        assert!(!TrustProfileSyncProvider::invalidates_cache(
            &SyncError::HttpError(503, "unavailable".into())
        ));
        assert!(!TrustProfileSyncProvider::invalidates_cache(
            &SyncError::NetworkError("offline".into())
        ));
    }

    #[test]
    fn cache_is_bound_to_origin_tenant_profile_and_exact_document() {
        let mut record = cached();
        let now = record.fetched_at + Duration::minutes(1);
        assert!(record
            .validate_cached_binding("https://owner.example/", "org-a", "profile-a", now, 1)
            .is_ok());
        for (source, org, profile) in [
            ("https://other.example/", "org-a", "profile-a"),
            ("https://owner.example/", "org-b", "profile-a"),
            ("https://owner.example/", "org-a", "profile-b"),
        ] {
            assert!(record
                .validate_cached_binding(source, org, profile, now, 1)
                .is_err());
        }
        record.document =
            json!({"id":"profile-a", "organization_id":"org-a", "status":"suspended"}).to_string();
        assert!(record
            .validate_cached_binding("https://owner.example/", "org-a", "profile-a", now, 1)
            .is_err());
    }

    #[test]
    fn cache_rejects_future_expired_and_disabled_offline_snapshots() {
        let record = cached();
        for (now, ttl) in [
            (record.fetched_at - Duration::seconds(1), 1),
            (record.fetched_at + Duration::hours(1), 1),
            (record.fetched_at, 0),
        ] {
            assert!(record
                .validate_cached_binding("https://owner.example/", "org-a", "profile-a", now, ttl)
                .is_err());
        }
    }

    #[test]
    fn owner_endpoint_is_normalized_and_authenticated() {
        assert_eq!(
            normalize_trust_profile_endpoint("https://owner.example/prefix").unwrap(),
            "https://owner.example/prefix/"
        );
        assert!(normalize_trust_profile_endpoint("http://127.0.0.1:8000/").is_ok());
        for source in [
            "http://owner.example",
            "https://owner.example/?override=1",
            "https://user:secret@owner.example/",
        ] {
            assert!(normalize_trust_profile_endpoint(source).is_err());
        }
        assert!(
            TrustProfileSyncProvider::new("https://owner.example/".into(), String::new()).is_err()
        );
    }
}

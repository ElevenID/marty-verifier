//! Deployment profile and lane sync provider

use crate::error::SyncError;
use crate::http::SyncHttpClient;
use serde::{Deserialize, Serialize};

/// Deployment profile configuration from backend
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentProfile {
    pub id: String,
    /// Owner supplied by authenticated deployment synchronization. Legacy caches
    /// lack this field and must be refreshed before governed certificate use.
    #[serde(default)]
    pub organization_id: Option<String>,
    pub name: String,
    pub site_id: Option<String>,
    pub network_mode: NetworkMode,
    pub key_access_mode: String,
    pub ux_config: UXConfig,
    pub update_policy: UpdatePolicy,
    pub offline_cache_ttl_hours: u32,
    #[serde(alias = "biometric_required")]
    pub operator_biometric_authentication_required: bool,
    pub audit_all_events: bool,
    #[serde(default)]
    pub default_presentation_policy_id: Option<String>,
    #[serde(default)]
    pub presentation_policy_ids: Vec<String>,
}

/// Network connectivity mode
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    Online,
    Offline,
    Hybrid,
}

/// User experience configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UXConfig {
    pub language: String,
    pub theme: String,
    pub show_operator_mode: bool,
    pub accessibility_enabled: bool,
    #[serde(default)]
    pub custom_branding: serde_json::Value,
    pub signage_text: Option<std::collections::HashMap<String, String>>,
}

/// Update policy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePolicy {
    pub auto_update: bool,
    pub update_channel: String,
    pub rollout_percentage: u8,
    pub version_pinned: Option<String>,
    pub rollout_ring: Option<String>,
}

/// Lane configuration from backend
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lane {
    pub id: String,
    pub name: String,
    pub deployment_profile_id: String,
    pub default_policy_id: Option<String>,
    pub device_ids: Vec<String>,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Complete device configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub device_id: String,
    pub deployment_profile: Option<DeploymentProfile>,
    pub lane: Option<Lane>,
}

/// Profile sync provider for fetching deployment configuration from backend
pub struct ProfileSyncProvider {
    http: SyncHttpClient,
}

impl ProfileSyncProvider {
    /// Create a new profile sync provider
    ///
    /// # Arguments
    /// * `endpoint` - Backend API endpoint (e.g., "https://api.example.com")
    /// * `access_token` - Optional bearer token for authentication
    pub fn new(endpoint: String, access_token: String) -> Self {
        Self {
            http: SyncHttpClient::new(endpoint, access_token),
        }
    }

    /// Authenticate the deployment owner before its tenant assignment can bind
    /// a governed certificate profile. Legacy portable consumers retain `new`.
    pub fn new_governed(endpoint: String, access_token: String) -> Result<Self, SyncError> {
        if access_token.is_empty() {
            return Err(SyncError::NetworkError(
                "Authenticated deployment synchronization requires an access token".into(),
            ));
        }
        let endpoint = crate::normalize_trust_profile_endpoint(&endpoint)?;
        Ok(Self {
            http: SyncHttpClient::new_governed(endpoint, access_token)?,
        })
    }

    /// Resolve an already provisioned deployment through its current owner.
    /// The selected local ID is a selector, not proof of device assignment.
    pub async fn fetch_governed_deployment(
        &self,
        profile_id: &str,
        lane_id: Option<&str>,
        device_id: &str,
    ) -> Result<DeviceConfig, SyncError> {
        let document = self
            .http
            .get_document(
                &["v1", "deployment-profiles", profile_id],
                "selected deployment profile",
            )
            .await?;
        marty_verification::governance::canonical_digest_json(&document)
            .map_err(SyncError::ParseError)?;
        let owner: OwnerDeployment =
            serde_json::from_str(&document).map_err(|e| SyncError::ParseError(e.to_string()))?;
        owner.into_device_config(profile_id, lane_id, device_id)
    }

    /// Fetch device configuration (profile + lane + policies)
    ///
    /// # Arguments
    /// * `device_id` - Device identifier
    pub async fn fetch_device_config(&self, device_id: &str) -> Result<DeviceConfig, SyncError> {
        self.http
            .get_json(
                &["api", "v1", "devices", device_id, "config"],
                &[],
                None,
                "device config",
            )
            .await
    }

    /// Fetch deployment profile by ID
    pub async fn fetch_deployment_profile(
        &self,
        profile_id: &str,
    ) -> Result<DeploymentProfile, SyncError> {
        self.http
            .get_json(
                &["api", "v1", "identity", "deployment-profiles", profile_id],
                &[],
                None,
                "deployment profile",
            )
            .await
    }

    /// Fetch lanes for a deployment profile
    pub async fn fetch_lanes(&self, profile_id: &str) -> Result<Vec<Lane>, SyncError> {
        self.http
            .get_json(
                &[
                    "api",
                    "v1",
                    "identity",
                    "deployment-profiles",
                    profile_id,
                    "lanes",
                ],
                &[],
                None,
                "lanes",
            )
            .await
    }

    /// Check if a device should receive an update based on rollout percentage
    ///
    /// # Arguments
    /// * `device_id` - Device identifier
    /// * `rollout_percentage` - Rollout percentage (0-100)
    pub fn should_apply_update(device_id: &str, rollout_percentage: u8) -> bool {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        device_id.hash(&mut hasher);
        let hash = hasher.finish();

        ((hash % 100) as u8) < rollout_percentage
    }
}

#[derive(Deserialize)]
struct OwnerDeployment {
    id: String,
    organization_id: String,
    name: String,
    status: String,
    site_id: Option<String>,
    network_mode: String,
    key_access_mode: String,
    #[serde(default)]
    environment_config: serde_json::Value,
    #[serde(default)]
    update_policy: serde_json::Value,
    update_channel: String,
    offline_cache_ttl_hours: u32,
    operator_biometric_authentication_required: bool,
    audit_all_events: bool,
    presentation_policy_ids: Vec<String>,
    default_policy_id: Option<String>,
    lanes: Vec<Lane>,
}
impl OwnerDeployment {
    fn into_device_config(
        self,
        profile_id: &str,
        lane_id: Option<&str>,
        device_id: &str,
    ) -> Result<DeviceConfig, SyncError> {
        if self.id != profile_id
            || self.organization_id.is_empty()
            || device_id.is_empty()
            || !self.status.eq_ignore_ascii_case("active")
        {
            return Err(SyncError::ParseError(
                "Selected deployment is inactive or has an invalid owner binding".into(),
            ));
        }
        let mut selected = self.lanes.into_iter().filter(|lane| match lane_id {
            Some(id) => lane.id == id,
            None => lane.device_ids.iter().any(|id| id == device_id),
        });
        let lane = selected.next().ok_or_else(|| {
            SyncError::ParseError(
                "The owner deployment has no matching lane assignment for this device".into(),
            )
        })?;
        if selected.next().is_some() || lane.deployment_profile_id != profile_id {
            return Err(SyncError::ParseError(
                "The owner lane assignment is ambiguous or belongs to another deployment".into(),
            ));
        }
        let assigned_device_id = lane
            .device_ids
            .iter()
            .find(|id| id.as_str() == device_id)
            .cloned()
            .ok_or_else(|| {
                SyncError::ParseError(
                    "The owner deployment does not assign this device to the selected lane".into(),
                )
            })?;
        let lane = Some(lane);
        let policy_id = lane
            .as_ref()
            .and_then(|lane| lane.default_policy_id.as_ref())
            .or(self.default_policy_id.as_ref());
        if !policy_id.is_some_and(|id| self.presentation_policy_ids.contains(id)) {
            return Err(SyncError::ParseError(
                "The deployment must select a policy included in presentation_policy_ids".into(),
            ));
        }
        let mode = match self.network_mode.to_ascii_lowercase().as_str() {
            "online" => NetworkMode::Online,
            "offline" => NetworkMode::Offline,
            "hybrid" => NetworkMode::Hybrid,
            _ => {
                return Err(SyncError::ParseError(
                    "Unsupported deployment network_mode".into(),
                ))
            }
        };
        let mut ttl = self.offline_cache_ttl_hours;
        if let Some(seconds) = self.environment_config.get("offline_cache_ttl_seconds") {
            let seconds = seconds.as_u64().ok_or_else(|| {
                SyncError::ParseError(
                    "Deployment offline cache bound must be a nonnegative integer".into(),
                )
            })?;
            if seconds % 3600 != 0 {
                return Err(SyncError::ParseError(
                    "This verifier requires whole-hour deployment cache bounds".into(),
                ));
            }
            ttl = ttl.min(u32::try_from(seconds / 3600).map_err(|_| {
                SyncError::ParseError("Deployment cache bound is too large".into())
            })?);
        }
        let ux = &self.environment_config;
        let update = &self.update_policy;
        let profile = DeploymentProfile {
            id: self.id,
            organization_id: Some(self.organization_id),
            name: self.name,
            site_id: self.site_id,
            network_mode: mode,
            key_access_mode: self.key_access_mode,
            ux_config: UXConfig {
                language: ux["language"].as_str().unwrap_or("en").into(),
                theme: ux["theme"].as_str().unwrap_or("light").into(),
                show_operator_mode: ux["operator_mode"].as_bool().unwrap_or(false),
                accessibility_enabled: ux["accessibility_mode"].as_bool().unwrap_or(false),
                custom_branding: serde_json::Value::Null,
                signage_text: ux
                    .get("signage_text")
                    .filter(|v| !v.is_null())
                    .map(|v| serde_json::from_value(v.clone()))
                    .transpose()
                    .map_err(|e| SyncError::ParseError(e.to_string()))?,
            },
            update_policy: UpdatePolicy {
                auto_update: update["auto_update"].as_bool().unwrap_or(true),
                update_channel: self.update_channel,
                rollout_percentage: 100,
                version_pinned: update["pinned_version"].as_str().map(str::to_owned),
                rollout_ring: None,
            },
            offline_cache_ttl_hours: ttl,
            operator_biometric_authentication_required: self
                .operator_biometric_authentication_required,
            audit_all_events: self.audit_all_events,
            default_presentation_policy_id: self.default_policy_id,
            presentation_policy_ids: self.presentation_policy_ids,
        };
        Ok(DeviceConfig {
            device_id: assigned_device_id,
            deployment_profile: Some(profile),
            lane,
        })
    }
}

#[cfg(test)]
mod governed_tests {
    use super::*;
    use serde_json::json;
    fn owner() -> serde_json::Value {
        json!({"id":"deployment-a","organization_id":"org-a","name":"Owner deployment","status":"active",
          "network_mode":"HYBRID","key_access_mode":"key_vault","environment_config":{},"update_channel":"stable","update_policy":{},
          "offline_cache_ttl_hours":24,"operator_biometric_authentication_required":false,"audit_all_events":true,
          "presentation_policy_ids":["profile-policy","lane-policy"],"default_policy_id":"profile-policy",
          "lanes":[{"id":"lane-a","name":"Owner lane","deployment_profile_id":"deployment-a","default_policy_id":"lane-policy","device_ids":["device-a"],"metadata":{}}]})
    }
    #[test]
    fn canonical_deployment_binds_owner_policy_membership_and_lane_assignment() {
        let parse = |value| serde_json::from_value::<OwnerDeployment>(value).unwrap();
        let config = parse(owner())
            .into_device_config("deployment-a", Some("lane-a"), "device-a")
            .unwrap();
        assert_eq!(
            config
                .deployment_profile
                .as_ref()
                .unwrap()
                .organization_id
                .as_deref(),
            Some("org-a")
        );
        assert_eq!(
            config.lane.unwrap().default_policy_id.as_deref(),
            Some("lane-policy")
        );
        assert!(parse(owner())
            .into_device_config("deployment-a", Some("lane-a"), "unassigned")
            .is_err());
        assert!(parse(owner())
            .into_device_config("other-deployment", None, "device-a")
            .is_err());
        let mut inactive = owner();
        inactive["status"] = json!("suspended");
        assert!(parse(inactive)
            .into_device_config("deployment-a", None, "device-a")
            .is_err());
        let mut foreign = owner();
        foreign["presentation_policy_ids"] = json!(["profile-policy"]);
        assert!(parse(foreign)
            .into_device_config("deployment-a", Some("lane-a"), "device-a")
            .is_err());
    }

    #[test]
    fn absent_lane_selector_requires_unique_owner_device_membership() {
        let parse = |value| serde_json::from_value::<OwnerDeployment>(value).unwrap();
        let selected = parse(owner())
            .into_device_config("deployment-a", None, "device-a")
            .unwrap();
        assert_eq!(selected.device_id, "device-a");
        assert_eq!(selected.lane.unwrap().id, "lane-a");
        assert!(parse(owner())
            .into_device_config("deployment-a", None, "unassigned")
            .is_err());

        let mut ambiguous = owner();
        let mut second_lane = ambiguous["lanes"][0].clone();
        second_lane["id"] = json!("lane-b");
        ambiguous["lanes"].as_array_mut().unwrap().push(second_lane);
        assert!(parse(ambiguous)
            .into_device_config("deployment-a", None, "device-a")
            .is_err());

        let mut empty = owner();
        empty["lanes"] = json!([]);
        assert!(parse(empty)
            .into_device_config("deployment-a", None, "device-a")
            .is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rollout_percentage() {
        // Test rollout percentage calculation is deterministic
        let device_id = "test-device-123";

        let result1 = ProfileSyncProvider::should_apply_update(device_id, 50);
        let result2 = ProfileSyncProvider::should_apply_update(device_id, 50);

        assert_eq!(
            result1, result2,
            "Rollout calculation should be deterministic"
        );

        // Test edge cases
        assert!(
            ProfileSyncProvider::should_apply_update(device_id, 100),
            "100% rollout should always apply"
        );
        assert!(
            !ProfileSyncProvider::should_apply_update(device_id, 0),
            "0% rollout should never apply"
        );
    }
}

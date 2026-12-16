//! Profile and lane sync commands for verifier

use marty_sync::{
    normalize_trust_profile_endpoint, CachedCertificateTrustProfile, CachedPresentationPolicy,
    DeploymentProfile, GovernedPolicySyncProvider, Lane, ProfileSyncProvider,
    TrustProfileSyncProvider,
};
use std::sync::Arc;
use tauri::State;

use crate::error::AppResult;
use crate::runtime_config::RuntimeConfig;
use crate::state::AppState;

/// Fetch and apply device configuration from backend
#[tauri::command]
pub async fn sync_device_config(
    device_id: String,
    state: State<'_, AppState>,
) -> AppResult<DeviceConfigSyncResult> {
    state.runtime_config.set_device_id(device_id).await;
    sync_device_config_impl(state.storage.clone(), state.runtime_config.clone()).await
}

/// Internal implementation shared by command and startup sync
pub async fn sync_device_config_impl(
    storage: Arc<marty_app_storage::SecureStorage>,
    runtime_config: RuntimeConfig,
) -> AppResult<DeviceConfigSyncResult> {
    // Get device ID from runtime config
    let device_id = runtime_config
        .get_device_id()
        .await
        .ok_or_else(|| crate::error::AppError::Config("Device ID not configured".into()))?;

    tracing::info!(device_id, "Syncing device configuration");

    // Establish the independent deployment owner with the same authenticated
    // transport used for governed profile reads.
    // TODO: Pass these as parameters once config is available in startup context
    let endpoint =
        std::env::var("MARTY_API_ENDPOINT").unwrap_or_else(|_| "http://localhost:8000".to_string());

    // Validate endpoint URL
    let _parsed = url::Url::parse(&endpoint).map_err(|e| {
        crate::error::AppError::Config(format!("Invalid MARTY_API_ENDPOINT URL: {e}"))
    })?;

    let access_token = std::env::var("MARTY_SYNC_ACCESS_TOKEN").unwrap_or_default();

    // Fetch device configuration
    let provider = ProfileSyncProvider::new_governed(endpoint.clone(), access_token.clone())?;
    let current = runtime_config.snapshot().await;
    let persisted = storage.get_device_config().await?;
    let persisted = persisted.as_ref().filter(|(id, _, _)| id == &device_id);
    let deployment_id = current.deployment_profile_id.as_deref().or_else(|| persisted.and_then(|(_, profile, _)| profile.as_deref())).ok_or_else(|| crate::error::AppError::Config(
        "A deployment profile assignment must be provisioned before synchronization; the current owner API has no device-config lookup endpoint".into()
    ))?;
    let lane_id = current
        .lane_id
        .as_deref()
        .or_else(|| persisted.and_then(|(_, _, lane)| lane.as_deref()));
    let device_config = match provider
        .fetch_governed_deployment(deployment_id, lane_id, &device_id)
        .await
    {
        Ok(configuration) => configuration,
        Err(error) => {
            if TrustProfileSyncProvider::invalidates_cache(&error) {
                runtime_config.clear().await;
                store_device_config(&storage, &device_id, None, None).await?;
            }
            return Err(error.into());
        }
    };

    if device_config.device_id != device_id {
        runtime_config.clear().await;
        return Err(crate::error::AppError::Config(
            "Synchronized device assignment does not match the requested device".into(),
        ));
    }
    if let Some(lane) = &device_config.lane {
        if device_config
            .deployment_profile
            .as_ref()
            .map(|profile| profile.id.as_str())
            != Some(lane.deployment_profile_id.as_str())
        {
            runtime_config.clear().await;
            return Err(crate::error::AppError::Config(
                "Synchronized lane does not belong to the assigned deployment profile".into(),
            ));
        }
    }

    // Store deployment profile if present
    let profile_id = if let Some(profile) = &device_config.deployment_profile {
        store_deployment_profile(&storage, profile).await?;
        Some(profile.id.clone())
    } else {
        None
    };

    // Store lane if present
    let lane_id = if let Some(lane) = &device_config.lane {
        store_lane(&storage, lane).await?;
        Some(lane.id.clone())
    } else {
        None
    };

    // Update device config record
    store_device_config(
        &storage,
        &device_id,
        profile_id.as_deref(),
        lane_id.as_deref(),
    )
    .await?;

    runtime_config
        .replace_device_configuration(
            device_config.deployment_profile.clone(),
            device_config.lane.clone(),
        )
        .await;

    // Explicit synchronization can provision bounded offline trust even when
    // the deployment's verification mode itself forbids network access.
    let snapshot = runtime_config.snapshot().await;
    let mut trust_profile_synced = false;
    if let (Some(organization_id), Some(policy_id)) = (
        snapshot.organization_id.as_deref(),
        snapshot.active_policy_id.as_deref(),
    ) {
        let policy = sync_selected_presentation_policy(
            &storage,
            &endpoint,
            &access_token,
            organization_id,
            policy_id,
        )
        .await?;
        let trust_profile_id = policy.selected_trust_profile_id()?;
        sync_selected_trust_profile(
            &storage,
            &endpoint,
            &access_token,
            organization_id,
            &trust_profile_id,
        )
        .await?;
        trust_profile_synced = true;
    }

    tracing::info!(
        device_id,
        ?profile_id,
        ?lane_id,
        "Device configuration synced successfully"
    );

    Ok(DeviceConfigSyncResult {
        device_id,
        profile_synced: device_config.deployment_profile.is_some(),
        lane_synced: device_config.lane.is_some(),
        trust_profile_synced,
        profile_id,
        lane_id,
    })
}

pub(crate) async fn sync_selected_presentation_policy(
    storage: &marty_app_storage::SecureStorage,
    endpoint: &str,
    access_token: &str,
    organization_id: &str,
    policy_id: &str,
) -> AppResult<CachedPresentationPolicy> {
    let source = normalize_trust_profile_endpoint(endpoint)?;
    let provider = GovernedPolicySyncProvider::new(source.clone(), access_token.into())?;
    let policy = match provider.fetch_selected(organization_id, policy_id).await {
        Ok(policy) => policy,
        Err(error) => {
            if TrustProfileSyncProvider::invalidates_cache(&error) {
                storage
                    .remove_governed_presentation_policy(&source, organization_id, policy_id)
                    .await?;
            }
            return Err(error.into());
        }
    };
    storage.store_governed_presentation_policy(&policy).await?;
    Ok(policy)
}

/// Get current runtime configuration snapshot
#[tauri::command]
pub async fn get_runtime_config(state: State<'_, AppState>) -> AppResult<serde_json::Value> {
    let snapshot = state.runtime_config.snapshot().await;
    serde_json::to_value(snapshot).map_err(|e| crate::error::AppError::Config(e.to_string()))
}

#[derive(Debug, serde::Serialize)]
pub struct DeviceConfigSyncResult {
    pub device_id: String,
    pub profile_synced: bool,
    pub lane_synced: bool,
    pub trust_profile_synced: bool,
    pub profile_id: Option<String>,
    pub lane_id: Option<String>,
}

/// Fetch and cache the owner-authorized document, including suspension changes.
pub(crate) async fn sync_selected_trust_profile(
    storage: &marty_app_storage::SecureStorage,
    endpoint: &str,
    access_token: &str,
    organization_id: &str,
    profile_id: &str,
) -> AppResult<CachedCertificateTrustProfile> {
    let source = normalize_trust_profile_endpoint(endpoint)?;
    let provider = TrustProfileSyncProvider::new(source.clone(), access_token.into())?;
    let profile = match provider.fetch_selected(organization_id, profile_id).await {
        Ok(profile) => profile,
        Err(error) => {
            if TrustProfileSyncProvider::invalidates_cache(&error) {
                storage
                    .remove_certificate_trust_profile(&source, organization_id, profile_id)
                    .await?;
            }
            return Err(error.into());
        }
    };
    // Resolve after persistence: an authoritative inactive/unsupported replacement
    // must not leave its previous active document available to an offline scan.
    storage.store_certificate_trust_profile(&profile).await?;
    Ok(profile)
}

// Storage helpers — persist deployment data to the app database.
// The runtime_config holds the live in-memory state; these helpers
// write through to SQLite for persistence across restarts.

async fn store_deployment_profile(
    storage: &Arc<marty_app_storage::SecureStorage>,
    profile: &DeploymentProfile,
) -> AppResult<()> {
    storage
        .store_deployment_profile(profile)
        .await
        .map_err(|e| crate::error::AppError::Config(e.to_string()))
}

async fn store_lane(storage: &Arc<marty_app_storage::SecureStorage>, lane: &Lane) -> AppResult<()> {
    storage
        .store_lane(lane)
        .await
        .map_err(|e| crate::error::AppError::Config(e.to_string()))
}

async fn store_device_config(
    storage: &Arc<marty_app_storage::SecureStorage>,
    device_id: &str,
    profile_id: Option<&str>,
    lane_id: Option<&str>,
) -> AppResult<()> {
    storage
        .store_device_config(device_id, profile_id, lane_id)
        .await
        .map_err(|e| crate::error::AppError::Config(e.to_string()))
}

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use base64::{Engine, engine::general_purpose};
use pumpkin_config::{AuthenticationConfig, networking::auth::TextureConfig};
use pumpkin_protocol::Property;
use reqwest::{StatusCode, Url};
use rsa::PublicKey as RsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use serde::Deserialize;
use thiserror::Error;
use uuid::Uuid;

use super::GameProfile;

/// Decoded contents of a player's `textures` profile property.
#[derive(Deserialize, Clone, Debug)]
#[expect(dead_code)]
#[serde(rename_all = "camelCase")]
pub struct ProfileTextures {
    timestamp: i64,
    profile_id: Uuid,
    profile_name: String,
    // Mojang always sends this, but third-party auth servers (drasl, Blessing Skin, ...)
    // omit it. It is unused here, so default it instead of failing to parse the profile.
    #[serde(default)]
    signature_required: bool,
    textures: HashMap<String, Texture>,
}

/// One texture entry, such as `SKIN` or `CAPE`, inside a `textures` property.
#[derive(Deserialize, Clone, Debug)]
#[expect(dead_code)]
pub struct Texture {
    url: String,
    metadata: Option<HashMap<String, String>>,
}

/// A single public key as published by an authentication service.
#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct JsonPublicKey {
    pub public_key: String,
}

/// Response of an authentication service's public key endpoint.
#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MojangPublicKeys {
    pub profile_property_keys: Vec<JsonPublicKey>,
    pub player_certificate_keys: Vec<JsonPublicKey>,
    pub authentication_keys: Option<Vec<JsonPublicKey>>,
}

const MOJANG_AUTHENTICATION_URL: &str = "https://sessionserver.mojang.com/session/minecraft/hasJoined?username={username}&serverId={server_hash}";
const MOJANG_PREVENT_PROXY_AUTHENTICATION_URL: &str = "https://sessionserver.mojang.com/session/minecraft/hasJoined?username={username}&serverId={server_hash}&ip={ip}";
const MOJANG_SERVICES_URL: &str = "https://api.minecraftservices.com/";
const MOJANG_PROFILE_BY_NAME_URL: &str =
    "https://api.mojang.com/users/profiles/minecraft/{username}";
const MOJANG_PROFILE_BY_UUID_URL: &str =
    "https://sessionserver.mojang.com/session/minecraft/profile/{uuid}?unsigned=false";
const ELY_BY_HAS_JOINED_URL: &str =
    "https://authserver.ely.by/session/hasJoined?username={username}&serverId={server_hash}";
const ELY_BY_PROFILE_BY_NAME_URL: &str =
    "https://authserver.ely.by/api/users/profiles/minecraft/{username}";
const ELY_BY_PROFILE_BY_UUID_URL: &str =
    "https://authserver.ely.by/session/profile/{uuid}?unsigned=false";
const ELY_BY_TEXTURE_DOMAINS: [&str; 2] = ["ely.by", ".ely.by"];

/// Creates an HTTP client using the configured authentication timeouts.
fn create_client(auth_config: &AuthenticationConfig) -> reqwest::Client {
    pumpkin_auth::client_builder()
        .connect_timeout(std::time::Duration::from_millis(
            auth_config.connect_timeout as u64,
        ))
        .timeout(std::time::Duration::from_millis(
            auth_config.read_timeout as u64,
        ))
        .build()
        .unwrap_or_default()
}

/// Fills the `{username}`, `{server_hash}` and `{ip}` placeholders of an auth URL template.
fn format_auth_url(url_template: &str, username: &str, server_hash: &str, ip: &IpAddr) -> String {
    url_template
        .replace("{username}", username)
        .replace("{server_hash}", server_hash)
        .replace("{ip}", &ip.to_string())
}

/// Sends a GET request to Mojang's (or custom/fallback) authentication servers to verify a client's Minecraft account.
///
/// **Purpose:**
///
/// This function is used to ensure that a client connecting to the server has a valid, premium Minecraft account.
/// If the primary authentication server is down or unreachable, it falls back to trying configured fallback servers.
///
/// **How it Works:**
///
/// 1. A client with a premium account sends a login request to the session server.
/// 2. Session servers verify the client's credentials and add the player to their server session list.
/// 3. Pumpkin attempts to authenticate the player against the primary auth server, falling back to secondary auth servers if the primary is down.
///
/// See <https://pumpkinmc.org/developer/networking/authentication>
pub async fn authenticate(
    username: &str,
    server_hash: &str,
    ip: &IpAddr,
    auth_config: &AuthenticationConfig,
) -> Result<GameProfile, AuthError> {
    authenticate_with_ely(
        username,
        server_hash,
        ip,
        auth_config,
        auth_config.ely_by.then_some(ELY_BY_HAS_JOINED_URL),
    )
    .await
}

async fn authenticate_with_ely(
    username: &str,
    server_hash: &str,
    ip: &IpAddr,
    auth_config: &AuthenticationConfig,
    ely_has_joined_url: Option<&str>,
) -> Result<GameProfile, AuthError> {
    let primary_url = if auth_config.prevent_proxy_connections {
        auth_config
            .prevent_proxy_connection_auth_url
            .as_deref()
            .unwrap_or(MOJANG_PREVENT_PROXY_AUTHENTICATION_URL)
    } else {
        auth_config
            .url
            .as_deref()
            .unwrap_or(MOJANG_AUTHENTICATION_URL)
    };

    let mut candidate_urls = Vec::with_capacity(1 + auth_config.fallbacks.len());
    candidate_urls.push(primary_url);
    for fallback in &auth_config.fallbacks {
        candidate_urls.push(fallback.as_str());
    }

    let client = create_client(auth_config);

    let mut unverified_count = 0;
    let mut last_unknown_status = None;
    let mut had_error = false;

    for url_template in candidate_urls {
        let address = format_auth_url(url_template, username, server_hash, ip);

        let response = match client.get(&address).send().await {
            Ok(resp) => resp,
            Err(err) => {
                tracing::warn!(
                    "Authentication server at '{address}' is down or unreachable: {err}"
                );
                had_error = true;
                continue;
            }
        };

        let status = response.status();
        if status.is_server_error() {
            tracing::warn!("Authentication server at '{address}' returned server error: {status}");
            had_error = true;
            continue;
        }

        match status {
            StatusCode::OK => match response.json::<GameProfile>().await {
                Ok(profile) => return Ok(profile),
                Err(err) => {
                    tracing::warn!("Failed to parse GameProfile response from '{address}': {err}");
                    had_error = true;
                }
            },
            StatusCode::NO_CONTENT => {
                unverified_count += 1;
            }
            other => {
                last_unknown_status = Some(other);
            }
        }
    }

    if let Some(ely_url) = ely_has_joined_url {
        let address = format_auth_url(ely_url, username, server_hash, ip);
        let mut ely_unverified = false;
        let mut ely_error = false;
        match authenticate_ely(&client, &address).await {
            Ok(Some(profile)) => return Ok(profile),
            Ok(None) => ely_unverified = true,
            Err(AuthError::UnknownStatusCode(status)) => {
                last_unknown_status = Some(status);
            }
            Err(_) => ely_error = true,
        }

        if had_error || ely_error {
            return Err(AuthError::FailedResponse);
        }
        if unverified_count > 0 || ely_unverified {
            return Err(AuthError::UnverifiedUsername);
        }
        return last_unknown_status.map_or(Err(AuthError::FailedResponse), |status| {
            Err(AuthError::UnknownStatusCode(status))
        });
    }

    if unverified_count > 0 {
        Err(AuthError::UnverifiedUsername)
    } else if let Some(status) = last_unknown_status {
        Err(AuthError::UnknownStatusCode(status))
    } else {
        Err(AuthError::FailedResponse)
    }
}

async fn authenticate_ely(
    client: &reqwest::Client,
    address: &str,
) -> Result<Option<GameProfile>, AuthError> {
    let response = match client.get(address).send().await {
        Ok(response) => response,
        Err(err) => {
            tracing::warn!(
                "Ely.by authentication server at '{address}' is down or unreachable: {err}"
            );
            return Err(AuthError::FailedResponse);
        }
    };

    let status = response.status();
    match status {
        StatusCode::OK => match response.json::<GameProfile>().await {
            Ok(profile) => Ok(Some(profile)),
            Err(err) => {
                tracing::warn!(
                    "Failed to parse Ely.by GameProfile response from '{address}': {err}"
                );
                Err(AuthError::FailedResponse)
            }
        },
        StatusCode::NO_CONTENT | StatusCode::UNAUTHORIZED => Ok(None),
        other if other.is_server_error() => {
            tracing::warn!(
                "Ely.by authentication server at '{address}' returned server error: {status}"
            );
            Err(AuthError::FailedResponse)
        }
        other => {
            tracing::warn!(
                "Ely.by authentication server at '{address}' returned unexpected status: {other}"
            );
            Err(AuthError::UnknownStatusCode(other))
        }
    }
}

/// Checks whether any enabled authentication provider knows this username.
pub async fn requires_authentication(
    username: &str,
    auth_config: &AuthenticationConfig,
) -> Result<bool, AuthError> {
    Ok(lookup_profile_by_name(username, auth_config)
        .await?
        .is_some())
}

/// Builds the texture policy for a login, including Ely.by domains when the provider is enabled.
#[must_use]
pub fn texture_config_for_login(auth_config: &AuthenticationConfig) -> TextureConfig {
    let mut textures = auth_config.textures.clone();
    if auth_config.ely_by {
        for domain in ELY_BY_TEXTURE_DOMAINS {
            if !textures
                .allowed_url_domains
                .iter()
                .any(|allowed| allowed == domain)
            {
                textures.allowed_url_domains.push(domain.to_string());
            }
        }
    }
    textures
}

/// Checks that a `textures` property decodes and only points at allowed texture URLs.
pub fn validate_textures(property: &Property, config: &TextureConfig) -> Result<(), TextureError> {
    let from64 = general_purpose::STANDARD
        .decode(property.value.as_bytes())
        .map_err(|e| TextureError::DecodeError(e.to_string()))?;
    let textures: ProfileTextures =
        serde_json::from_slice(&from64).map_err(|e| TextureError::JSONError(e.to_string()))?;
    for texture in textures.textures {
        let url = Url::parse(&texture.1.url).map_err(|_| TextureError::InvalidURL)?;
        is_texture_url_valid(&url, config)?;
    }
    Ok(())
}

/// Removes `textures` properties the config rejects, so an unusable texture costs the
/// player their skin instead of their login.
pub fn retain_valid_textures(profile: &mut GameProfile, config: &TextureConfig) {
    // Only the `textures` property holds base64 encoded texture JSON. Auth servers may add
    // other properties, e.g. authlib-injector's `uploadableTextures`, whose value is a comma
    // separated list such as `skin,cape`.
    let properties = profile.properties.load_full();
    let valid_properties: Vec<Property> = properties
        .iter()
        .filter(|property| {
            if property.name.as_ref() != "textures" {
                return true;
            }
            match validate_textures(property, config) {
                Ok(()) => true,
                Err(error) => {
                    tracing::warn!("Dropping textures of player '{}': {error}", profile.name);
                    false
                }
            }
        })
        .cloned()
        .collect();
    if valid_properties.len() != properties.len() {
        profile.properties.store(Arc::new(valid_properties));
    }
}

/// Checks a texture URL against the configured schemes and domains.
pub fn is_texture_url_valid(url: &Url, config: &TextureConfig) -> Result<(), TextureError> {
    let scheme = url.scheme();
    if !config
        .allowed_url_schemes
        .iter()
        .any(|allowed_scheme| scheme.ends_with(allowed_scheme))
    {
        return Err(TextureError::DisallowedUrlScheme(scheme.to_string()));
    }
    let Some(domain) = url.domain() else {
        return Err(TextureError::InvalidURL);
    };
    if !config
        .allowed_url_domains
        .iter()
        .any(|allowed_domain| is_domain_allowed(domain, allowed_domain))
    {
        return Err(TextureError::DisallowedUrlDomain(domain.to_string()));
    }
    Ok(())
}

fn is_domain_allowed(domain: &str, allowed: &str) -> bool {
    allowed
        .strip_prefix('.')
        .map_or(domain == allowed, |_| domain.ends_with(allowed))
}

/// Fetches the player certificate keys a services endpoint publishes.
pub async fn fetch_mojang_public_keys(
    auth_config: &AuthenticationConfig,
) -> Result<Vec<RsaPublicKey>, AuthError> {
    let services_url = auth_config
        .services_url
        .as_deref()
        .unwrap_or(MOJANG_SERVICES_URL);

    let url = format!("{services_url}/publickeys");

    let client = create_client(auth_config);
    let response = client
        .get(&url)
        .send()
        .await
        .map_err(|_| AuthError::FailedResponse)?;

    match response.status() {
        StatusCode::OK => {}
        StatusCode::NO_CONTENT => Err(AuthError::FailedResponse)?,
        other => Err(AuthError::UnknownStatusCode(other))?,
    }

    let public_keys: MojangPublicKeys =
        response.json().await.map_err(|_| AuthError::FailedParse)?;

    let as_rsa_keys = public_keys
        .player_certificate_keys
        .into_iter()
        .map(|key| {
            let decoded_key = general_purpose::STANDARD
                .decode(key.public_key.as_bytes())
                .map_err(|_| AuthError::FailedParse)?;
            RsaPublicKey::from_public_key_der(&decoded_key).map_err(|_| AuthError::FailedParse)
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(as_rsa_keys)
}

#[derive(Deserialize, Clone, Debug)]
struct MojangProfileByNameResponse {
    id: String,
    name: String,
}

/// Looks a player up by username and returns their UUID and current name.
pub async fn lookup_profile_by_name(
    name: &str,
    auth_config: &AuthenticationConfig,
) -> Result<Option<(Uuid, String)>, AuthError> {
    lookup_profile_by_name_with_ely(
        name,
        auth_config,
        auth_config.ely_by.then_some(ELY_BY_PROFILE_BY_NAME_URL),
    )
    .await
}

async fn lookup_profile_by_name_with_ely(
    name: &str,
    auth_config: &AuthenticationConfig,
    ely_lookup_url: Option<&str>,
) -> Result<Option<(Uuid, String)>, AuthError> {
    let primary_url = auth_config
        .profile_by_name_url
        .as_deref()
        .unwrap_or(MOJANG_PROFILE_BY_NAME_URL);

    let mut candidate_urls = Vec::with_capacity(1 + auth_config.profile_by_name_fallbacks.len());
    candidate_urls.push(primary_url);
    for fallback in &auth_config.profile_by_name_fallbacks {
        candidate_urls.push(fallback.as_str());
    }

    let client = create_client(auth_config);

    let mut not_found_count = 0;
    let mut last_unknown_status = None;
    let mut had_error = false;

    for url_template in candidate_urls {
        let address = url_template.replace("{username}", name);
        match lookup_profile_by_name_at_url(&client, &address).await {
            Ok(Some(profile)) => return Ok(Some(profile)),
            Ok(None) => not_found_count += 1,
            Err(AuthError::UnknownStatusCode(status)) => last_unknown_status = Some(status),
            Err(_) => had_error = true,
        }
    }

    if let Some(ely_url) = ely_lookup_url {
        let address = ely_url.replace("{username}", name);
        match lookup_profile_by_name_at_url(&client, &address).await {
            Ok(Some(profile)) => return Ok(Some(profile)),
            Ok(None) => {}
            Err(AuthError::UnknownStatusCode(status)) => last_unknown_status = Some(status),
            Err(_) => had_error = true,
        }
    }

    if had_error {
        Err(AuthError::FailedResponse)
    } else if not_found_count > 0 && last_unknown_status.is_none() {
        Ok(None)
    } else if let Some(status) = last_unknown_status {
        Err(AuthError::UnknownStatusCode(status))
    } else {
        Err(AuthError::FailedResponse)
    }
}

async fn lookup_profile_by_name_at_url(
    client: &reqwest::Client,
    address: &str,
) -> Result<Option<(Uuid, String)>, AuthError> {
    let response = match client.get(address).send().await {
        Ok(response) => response,
        Err(err) => {
            tracing::warn!("Profile lookup server at '{address}' is down or unreachable: {err}");
            return Err(AuthError::FailedResponse);
        }
    };

    let status = response.status();
    if status.is_server_error() {
        tracing::warn!("Profile lookup server at '{address}' returned server error: {status}");
        return Err(AuthError::FailedResponse);
    }

    match status {
        StatusCode::OK => match response.json::<MojangProfileByNameResponse>().await {
            Ok(profile) => {
                if let Ok(parsed_uuid) = Uuid::parse_str(&profile.id) {
                    Ok(Some((parsed_uuid, profile.name)))
                } else {
                    tracing::warn!("Profile lookup server at '{address}' returned an invalid UUID");
                    Err(AuthError::FailedResponse)
                }
            }
            Err(err) => {
                tracing::warn!("Failed to parse profile by name response from '{address}': {err}");
                Err(AuthError::FailedResponse)
            }
        },
        StatusCode::NO_CONTENT | StatusCode::NOT_FOUND => Ok(None),
        other => Err(AuthError::UnknownStatusCode(other)),
    }
}

/// Runs `lookup_profile_by_name` from synchronous code.
pub fn lookup_profile_by_name_blocking(
    name: &str,
    auth_config: &AuthenticationConfig,
    handle: Option<&tokio::runtime::Handle>,
) -> Result<Option<(Uuid, String)>, AuthError> {
    let current_handle = tokio::runtime::Handle::try_current().ok();
    let Some(handle) = handle.or(current_handle.as_ref()) else {
        return Err(AuthError::FailedParse);
    };

    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::block_in_place(|| handle.block_on(lookup_profile_by_name(name, auth_config)))
    } else {
        handle.block_on(lookup_profile_by_name(name, auth_config))
    }
}

/// Fetches a full profile, including its properties, for a UUID.
pub async fn fetch_profile_by_uuid(
    uuid: Uuid,
    auth_config: &AuthenticationConfig,
) -> Result<Option<GameProfile>, AuthError> {
    fetch_profile_by_uuid_with_ely(
        uuid,
        auth_config,
        auth_config.ely_by.then_some(ELY_BY_PROFILE_BY_UUID_URL),
    )
    .await
}

async fn fetch_profile_by_uuid_with_ely(
    uuid: Uuid,
    auth_config: &AuthenticationConfig,
    ely_profile_url: Option<&str>,
) -> Result<Option<GameProfile>, AuthError> {
    let primary_url = auth_config
        .profile_by_uuid_url
        .as_deref()
        .unwrap_or(MOJANG_PROFILE_BY_UUID_URL);

    let mut candidate_urls = Vec::with_capacity(1 + auth_config.profile_by_uuid_fallbacks.len());
    candidate_urls.push(primary_url);
    for fallback in &auth_config.profile_by_uuid_fallbacks {
        candidate_urls.push(fallback.as_str());
    }

    let client = create_client(auth_config);

    let mut not_found_count = 0;
    let mut last_unknown_status = None;
    let mut had_error = false;

    let uuid_simple = uuid.simple().to_string();

    for url_template in candidate_urls {
        let address = url_template
            .replace("{uuid}", &uuid_simple)
            .replace("{uuid_hyphenated}", &uuid.to_string());
        match fetch_profile_by_uuid_at_url(&client, &address).await {
            Ok(Some(profile)) => return Ok(Some(profile)),
            Ok(None) => not_found_count += 1,
            Err(AuthError::UnknownStatusCode(status)) => last_unknown_status = Some(status),
            Err(_) => had_error = true,
        }
    }

    if let Some(ely_url) = ely_profile_url {
        let address = ely_url
            .replace("{uuid}", &uuid_simple)
            .replace("{uuid_hyphenated}", &uuid.to_string());
        match fetch_profile_by_uuid_at_url(&client, &address).await {
            Ok(Some(profile)) => return Ok(Some(profile)),
            Ok(None) => {}
            Err(AuthError::UnknownStatusCode(status)) => last_unknown_status = Some(status),
            Err(_) => had_error = true,
        }
    }

    if had_error {
        Err(AuthError::FailedResponse)
    } else if not_found_count > 0 && last_unknown_status.is_none() {
        Ok(None)
    } else if let Some(status) = last_unknown_status {
        Err(AuthError::UnknownStatusCode(status))
    } else {
        Err(AuthError::FailedResponse)
    }
}

async fn fetch_profile_by_uuid_at_url(
    client: &reqwest::Client,
    address: &str,
) -> Result<Option<GameProfile>, AuthError> {
    let response = match client.get(address).send().await {
        Ok(response) => response,
        Err(err) => {
            tracing::warn!("Profile fetch server at '{address}' is down or unreachable: {err}");
            return Err(AuthError::FailedResponse);
        }
    };

    let status = response.status();
    if status.is_server_error() {
        tracing::warn!("Profile fetch server at '{address}' returned server error: {status}");
        return Err(AuthError::FailedResponse);
    }

    match status {
        StatusCode::OK => match response.json::<GameProfile>().await {
            Ok(profile) => Ok(Some(profile)),
            Err(err) => {
                tracing::warn!("Failed to parse GameProfile response from '{address}': {err}");
                Err(AuthError::FailedResponse)
            }
        },
        StatusCode::NO_CONTENT | StatusCode::NOT_FOUND => Ok(None),
        other => Err(AuthError::UnknownStatusCode(other)),
    }
}

/// Reasons an online mode login can be rejected.
#[derive(Error, Debug)]
pub enum AuthError {
    #[error("Authentication servers are down")]
    FailedResponse,
    #[error("Failed to verify username")]
    UnverifiedUsername,
    #[error("You are banned from Authentication servers")]
    Banned,
    #[error("You have disallowed actions from Authentication servers")]
    DisallowedAction,
    #[error("Failed to parse JSON into Game Profile")]
    FailedParse,
    #[error("Unknown Status Code {0}")]
    UnknownStatusCode(StatusCode),
}

/// Reasons a `textures` property is rejected.
#[derive(Error, Debug)]
pub enum TextureError {
    #[error("Invalid URL")]
    InvalidURL,
    #[error("Invalid URL scheme for player texture: {0}")]
    DisallowedUrlScheme(String),
    #[error("Invalid URL domain for player texture: {0}")]
    DisallowedUrlDomain(String),
    #[error("Failed to decode base64 player texture: {0}")]
    DecodeError(String),
    #[error("Failed to parse JSON from player texture: {0}")]
    JSONError(String),
}

#[cfg(test)]
mod tests {
    use arc_swap::ArcSwap;
    use std::sync::Arc;

    use super::{
        AuthError, AuthenticationConfig, Engine, ProfileTextures, Property, TextureConfig,
        authenticate_with_ely, general_purpose, is_texture_url_valid, retain_valid_textures,
        texture_config_for_login,
    };
    use crate::net::GameProfile;

    const TEXTURES: &str = r#"{"timestamp":0,"profileId":"069a79f444e94726a5befca90e38aaf5","profileName":"Notch","textures":{"SKIN":{"url":"https://textures.minecraft.net/texture/abc"}}}"#;

    fn profile_with(properties: Vec<Property>) -> GameProfile {
        GameProfile {
            id: uuid::Uuid::nil(),
            name: "Notch".to_string(),
            properties: ArcSwap::new(Arc::new(properties)),
            profile_actions: None,
        }
    }

    fn property(name: &str, value: &str) -> Property {
        Property {
            name: name.into(),
            value: value.into(),
            signature: None,
        }
    }

    fn encoded_textures(textures: &str) -> Property {
        property("textures", &general_purpose::STANDARD.encode(textures))
    }

    // authlib-injector servers add `uploadableTextures`, whose value is a comma separated
    // list rather than base64 encoded JSON.
    #[test]
    fn keeps_properties_that_are_not_textures() {
        let mut profile = profile_with(vec![
            property("uploadableTextures", "skin,cape"),
            encoded_textures(TEXTURES),
        ]);
        retain_valid_textures(&mut profile, &TextureConfig::default());
        let properties = profile.properties.load();
        let names: Vec<&str> = properties.iter().map(|p| &*p.name).collect();
        assert_eq!(names, ["uploadableTextures", "textures"]);
    }

    #[test]
    fn drops_textures_from_a_disallowed_domain() {
        let mut profile = profile_with(vec![encoded_textures(
            &TEXTURES.replace("textures.minecraft.net", "example.com"),
        )]);
        retain_valid_textures(&mut profile, &TextureConfig::default());
        assert!(profile.properties.load().is_empty());
    }

    #[test]
    fn ely_textures_are_retained_for_ely_logins() {
        let auth_config = AuthenticationConfig {
            ely_by: true,
            textures: TextureConfig {
                allowed_url_domains: vec![".minecraft.net".into()],
                ..TextureConfig::default()
            },
            ..AuthenticationConfig::default()
        };
        let textures = texture_config_for_login(&auth_config);
        let ely_textures = TEXTURES.replace(
            "https://textures.minecraft.net/texture/abc",
            "http://ely.by/storage/skins/abc.png",
        );
        let mut profile = profile_with(vec![
            encoded_textures(&ely_textures),
            property("ely", "value"),
        ]);
        retain_valid_textures(&mut profile, &textures);
        assert_eq!(profile.properties.load().len(), 2);

        let subdomain = reqwest::Url::parse("https://skinsystem.ely.by/skins/a.png").unwrap();
        assert!(is_texture_url_valid(&subdomain, &textures).is_ok());
        let lookalike = reqwest::Url::parse("http://notely.by/skin.png").unwrap();
        assert!(matches!(
            is_texture_url_valid(&lookalike, &textures),
            Err(super::TextureError::DisallowedUrlDomain(_))
        ));
    }

    async fn spawn_ely_mock() -> Result<
        (
            std::net::SocketAddr,
            tokio::task::JoinHandle<Result<(), std::io::Error>>,
        ),
        Box<dyn std::error::Error>,
    > {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let n = stream.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..n]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&request);
                let path = request.lines().next().unwrap_or_default();
                let (status, body) = if path.starts_with("GET /primary") {
                    ("204 No Content", "")
                } else if path.starts_with("GET /elyprofile") && path.contains("username=ElyUser") {
                    (
                        "200 OK",
                        r#"{"id":"069a79f444e94726a5befca90e38aaf5","name":"ElyUser"}"#,
                    )
                } else if path.starts_with("GET /elyprofile") && path.contains("username=ElyDown") {
                    ("500 Internal Server Error", "")
                } else if path.starts_with("GET /elyprofile") {
                    ("204 No Content", "")
                } else if path.starts_with("GET /ely") && path.contains("username=ElyUser") {
                    (
                        "200 OK",
                        r#"{"id":"069a79f444e94726a5befca90e38aaf5","name":"ElyUser","properties":[{"name":"textures","value":"e30=","signature":"sig"}]}"#,
                    )
                } else if path.starts_with("GET /ely") && path.contains("username=ElyDown") {
                    ("500 Internal Server Error", "")
                } else if path.starts_with("GET /ely") {
                    (
                        "401 Unauthorized",
                        r#"{"error":"ForbiddenOperationException"}"#,
                    )
                } else {
                    ("404 Not Found", "")
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await?;
                stream.shutdown().await?;
            }
            Ok::<(), std::io::Error>(())
        });
        Ok((addr, task))
    }

    #[tokio::test]
    async fn ely_verification_falls_back_and_reports_server_failures()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::net::{IpAddr, Ipv4Addr};

        let (addr, mock) = spawn_ely_mock().await?;
        let config = AuthenticationConfig {
            url: Some(format!(
                "http://{addr}/primary?username={{username}}&serverId={{server_hash}}"
            )),
            ..AuthenticationConfig::default()
        };
        let ely_url = format!("http://{addr}/ely?username={{username}}&serverId={{server_hash}}");
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let profile =
            authenticate_with_ely("ElyUser", "hash", &ip, &config, Some(&ely_url)).await?;
        assert_eq!(profile.name, "ElyUser");
        assert_eq!(profile.properties.load().len(), 1);

        assert!(matches!(
            authenticate_with_ely("Nobody", "hash", &ip, &config, Some(&ely_url)).await,
            Err(AuthError::UnverifiedUsername)
        ));
        assert!(matches!(
            authenticate_with_ely("ElyDown", "hash", &ip, &config, Some(&ely_url)).await,
            Err(AuthError::FailedResponse)
        ));

        mock.abort();
        Ok(())
    }

    #[tokio::test]
    async fn ely_profile_lookup_is_used_for_hybrid_detection()
    -> Result<(), Box<dyn std::error::Error>> {
        let (addr, mock) = spawn_ely_mock().await?;
        let lookup_config = AuthenticationConfig {
            profile_by_name_url: Some(format!("http://{addr}/primary?username={{username}}")),
            ..AuthenticationConfig::default()
        };
        let ely_lookup_url = format!("http://{addr}/elyprofile?username={{username}}");
        let (uuid, name) = super::lookup_profile_by_name_with_ely(
            "ElyUser",
            &lookup_config,
            Some(&ely_lookup_url),
        )
        .await?
        .unwrap();
        assert_eq!(name, "ElyUser");
        assert_eq!(
            uuid,
            uuid::Uuid::parse_str("069a79f444e94726a5befca90e38aaf5")?
        );
        assert!(
            super::lookup_profile_by_name_with_ely("Nobody", &lookup_config, Some(&ely_lookup_url))
                .await?
                .is_none()
        );
        assert!(matches!(
            super::lookup_profile_by_name_with_ely(
                "ElyDown",
                &lookup_config,
                Some(&ely_lookup_url)
            )
            .await,
            Err(AuthError::FailedResponse)
        ));

        mock.abort();
        Ok(())
    }

    // Third-party auth servers (drasl, Blessing Skin, littleskin.cn) don't send
    // `signatureRequired`. The profile must still parse. See issue #301.
    #[test]
    fn parses_profile_without_signature_required() {
        let json = r#"{
            "timestamp": 0,
            "profileId": "069a79f444e94726a5befca90e38aaf5",
            "profileName": "Notch",
            "textures": {}
        }"#;
        let profile: ProfileTextures =
            serde_json::from_slice(json.as_bytes()).expect("profile should parse");
        assert!(!profile.signature_required);
    }

    #[test]
    fn parses_profile_with_signature_required() {
        let json = r#"{
            "timestamp": 0,
            "profileId": "069a79f444e94726a5befca90e38aaf5",
            "profileName": "Notch",
            "signatureRequired": true,
            "textures": {}
        }"#;
        let profile: ProfileTextures =
            serde_json::from_slice(json.as_bytes()).expect("profile should parse");
        assert!(profile.signature_required);
    }

    #[test]
    fn format_auth_url() {
        let template =
            "https://auth.example.com/hasJoined?username={username}&serverId={server_hash}&ip={ip}";
        let formatted = super::format_auth_url(
            template,
            "Player1",
            "hash123",
            &"127.0.0.1".parse().unwrap(),
        );
        assert_eq!(
            formatted,
            "https://auth.example.com/hasJoined?username=Player1&serverId=hash123&ip=127.0.0.1"
        );
    }

    #[test]
    fn auth_config_fallbacks_deserialization() {
        let json_str = r#"{
            "enabled": true,
            "url": "https://primary.auth/hasJoined?username={username}&serverId={server_hash}",
            "fallbacks": [
                "https://fallback1.auth/hasJoined?username={username}&serverId={server_hash}",
                "https://fallback2.auth/hasJoined?username={username}&serverId={server_hash}"
            ]
        }"#;
        let config: pumpkin_config::AuthenticationConfig =
            serde_json::from_str(json_str).expect("config should deserialize");
        assert_eq!(
            config.url.as_deref(),
            Some("https://primary.auth/hasJoined?username={username}&serverId={server_hash}")
        );
        assert_eq!(config.fallbacks.len(), 2);
        assert_eq!(
            config.fallbacks[0],
            "https://fallback1.auth/hasJoined?username={username}&serverId={server_hash}"
        );
    }

    #[test]
    fn auth_config_fallback_urls_alias_deserialization() {
        let json_str = r#"{
            "enabled": true,
            "fallback_urls": [
                "https://fallback1.auth/hasJoined?username={username}&serverId={server_hash}"
            ]
        }"#;
        let config: pumpkin_config::AuthenticationConfig =
            serde_json::from_str(json_str).expect("config with alias should deserialize");
        assert_eq!(config.fallbacks.len(), 1);
        assert_eq!(
            config.fallbacks[0],
            "https://fallback1.auth/hasJoined?username={username}&serverId={server_hash}"
        );
    }
}

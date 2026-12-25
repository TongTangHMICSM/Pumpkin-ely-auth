use std::{net::Ipv4Addr, time::Duration};

use bytes::Bytes;
use pumpkin_config::{AdvancedConfiguration, BasicConfiguration, TelemetryConfig};
use pumpkin_protocol::{
    ClientPacket, RawPacket, ServerPacket,
    java::{
        client::login::{CLoginDisconnect, CSetCompression},
        packet_decoder::TCPNetworkDecoder,
    },
    packet::MultiVersionJavaPacket,
};
use pumpkin_util::version::JavaMinecraftVersion;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey, pkcs8::DecodePublicKey};
use tokio::io::DuplexStream;

use super::*;
use crate::{data::VanillaData, net::PacketRateLimiter};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SECRET: [u8; 16] = [7; 16];
const REGISTERED_UUID: &str = "11111111-1111-4111-8111-111111111111";
const ELY_TEXTURES: &str = "eyJ0aW1lc3RhbXAiOjAsInByb2ZpbGVJZCI6IjExMTExMTExLTExMTEtNDExMS04MTExLTExMTExMTExMTExMSIsInByb2ZpbGVOYW1lIjoiUmVnaXN0ZXJlZCIsInRleHR1cmVzIjp7IlNLSU4iOnsidXJsIjoiaHR0cDovL2VseS5ieS9zdG9yYWdlL3NraW5zL3Rlc3QucG5nIn19fQ==";

struct AuthMock {
    address: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

async fn spawn_auth_mock() -> Result<AuthMock, Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..n]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8_lossy(&request);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or_default();
                let (status, content_type, body) = if path == "/profiles/Registered" {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"id":"22222222-2222-4222-8222-222222222222","name":"Registered"}"#
                            .to_string(),
                    )
                } else if path == "/profiles/OfflinePlayer" {
                    ("204 No Content", "text/plain", String::new())
                } else if path == "/profiles/ApiDown" {
                    ("500 Internal Server Error", "text/plain", String::new())
                } else if path.starts_with("/session") && path.contains("username=Registered") {
                    (
                        "200 OK",
                        "application/json",
                        format!(
                            r#"{{"id":"{REGISTERED_UUID}","name":"Registered","properties":[{{"name":"textures","value":"{ELY_TEXTURES}","signature":"sig"}}]}}"#
                        ),
                    )
                } else if path.starts_with("/session") {
                    ("204 No Content", "text/plain", String::new())
                } else {
                    ("404 Not Found", "text/plain", String::new())
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Ok(AuthMock { address, task })
}

async fn hybrid_server(
    folder: &tempfile::TempDir,
    mock: &AuthMock,
) -> Result<Arc<Server>, Box<dyn std::error::Error>> {
    let basic = BasicConfiguration {
        default_level_name: folder.path().to_string_lossy().into_owned(),
        allow_nether: false,
        allow_end: false,
        ..Default::default()
    };
    let mut advanced = AdvancedConfiguration::default();
    advanced.networking.java.online_mode = true;
    advanced.networking.java.encryption = true;
    advanced.networking.java.compression.enabled = false;
    advanced.networking.java.authentication.offline_fallback = true;
    advanced.networking.java.authentication.profile_by_name_url =
        Some(format!("http://{}/profiles/{{username}}", mock.address));
    advanced.networking.java.authentication.url = Some(format!(
        "http://{}/session?username={{username}}&serverId={{server_hash}}",
        mock.address
    ));
    advanced.networking.bedrock.online_mode = false;
    Ok(Server::new(
        basic,
        advanced,
        TelemetryConfig::default(),
        VanillaData::default(),
        Vec::new(),
    )
    .await?)
}

/// An offline server that still encrypts, so no session server is involved.
async fn encrypting_server(
    folder: &tempfile::TempDir,
) -> Result<Arc<Server>, Box<dyn std::error::Error>> {
    let basic = BasicConfiguration {
        default_level_name: folder.path().to_string_lossy().into_owned(),
        allow_nether: false,
        allow_end: false,
        ..Default::default()
    };
    let mut advanced = AdvancedConfiguration::default();
    advanced.networking.java.online_mode = false;
    advanced.networking.java.encryption = true;
    advanced.networking.bedrock.online_mode = false;
    Ok(Server::new(
        basic,
        advanced,
        TelemetryConfig::default(),
        VanillaData::default(),
        Vec::new(),
    )
    .await?)
}

/// A connection of a `version` client in the login state, and what its client receives.
fn login_connection(
    server: &Arc<Server>,
    version: JavaMinecraftVersion,
) -> (PendingConnection, TCPNetworkDecoder<DuplexStream>) {
    let (transport, peer) = tokio::io::duplex(1 << 16);
    let (read, write) = tokio::io::split(transport);
    let connection = PendingConnection::from_transport(
        Box::new(read),
        Box::new(write),
        (Ipv4Addr::LOCALHOST, 0).into(),
        0,
        PacketRateLimiter::new(false, 0.0, 0.0),
        Arc::downgrade(server),
    );
    connection.version.store(version);
    connection.connection_state.store(ConnectionState::Login);
    (connection, TCPNetworkDecoder::new(peer))
}

async fn receive(
    client: &mut TCPNetworkDecoder<DuplexStream>,
) -> Result<RawPacket, Box<dyn std::error::Error>> {
    Ok(tokio::time::timeout(Duration::from_secs(10), client.get_raw_packet()).await??)
}

/// `packet` as it reaches core, in `layout`.
fn serverbound<P: ClientPacket + MultiVersionJavaPacket>(
    packet: &P,
    layout: JavaMinecraftVersion,
) -> Result<RawPacket, Box<dyn std::error::Error>> {
    let mut payload = Vec::new();
    packet.write_packet_data(&mut payload, &layout)?;
    Ok(RawPacket {
        id: P::to_id(layout),
        payload: Bytes::from(payload),
    })
}

/// Clients before 26.4 log in with RSA and a verify token, in the 26.3 layout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clients_before_26_4_log_in_with_rsa() -> TestResult {
    let folder = tempfile::tempdir()?;
    let server = encrypting_server(&folder).await?;
    let (mut connection, mut client) = login_connection(&server, JavaMinecraftVersion::V_26_3);

    let start = SLoginStart {
        name: "Steve".into(),
        uuid: Uuid::from_u128(1),
    };
    let start = serverbound(&start, CURRENT_MC_VERSION)?;
    assert!(connection.handle_packet(&server, &start).await?.is_none());

    let packet = receive(&mut client).await?;
    assert_eq!(packet.id, CEncryptionRequest::to_id(CURRENT_MC_VERSION));
    let mut payload = &packet.payload[..];
    let request = CEncryptionRequest::read(&mut payload, &JavaMinecraftVersion::V_26_3)?;
    assert!(payload.is_empty());
    assert_eq!(request.verify_token.len(), 4);

    let key = RsaPublicKey::from_public_key_der(request.public_key)?;
    let encrypt = |data: &[u8]| key.encrypt(&mut rand::rng(), Pkcs1v15Encrypt, data);
    let response = SEncryptionResponse::Rsa {
        shared_secret: encrypt(&SECRET)?.into_boxed_slice(),
        verify_token: encrypt(request.verify_token)?.into_boxed_slice(),
    };
    let response = serverbound(&response, JavaMinecraftVersion::V_26_3)?;
    assert!(
        connection
            .handle_packet(&server, &response)
            .await?
            .is_none()
    );
    assert!(!connection.is_closed());
    assert!(connection.login_success_sent);

    // What follows is encrypted with the shared secret.
    client.set_encryption(&SECRET, &SECRET)?;
    assert_eq!(
        receive(&mut client).await?.id,
        CSetCompression::to_id(CURRENT_MC_VERSION)
    );

    for world in server.worlds.load().iter() {
        world.level.shutdown().await;
    }
    Ok(())
}

/// The client must not learn from the rejection how its data decrypted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rsa_rejections_look_the_same() -> TestResult {
    let folder = tempfile::tempdir()?;
    let server = encrypting_server(&folder).await?;

    let mut rejections = Vec::new();
    for case in ["token size", "token value", "secret size", "secret length"] {
        let (mut connection, mut client) = login_connection(&server, JavaMinecraftVersion::V_26_3);
        let start = SLoginStart {
            name: "Steve".into(),
            uuid: Uuid::from_u128(1),
        };
        let start = serverbound(&start, CURRENT_MC_VERSION)?;
        assert!(connection.handle_packet(&server, &start).await?.is_none());
        let packet = receive(&mut client).await?;
        let request =
            CEncryptionRequest::read(&mut &packet.payload[..], &JavaMinecraftVersion::V_26_3)?;

        let key = RsaPublicKey::from_public_key_der(request.public_key)?;
        let encrypt = |data: &[u8]| key.encrypt(&mut rand::rng(), Pkcs1v15Encrypt, data);
        // Not as long as the key; the RSA crate hides invalid padding itself.
        let invalid = vec![0];
        let token = encrypt(request.verify_token)?;
        let (shared_secret, verify_token) = match case {
            "token size" => (encrypt(&SECRET)?, invalid),
            "token value" => (encrypt(&SECRET)?, encrypt(b"wrong")?),
            "secret size" => (invalid, token),
            _ => (encrypt(&SECRET[1..])?, token),
        };
        let response = SEncryptionResponse::Rsa {
            shared_secret: shared_secret.into_boxed_slice(),
            verify_token: verify_token.into_boxed_slice(),
        };
        let response = serverbound(&response, JavaMinecraftVersion::V_26_3)?;
        assert!(matches!(
            connection.handle_packet(&server, &response).await?,
            Some(PacketHandlerResult::Stop)
        ));
        let rejection = receive(&mut client).await?;
        rejections.push((case, rejection.id, rejection.payload));
    }
    for (case, id, payload) in &rejections {
        assert_eq!(
            (id, payload),
            (&rejections[0].1, &rejections[0].2),
            "{case}"
        );
    }

    for world in server.worlds.load().iter() {
        world.level.shutdown().await;
    }
    Ok(())
}

/// Current clients keep the key exchange and its layout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn current_clients_get_the_key_exchange() -> TestResult {
    let folder = tempfile::tempdir()?;
    let server = encrypting_server(&folder).await?;
    let (mut connection, mut client) = login_connection(&server, CURRENT_MC_VERSION);

    let start = SLoginStart {
        name: "Steve".into(),
        uuid: Uuid::from_u128(1),
    };
    let start = serverbound(&start, CURRENT_MC_VERSION)?;
    assert!(connection.handle_packet(&server, &start).await?.is_none());

    let packet = receive(&mut client).await?;
    let mut payload = &packet.payload[..];
    let request = CEncryptionRequest::read(&mut payload, &CURRENT_MC_VERSION)?;
    assert!(payload.is_empty());
    assert!(request.verify_token.is_empty());
    assert!(connection.session_key_exchange.is_some());

    for world in server.worlds.load().iter() {
        world.level.shutdown().await;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_login_allows_offline_and_authenticates_registered_players() -> TestResult {
    let folder = tempfile::tempdir()?;
    let mock = spawn_auth_mock().await?;
    let server = hybrid_server(&folder, &mock).await?;

    let (mut offline_connection, mut offline_client) =
        login_connection(&server, JavaMinecraftVersion::V_26_3);
    let start = SLoginStart {
        name: "OfflinePlayer".into(),
        uuid: Uuid::from_u128(42),
    };
    let start = serverbound(&start, CURRENT_MC_VERSION)?;
    assert!(
        offline_connection
            .handle_packet(&server, &start)
            .await?
            .is_none()
    );
    assert!(!offline_connection.online_mode);
    let packet = receive(&mut offline_client).await?;
    assert_eq!(packet.id, CEncryptionRequest::to_id(CURRENT_MC_VERSION));
    let request =
        CEncryptionRequest::read(&mut &packet.payload[..], &JavaMinecraftVersion::V_26_3)?;
    assert!(!request.should_authenticate);
    let key = RsaPublicKey::from_public_key_der(request.public_key)?;
    let encrypt = |data: &[u8]| key.encrypt(&mut rand::rng(), Pkcs1v15Encrypt, data);
    let response = SEncryptionResponse::Rsa {
        shared_secret: encrypt(&SECRET)?.into_boxed_slice(),
        verify_token: encrypt(request.verify_token)?.into_boxed_slice(),
    };
    let response = serverbound(&response, JavaMinecraftVersion::V_26_3)?;
    assert!(
        offline_connection
            .handle_packet(&server, &response)
            .await?
            .is_none()
    );
    assert!(offline_connection.login_success_sent);
    let profile = offline_connection.gameprofile.clone().unwrap();
    assert_eq!(profile.id, offline_uuid("OfflinePlayer"));
    assert!(profile.properties.load().is_empty());
    offline_client.set_encryption(&SECRET, &SECRET)?;
    let packet = receive(&mut offline_client).await?;
    assert_eq!(packet.id, CLoginSuccess::to_id(CURRENT_MC_VERSION));

    let (mut failed_connection, mut failed_client) =
        login_connection(&server, JavaMinecraftVersion::V_26_3);
    let start = SLoginStart {
        name: "ApiDown".into(),
        uuid: Uuid::nil(),
    };
    let start = serverbound(&start, CURRENT_MC_VERSION)?;
    assert!(matches!(
        failed_connection.handle_packet(&server, &start).await?,
        Some(PacketHandlerResult::Stop)
    ));
    assert!(failed_connection.is_closed());
    let packet = receive(&mut failed_client).await?;
    assert_eq!(packet.id, CLoginDisconnect::to_id(CURRENT_MC_VERSION));

    let (mut online_connection, mut online_client) =
        login_connection(&server, JavaMinecraftVersion::V_26_3);
    let start = SLoginStart {
        name: "Registered".into(),
        uuid: Uuid::from_u128(7),
    };
    let start = serverbound(&start, CURRENT_MC_VERSION)?;
    assert!(
        online_connection
            .handle_packet(&server, &start)
            .await?
            .is_none()
    );
    assert!(online_connection.online_mode);
    let packet = receive(&mut online_client).await?;
    assert_eq!(packet.id, CEncryptionRequest::to_id(CURRENT_MC_VERSION));
    let request =
        CEncryptionRequest::read(&mut &packet.payload[..], &JavaMinecraftVersion::V_26_3)?;
    let key = RsaPublicKey::from_public_key_der(request.public_key)?;
    let encrypt = |data: &[u8]| key.encrypt(&mut rand::rng(), Pkcs1v15Encrypt, data);
    let response = SEncryptionResponse::Rsa {
        shared_secret: encrypt(&SECRET)?.into_boxed_slice(),
        verify_token: encrypt(request.verify_token)?.into_boxed_slice(),
    };
    let response = serverbound(&response, JavaMinecraftVersion::V_26_3)?;
    assert!(
        online_connection
            .handle_packet(&server, &response)
            .await?
            .is_none()
    );
    let profile = online_connection.gameprofile.clone().unwrap();
    assert_eq!(profile.id, Uuid::parse_str(REGISTERED_UUID)?);
    assert_eq!(profile.name, "Registered");
    assert_eq!(profile.properties.load().len(), 1);
    online_client.set_encryption(&SECRET, &SECRET)?;
    let packet = receive(&mut online_client).await?;
    assert_eq!(packet.id, CLoginSuccess::to_id(CURRENT_MC_VERSION));

    for world in server.worlds.load().iter() {
        world.level.shutdown().await;
    }
    mock.task.abort();
    Ok(())
}

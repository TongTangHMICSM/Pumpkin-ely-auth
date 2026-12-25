use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::serve::Listener;
use pumpkin_config::networking::bedrock::NetherNetConfig;
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_util::sync::CancellationToken;
use tracing::debug;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const TLS_HANDSHAKE_RECORD: u8 = 0x16;
const CONNECTION_QUEUE_SIZE: usize = 128;

pub(super) fn load_tls_acceptor(config: &NetherNetConfig) -> io::Result<Option<TlsAcceptor>> {
    let (Some(certificate), Some(private_key)) =
        (&config.https_certificate, &config.https_private_key)
    else {
        return Ok(None);
    };

    let certificates = CertificateDer::pem_file_iter(certificate)
        .map_err(|error| {
            invalid_config(format!(
                "Failed to read Bedrock NetherNet HTTPS certificate '{}': {error}",
                certificate.display()
            ))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            invalid_config(format!(
                "Failed to parse Bedrock NetherNet HTTPS certificate '{}': {error}",
                certificate.display()
            ))
        })?;
    let key = PrivateKeyDer::from_pem_file(private_key).map_err(|error| {
        invalid_config(format!(
            "Failed to read Bedrock NetherNet HTTPS private key '{}': {error}",
            private_key.display()
        ))
    })?;

    let mut tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| {
        invalid_config(format!(
            "Failed to configure Bedrock NetherNet TLS: {error}"
        ))
    })?
    .with_no_client_auth()
    .with_single_cert(certificates, key)
    .map_err(|error| {
        invalid_config(format!(
            "Invalid Bedrock NetherNet HTTPS certificate or private key: {error}"
        ))
    })?;
    // The signaling router is HTTP/1.1 only, even when clients offer h2 as well.
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Some(TlsAcceptor::from(Arc::new(tls))))
}

fn invalid_config(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Accepts TCP signaling connections, wrapping TLS clients and leaving plain HTTP clients as-is.
pub(super) struct SignalingListener {
    connections: mpsc::Receiver<(SignalingStream, SocketAddr)>,
    local_addr: SocketAddr,
}

impl SignalingListener {
    pub(super) fn bind(
        tcp: TcpListener,
        tls: Option<TlsAcceptor>,
        stop_token: &CancellationToken,
    ) -> io::Result<Self> {
        let local_addr = tcp.local_addr()?;
        let (sender, connections) = mpsc::channel(CONNECTION_QUEUE_SIZE);
        let stop_token = stop_token.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop_token.cancelled() => break,
                    accepted = tcp.accept() => accepted,
                };
                match accepted {
                    Ok((stream, address)) => {
                        let sender = sender.clone();
                        let tls = tls.clone();
                        let stop_token = stop_token.clone();
                        tokio::spawn(async move {
                            if let Some(stream) = prepare_stream(stream, tls, &stop_token).await {
                                let _ = sender.send((stream, address)).await;
                            }
                        });
                    }
                    Err(error) => {
                        debug!("Bedrock NetherNet signaling accept failed: {error}");
                        tokio::select! {
                            () = stop_token.cancelled() => break,
                            () = tokio::time::sleep(ACCEPT_BACKOFF) => {}
                        }
                    }
                }
            }
        });
        Ok(Self {
            connections,
            local_addr,
        })
    }
}

impl Listener for SignalingListener {
    type Io = SignalingStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.connections.recv().await {
            Some(connection) => connection,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

async fn prepare_stream(
    stream: TcpStream,
    tls: Option<TlsAcceptor>,
    stop_token: &CancellationToken,
) -> Option<SignalingStream> {
    let _ = stream.set_nodelay(true);
    let mut first_byte = [0u8; 1];
    let peeked = tokio::select! {
        () = stop_token.cancelled() => return None,
        result = timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first_byte)) => result,
    };
    let first_byte = match peeked {
        Ok(Ok(1)) => first_byte[0],
        _ => return None,
    };

    if first_byte != TLS_HANDSHAKE_RECORD {
        return Some(SignalingStream::Plain(stream));
    }
    let Some(tls) = tls else {
        return Some(SignalingStream::Plain(stream));
    };
    let handshake = tokio::select! {
        () = stop_token.cancelled() => return None,
        result = timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)) => result,
    };
    match handshake {
        Ok(Ok(stream)) => Some(SignalingStream::Tls(Box::new(stream))),
        Ok(Err(error)) => {
            debug!("Bedrock NetherNet TLS handshake failed: {error}");
            None
        }
        Err(_) => {
            debug!("Bedrock NetherNet TLS handshake timed out");
            None
        }
    }
}

pub(super) enum SignalingStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for SignalingStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buffer),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buffer),
        }
    }
}

impl AsyncWrite for SignalingStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buffer),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, buffer),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use axum::{Router, routing::get, serve::ListenerExt};
    use tokio_util::sync::CancellationToken;

    use super::*;

    #[tokio::test]
    async fn serves_http_and_https_on_the_same_port() -> Result<(), Box<dyn std::error::Error>> {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
        let directory = tempfile::tempdir()?;
        let certificate = directory.path().join("certificate.pem");
        let private_key = directory.path().join("private-key.pem");
        std::fs::write(&certificate, generated.cert.pem())?;
        std::fs::write(&private_key, generated.signing_key.serialize_pem())?;
        let config = NetherNetConfig {
            https_certificate: Some(certificate),
            https_private_key: Some(private_key),
            ..NetherNetConfig::default()
        };
        let tls = load_tls_acceptor(&config)?.expect("TLS acceptor should be configured");
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = tcp.local_addr()?;
        let stop_token = CancellationToken::new();
        let listener = SignalingListener::bind(tcp, Some(tls), &stop_token)?;
        let app = Router::new().route("/v1/join", get(|| async { "ok" }));
        let server_stop = stop_token.clone();
        let server = tokio::spawn(async move {
            axum::serve(
                listener.tap_io(|_| {}),
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(server_stop.cancelled_owned())
            .await
        });

        let client = pumpkin_auth::client_builder().build()?;
        let plain = client
            .get(format!("http://{address}/v1/join"))
            .send()
            .await?;
        assert_eq!(plain.status(), reqwest::StatusCode::OK);
        assert_eq!(plain.text().await?, "ok");

        let tls_client = pumpkin_auth::client_builder()
            .danger_accept_invalid_certs(true)
            .build()?;
        let secure = tls_client
            .get(format!("https://{address}/v1/join"))
            .send()
            .await?;
        assert_eq!(secure.status(), reqwest::StatusCode::OK);
        assert_eq!(secure.text().await?, "ok");

        stop_token.cancel();
        server.await??;
        Ok(())
    }
}

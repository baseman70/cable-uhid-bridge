//! Tunnel functions
#[cfg(doc)]
use crate::stubs::*;

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::time::Duration;

use async_trait::async_trait;
use crypto_glue::{
    ecdh_p256::{EcdhP256EphemeralSecret, EcdhP256PublicKey},
    traits::Zeroizing,
};
use futures::{SinkExt, StreamExt};
use serde::Serialize;
use serde_cbor_2::{ser::to_vec_packed, Value};
use tokio::net::TcpStream;
#[cfg(feature = "cable")]
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        client::IntoClientRequest,
        http::HeaderValue,
        protocol::{frame::coding::CloseCode, CloseFrame},
        Message,
    },
};
use tokio_tungstenite::{tungstenite::http::Uri, MaybeTlsStream, WebSocketStream};
use webauthn_rs_proto::AuthenticatorTransport;

use crate::{
    cable::{
        btle::{Advertiser, FIDO_CABLE_SERVICE_U16},
        discovery::{Discovery, Eid},
        framing::{CableFrame, CableFrameType},
        noise::{CableNoise, Crypter},
        CableState, Psk,
    },
    crypto::compute_sha256,
    ctap2::{
        commands::{value_to_vec_u8, GetInfoResponse},
        CBORResponse, CtapAuthenticator,
    },
    error::CtapError,
    prelude::WebauthnCError,
    transport::Token,
    ui::UiCallback,
};

/// Manually-assigned domains.
///
/// Source: <https://source.chromium.org/chromium/chromium/src/+/main:device/fido/cable/v2_handshake.cc;l=123-125;drc=6767131b3528fefd866f604b32ebbb278c35d395>
const ASSIGNED_DOMAINS: [&str; 2] = [
    // Google
    "cable.ua5v.com",
    // Apple
    "cable.auth.com",
];

/// The number of manually-assigned domains known by this module.
pub const ASSIGNED_DOMAINS_COUNT: u32 = ASSIGNED_DOMAINS.len() as u32;

const TUNNEL_SERVER_SALT: &[u8] = b"caBLEv2 tunnel server domain\0\0\0";
const TUNNEL_SERVER_ID_OFFSET: usize = TUNNEL_SERVER_SALT.len() - 3;
const TUNNEL_SERVER_TLDS: [&str; 4] = [".com", ".org", ".net", ".info"];
const BASE32_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Derives a caBLE tunnel server hostname from a `domain_id`.
///
/// Returns a hostname (eg: `cable.ua5v.com`) on success, or `None` if
/// `domain_id` is unknown.
///
/// **Reference:** [Chromium's `tunnelserver::DecodeDomain`][0]
///
/// ## Example
///
/// ```
/// use webauthn_authenticator_rs::cable::get_domain;
///
/// // Known static assignment
/// assert_eq!(get_domain(0).unwrap(), "cable.ua5v.com");
///
/// // Unknown static assignment
/// assert_eq!(get_domain(255), None);
///
/// // Hostname derived from checksum
/// assert_eq!(get_domain(266).unwrap(), "cable.wufkweyy3uaxb.com");
/// ```
///
/// **Tip:** The `cable_domain` example derives tunnel server hostnames at the
/// command line. For more information, run:
///
/// ```sh
/// cargo run --example cable_domain --features cable -- --help
/// ```
///
/// [0]: https://source.chromium.org/chromium/chromium/src/+/main:device/fido/cable/v2_handshake.cc?q=symbol%3A%5Cbdevice%3A%3Acablev2%3A%3Atunnelserver%3A%3ADecodeDomain%5Cb%20case%3Ayes
pub fn get_domain(domain_id: u16) -> Option<String> {
    if domain_id < 256 {
        return match ASSIGNED_DOMAINS.get(usize::from(domain_id)) {
            Some(d) => Some(d.to_string()),
            None => {
                warn!("Invalid tunnel server ID {:04x}", domain_id);
                None
            }
        };
    }

    let mut buf = TUNNEL_SERVER_SALT.to_vec();
    buf[TUNNEL_SERVER_ID_OFFSET..TUNNEL_SERVER_ID_OFFSET + 2]
        .copy_from_slice(&domain_id.to_le_bytes());
    let digest = compute_sha256(&buf);
    let mut result = u64::from_le_bytes(digest[..8].try_into().ok()?);

    let tld = TUNNEL_SERVER_TLDS[(result & 3) as usize];

    let mut o = String::from("cable.");
    result >>= 2;
    while result != 0 {
        o.push(char::from_u32(BASE32_CHARS[(result & 31) as usize].into())?);
        result >>= 5;
    }
    o.push_str(tld);

    Some(o)
}

/// Websocket tunnel to a caBLE authenticator.
///
/// This implements [Token], but unlike most transports:
///
/// * this only allows a single command to be executed
/// * the command must be specified in the [HandshakeV2][super::handshake::HandshakeV2] QR code
/// * the remote side "hangs up" after a single command
pub struct Tunnel {
    // psk: Psk,
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    crypter: Crypter,
    info: GetInfoResponse,
    pub protocol_version: u32,
    shutdown_sent: bool,
}

impl Tunnel {
    pub(super) async fn connect(
        uri: &Uri,
    ) -> Result<(WebSocketStream<MaybeTlsStream<TcpStream>>, Option<Vec<u8>>), WebauthnCError> {
        let mut request = IntoClientRequest::into_client_request(uri)?;
        let headers = request.headers_mut();
        headers.insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_static("fido.cable"),
        );
        let origin = format!("wss://{}", uri.host().unwrap_or_default());
        headers.insert(
            "Origin",
            HeaderValue::from_str(&origin).map_err(|_| WebauthnCError::Internal)?,
        );

        trace!(?request);
        let (stream, response) = connect_async(request).await.map_err(|e| {
            error!("websocket error: {uri}: {e:?}");
            WebauthnCError::Internal
        })?;

        trace!(?response);
        // Get the routing-id from the response header
        let routing_id = response
            .headers()
            .get("X-caBLE-Routing-ID")
            .and_then(|v| hex::decode(v.as_bytes()).ok());
        trace!("Routing ID: {:02x?}", routing_id);

        Ok((stream, routing_id))
    }
}

fn detect_protocol_version(decrypted: &[u8]) -> (u32, usize) {
    let len = decrypted.len();
    // 16-bit padding check (Chromium DecodePaddedCBORMap16)
    if len >= 2 {
        let pad_len = u16::from_le_bytes([decrypted[len - 2], decrypted[len - 1]]) as usize;
        if pad_len > 0 && pad_len + 2 < len {
            let pad_slice = &decrypted[len - 2 - pad_len..len - 2];
            if pad_slice.iter().all(|&b| b == 0) {
                info!(
                    "caBLE post-handshake: detected v2.0 (revision 0) via 16-bit padding (pad_len={}, total={})",
                    pad_len, len
                );
                return (0, len - 2 - pad_len);
            }
        }
    }

    // 8-bit padding check (Chromium DecodePaddedCBORMap8)
    if len >= 1 {
        let pad_len = decrypted[len - 1] as usize;
        if pad_len > 0 && pad_len + 1 < len {
            let pad_slice = &decrypted[len - 1 - pad_len..len - 1];
            if pad_slice.iter().all(|&b| b == 0) {
                info!(
                    "caBLE post-handshake: detected v2.0 (revision 0) via 8-bit padding (pad_len={}, total={})",
                    pad_len, len
                );
                return (0, len - 1 - pad_len);
            }
        }
    }

    // 512-byte block alignment check (kPostHandshakeMsgPaddingGranularity)
    if len >= 512 && len % 512 == 0 {
        info!(
            "caBLE post-handshake: detected v2.0 (revision 0) via 512-byte block alignment (total={})",
            len
        );
        return (0, len);
    }

    info!(
        "caBLE post-handshake: detected v2.1 (revision 1) unpadded (total={})",
        len
    );
    (1, len)
}

impl Tunnel {
    pub async fn connect_initiator(
        uri: &Uri,
        psk: Psk,
        local_identity: EcdhP256EphemeralSecret,
        ui: &impl UiCallback,
    ) -> Result<Tunnel, WebauthnCError> {
        ui.cable_status_update(CableState::ConnectingToTunnelServer);
        let (mut stream, _) = Self::connect(uri).await?;

        // BuildInitialMessage
        // https://source.chromium.org/chromium/chromium/src/+/main:device/fido/cable/v2_handshake.cc;l=880;drc=38321ee39cd73ac2d9d4400c56b90613dee5fe29
        ui.cable_status_update(CableState::Handshaking);
        let (noise, handshake_message) =
            CableNoise::build_initiator(Some(local_identity), psk, None)?;
        trace!("Sending initial handshake...");
        trace!(">!> {}", hex::encode(&handshake_message));
        stream
            .send(Message::Binary(handshake_message.into()))
            .await?;

        // Handshake sent, get response
        ui.cable_status_update(CableState::WaitingForAuthenticatorResponse);
        trace!("Waiting for handshake response...");
        let resp = loop {
            match stream.next().await {
                None => return Err(WebauthnCError::Closed),
                Some(Ok(Message::Binary(v))) => break v,
                Some(Ok(Message::Ping(p))) => {
                    let _ = stream.send(Message::Pong(p)).await;
                }
                Some(Ok(Message::Pong(_))) => continue,
                Some(Ok(Message::Close(_))) => return Err(WebauthnCError::Closed),
                Some(Err(tokio_tungstenite::tungstenite::Error::ConnectionClosed))
                | Some(Err(tokio_tungstenite::tungstenite::Error::AlreadyClosed)) => {
                    return Err(WebauthnCError::Closed);
                }
                Some(Err(e)) => return Err(e.into()),
                Some(Ok(other)) => {
                    error!("Unexpected websocket response type: {:?}", other);
                    return Err(WebauthnCError::Unknown);
                }
            }
        };

        ui.cable_status_update(CableState::Handshaking);
        trace!("<!< {}", hex::encode(&resp));
        let mut crypter = noise.process_response(&resp)?;

        // Waiting for post-handshake message
        ui.cable_status_update(CableState::WaitingForAuthenticatorResponse);
        trace!("Waiting for post-handshake message...");
        let resp = loop {
            match stream.next().await {
                None => return Err(WebauthnCError::Closed),
                Some(Ok(Message::Binary(v))) => break v,
                Some(Ok(Message::Ping(p))) => {
                    let _ = stream.send(Message::Pong(p)).await;
                }
                Some(Ok(Message::Pong(_))) => continue,
                Some(Ok(Message::Close(_))) => return Err(WebauthnCError::Closed),
                Some(Err(tokio_tungstenite::tungstenite::Error::ConnectionClosed))
                | Some(Err(tokio_tungstenite::tungstenite::Error::AlreadyClosed)) => {
                    return Err(WebauthnCError::Closed);
                }
                Some(Err(e)) => return Err(e.into()),
                Some(Ok(other)) => {
                    error!("Unexpected websocket response type: {:?}", other);
                    return Err(WebauthnCError::Unknown);
                }
            }
        };
        ui.cable_status_update(CableState::Handshaking);

        let mut v = Zeroizing::new(resp.to_vec());
        let len = crypter.decrypt(&mut v)?;
        trace!("<<< {}", hex::encode(&v[..len]));

        // If Chromium on Android uses caBLE v2.0 if the supports_linking field
        // is missing, or v2.1 if it is present (even if false)[0]. When using
        // v2.0, it sends a different initial message with extra padded CBOR and
        // linking info.
        //
        // As an initiator, Chromium will try to decode this message as v2.1,
        // falling back to v2.0[1] on a parser error. However, serde_cbor_2 is
        // happy to parse the padded value regardless.
        //
        // [0]: https://source.chromium.org/chromium/chromium/src/+/main:chrome/android/features/cablev2_authenticator/native/cablev2_authenticator_android.cc;l=688-693;drc=9d8024e69625a0c457a4999f4d1aca32c24eb494
        // [1]: https://source.chromium.org/chromium/chromium/src/+/main:device/fido/cable/fido_tunnel_device.cc;l=368-375;drc=52fa5a7f263b37149bcfbac06da00fec5abcc416
        let (protocol_version, cbor_len) = detect_protocol_version(&v[..len]);

        let v: BTreeMap<u32, Value> =
            serde_cbor_2::from_slice(&v[..cbor_len]).map_err(|_| WebauthnCError::Cbor)?;

        let frame = CablePostHandshake::try_from(v)?;
        trace!(?frame);

        let info = frame.info;

        let t = Self {
            // psk,
            stream,
            crypter,
            info,
            protocol_version,
            shutdown_sent: false,
        };

        Ok(t)
    }

    pub async fn connect_authenticator(
        uri: &Uri,
        discovery: &Discovery,
        tunnel_server_id: u16,
        peer_identity: &EcdhP256PublicKey,
        info: GetInfoResponse,
        advertiser: &mut impl Advertiser,
        ui: &impl UiCallback,
    ) -> Result<Tunnel, WebauthnCError> {
        ui.cable_status_update(CableState::ConnectingToTunnelServer);
        let (mut stream, routing_id) = Self::connect(uri).await?;

        let eid = if let Some(routing_id) = routing_id {
            Eid::new(
                tunnel_server_id,
                routing_id.try_into().map_err(|_| {
                    error!("Incorrect routing-id header length");
                    WebauthnCError::Internal
                })?,
            )?
        } else {
            error!("Missing or invalid routing-id header");
            return Err(WebauthnCError::Internal);
        };

        let psk = discovery.derive_psk(&eid)?;
        let encrypted_eid = discovery.encrypt_advert(&eid)?;
        advertiser
            .start_advertising(FIDO_CABLE_SERVICE_U16, &encrypted_eid)
            .await?;

        // Wait for initial message from initiator
        trace!("Advertising started, waiting for initiator...");
        ui.cable_status_update(CableState::WaitingForInitiatorConnection);
        let resp = stream.next().await.ok_or(WebauthnCError::Closed)??;

        advertiser.stop_advertising().await?;
        ui.cable_status_update(CableState::Handshaking);
        let resp = if let Message::Binary(v) = resp {
            trace!("<!< {}", hex::encode(&v));
            v
        } else {
            error!("Unexpected websocket response type");
            return Err(WebauthnCError::Unknown);
        };

        let (mut crypter, response) =
            CableNoise::build_responder(None, psk, Some(peer_identity), &resp)?;
        trace!("Sending response to initiator challenge");
        trace!(">!> {}", hex::encode(&response));
        stream.send(Message::Binary(response.into())).await?;

        // Send post-handshake message
        let phm = CablePostHandshake {
            info: info.to_owned(),
            linking_info: None,
        };
        trace!("Post-handshake message: {:02x?}", &phm);
        let phm = serde_cbor_2::to_vec(&phm).map_err(|_| WebauthnCError::Cbor)?;
        crypter.use_new_construction();

        let mut t = Self {
            // psk,
            stream,
            crypter,
            info,
            protocol_version: 1,
            shutdown_sent: false,
        };

        t.send_raw(&phm).await?;

        // Now we're ready for our first command
        Ok(t)
    }

    /// Establishes a [CtapAuthenticator] connection for communicating with a
    /// caBLE authenticator using CTAP 2.x.
    ///
    /// See [CtapAuthenticator::new] for further detail.
    pub fn get_authenticator<U: UiCallback>(
        self,
        ui_callback: &U,
    ) -> Option<CtapAuthenticator<'_, Self, U>> {
        CtapAuthenticator::new_with_info(self.info.to_owned(), self, ui_callback)
    }

    pub(super) async fn send(&mut self, cmd: CableFrame) -> Result<(), WebauthnCError> {
        let cmd = cmd.to_bytes().ok_or(WebauthnCError::ApduConstruction)?;
        self.send_raw(&cmd).await
    }

    async fn send_raw(&mut self, cmd: &[u8]) -> Result<(), WebauthnCError> {
        trace!(">>> {}", hex::encode(cmd));
        let encrypted = self.crypter.encrypt(cmd)?;
        trace!(">!> {}", hex::encode(&encrypted));
        self.stream.send(Message::Binary(encrypted.into())).await?;
        Ok(())
    }

    pub(super) async fn recv(&mut self) -> Result<Option<CableFrame>, WebauthnCError> {
        loop {
            let resp = match self.stream.next().await {
                None => {
                    info!("caBLE tunnel WebSocket stream ended (None)");
                    return Ok(None);
                }
                Some(Ok(msg)) => msg,
                Some(Err(tokio_tungstenite::tungstenite::Error::ConnectionClosed))
                | Some(Err(tokio_tungstenite::tungstenite::Error::AlreadyClosed)) => {
                    info!("caBLE tunnel WebSocket connection closed by remote peer");
                    return Ok(None);
                }
                Some(Err(e)) => {
                    info!("caBLE tunnel WebSocket error: {:?}", e);
                    return Err(e.into());
                }
            };

            match resp {
                Message::Binary(v) => {
                    let mut resp = Zeroizing::new(v.to_vec());
                    trace!("<!< {}", hex::encode(&resp));
                    let len = self.crypter.decrypt(&mut resp)?;
                    if len == 0 {
                        info!("Empty caBLE message received from peer (Shutdown)");
                        return Ok(Some(CableFrame {
                            protocol_version: self.protocol_version,
                            message_type: CableFrameType::Shutdown,
                            data: vec![],
                        }));
                    }
                    let frame = CableFrame::from_bytes(self.protocol_version, &resp[..len]);
                    debug!("caBLE received frame: {:?}", frame.message_type);
                    return Ok(Some(frame));
                }
                Message::Close(reason) => {
                    info!("caBLE tunnel closed by remote peer: {:?}", reason);
                    return Ok(None);
                }
                Message::Ping(p) => {
                    let _ = self.stream.send(Message::Pong(p)).await;
                    continue;
                }
                Message::Pong(_) => {
                    continue;
                }
                _ => {
                    error!("Incorrect message type: {:?}", resp);
                    return Err(WebauthnCError::Unknown);
                }
            }
        }
    }

    pub async fn transmit_cbor<U: UiCallback>(&mut self, cbor: &[u8], ui: &U) -> Result<Vec<u8>, WebauthnCError> {
        self.transmit_raw(cbor, ui).await
    }

    /// Sends the encrypted caBLE v2.1+ `Shutdown` frame (`0x00`) to inform the
    /// mobile authenticator that no further CTAP2 commands will be sent on this
    /// tunnel.
    ///
    /// For caBLE v2.0 (`protocol_version == 0`), there is no message-type framing
    /// byte or shutdown command; callers should close the WebSocket directly.
    pub async fn send_shutdown(&mut self) {
        if self.protocol_version > 0 && !self.shutdown_sent {
            self.shutdown_sent = true;
            let shutdown = CableFrame {
                protocol_version: self.protocol_version,
                message_type: CableFrameType::Shutdown,
                data: vec![],
            };
            match self.send(shutdown).await {
                Ok(()) => info!("caBLE tunnel: sent Shutdown frame (0x00) to authenticator"),
                Err(e) => debug!(
                    "caBLE tunnel: failed to send Shutdown frame (peer may have closed): {:?}",
                    e
                ),
            }
        }
    }

    /// Completes graceful teardown of the caBLE WebSocket tunnel after
    /// `send_shutdown()` (sending `Shutdown` first if it has not been sent yet).
    pub async fn finish_close(mut self) {
        self.close_gracefully(Duration::from_millis(500), Duration::from_secs(2))
            .await;
    }

    async fn close_gracefully(
        &mut self,
        peer_close_wait: Duration,
        close_handshake_timeout: Duration,
    ) {
        if self.protocol_version > 0 {
            if !self.shutdown_sent {
                let _ = tokio::time::timeout(close_handshake_timeout, self.send_shutdown()).await;
            }

            // Give the authenticator/relay a brief window to receive Shutdown and
            // close first (draining any trailing Update frames to avoid TCP RST).
            let peer_closed = tokio::time::timeout(peer_close_wait, async {
                loop {
                    match self.stream.next().await {
                        None => return true,
                        Some(Ok(Message::Close(_))) => {
                            info!("caBLE tunnel: peer acknowledged Shutdown and closed WebSocket");
                            return true;
                        }
                        Some(Ok(Message::Ping(p))) => {
                            let _ = self.stream.send(Message::Pong(p)).await;
                        }
                        Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) => continue,
                        Some(Err(_)) => return true,
                        Some(Ok(_)) => continue,
                    }
                }
            })
            .await
            .unwrap_or(false);

            if peer_closed {
                let _ = tokio::time::timeout(
                    Duration::from_millis(250),
                    self.stream.close(Some(CloseFrame {
                        code: CloseCode::Normal,
                        reason: "".into(),
                    })),
                )
                .await;
                return;
            }
        }

        // Peer did not close within grace window (or protocol v2.0): send an
        // explicit WebSocket Close(Normal) frame and wait briefly for ack.
        let close_frame = CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        };
        let _ = tokio::time::timeout(close_handshake_timeout, async {
            if self.stream.close(Some(close_frame)).await.is_ok() {
                while let Some(msg) = self.stream.next().await {
                    match msg {
                        Ok(Message::Close(_)) | Err(_) => break,
                        _ => continue,
                    }
                }
            }
        })
        .await;
    }
}

impl Debug for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("stream", &self.stream)
            .finish()
    }
}

#[async_trait]
impl Token for Tunnel {
    type Id = ();

    fn get_transport(&self) -> AuthenticatorTransport {
        AuthenticatorTransport::Hybrid
    }

    async fn transmit_raw<U>(&mut self, cbor: &[u8], ui: &U) -> Result<Vec<u8>, WebauthnCError>
    where
        U: UiCallback,
    {
        info!(
            "caBLE tunnel: transmitting raw CTAP command (len={}, protocol_version={})",
            cbor.len(),
            self.protocol_version
        );
        trace!("caBLE tunnel: raw CTAP command hex={}", hex::encode(cbor));
        let f = CableFrame {
            protocol_version: self.protocol_version,
            message_type: CableFrameType::Ctap,
            data: cbor.to_vec(),
        };
        self.send(f).await?;
        ui.cable_status_update(CableState::WaitingForAuthenticatorResponse);
        let mut data = loop {
            let resp = match self.recv().await? {
                Some(r) => r,
                None => {
                    // end of stream
                    return Err(WebauthnCError::Closed);
                }
            };

            if resp.message_type == CableFrameType::Ctap {
                info!("caBLE received CTAP response from peer (len={})", resp.data.len());
                break resp.data;
            } else if resp.message_type == CableFrameType::Shutdown {
                info!("caBLE peer sent shutdown frame (cancelled on mobile device)");
                return Err(WebauthnCError::Closed);
            } else {
                // TODO: handle these.
                warn!("unhandled message type: {:?}", resp);
            }
        };
        ui.cable_status_update(CableState::Processing);

        if data.is_empty() {
            return Err(WebauthnCError::Closed);
        }
        let status = data.remove(0);
        let err = CtapError::from(status);
        if !err.is_ok() {
            warn!(
                "caBLE peer returned CTAP2 error: 0x{:02x} ({:?})",
                status, err
            );
            return Err(err.into());
        }
        Ok(data)
    }

    async fn cancel(&mut self) -> Result<(), WebauthnCError> {
        // There is no way to cancel transactions without closing in caBLE
        Ok(())
    }

    async fn init(&mut self) -> Result<(), WebauthnCError> {
        Ok(())
    }

    async fn close(&mut self) -> Result<(), WebauthnCError> {
        self.close_gracefully(Duration::from_millis(500), Duration::from_secs(2))
            .await;
        Ok(())
    }
}

/// Message sent by the authenticator after completing the CableNoise handshake.
///
/// <https://source.chromium.org/chromium/chromium/src/+/main:device/fido/cable/fido_tunnel_device.cc;l=368-395;drc=38321ee39cd73ac2d9d4400c56b90613dee5fe29>
///
/// * Two protocol versions here, protocol 1 and protocol 0.
/// * Protocol 1 has a CBOR map:
///   * 1: GetInfoResponse bytes
///   * 2: linking info (optional)
/// * Protocol 0: Padded map (not implemented)
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(try_from = "BTreeMap<u32, Value>", into = "BTreeMap<u32, Value>")]
struct CablePostHandshake {
    info: GetInfoResponse,
    linking_info: Option<Vec<u8>>,
}

impl TryFrom<BTreeMap<u32, Value>> for CablePostHandshake {
    type Error = WebauthnCError;

    fn try_from(mut raw: BTreeMap<u32, Value>) -> Result<Self, Self::Error> {
        // trace!("raw = {:?}", raw);
        let info = raw
            .remove(&0x01)
            .and_then(|v| value_to_vec_u8(v, "0x01"))
            .ok_or(WebauthnCError::MissingRequiredField)?;
        let info = <GetInfoResponse as CBORResponse>::try_from(info.as_slice())?;

        let linking_info = raw.remove(&0x02).and_then(|v| value_to_vec_u8(v, "0x02"));

        Ok(Self { info, linking_info })
    }
}

impl From<CablePostHandshake> for BTreeMap<u32, Value> {
    fn from(h: CablePostHandshake) -> Self {
        let mut o = BTreeMap::new();

        if let Ok(info) = to_vec_packed(&h.info) {
            o.insert(0x01, Value::Bytes(info));
        }

        if let Some(linking_info) = h.linking_info {
            o.insert(0x02, Value::Bytes(linking_info));
        }

        o
    }
}

#[cfg(test)]
mod test {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn check_known_tunnel_server_domains() {
        assert_eq!(get_domain(0), Some(String::from("cable.ua5v.com")));
        assert_eq!(get_domain(1), Some(String::from("cable.auth.com")));
        assert_eq!(
            get_domain(266),
            Some(String::from("cable.wufkweyy3uaxb.com"))
        );

        assert_eq!(get_domain(255), None);

        // 🦀 = \u{1f980}
        assert_eq!(
            get_domain(0xf980),
            Some(String::from("cable.my4kstlhndi4c.net"))
        )
    }

    #[test]
    fn check_all_hashed_tunnel_servers() {
        for x in 256..=u16::MAX {
            assert_ne!(get_domain(x), None);
        }
    }

    #[test]
    fn posthandshake_android_chrome() {
        // https://source.chromium.org/chromium/chromium/src/+/main:device/fido/cable/v2_authenticator.cc;l=242-273;drc=a0f2b9dcc9512d175ff2cf18322cfdeb5348085c
        let _ = tracing_subscriber::fmt().try_init();
        let expected = CablePostHandshake {
            info: GetInfoResponse {
                versions: BTreeSet::from(["FIDO_2_0".to_string(), "FIDO_2_1".to_string()]),
                extensions: Some(vec!["devicePubKey".to_string(), "prf".to_string()]),
                aaguid: Some(uuid::uuid!("00000000-0000-0000-0000-000000000000")),
                options: Some(BTreeMap::from([
                    ("rk".to_string(), true),
                    ("uv".to_string(), true),
                ])),
                transports: Some(vec![
                    "cable".to_string(),
                    "hybrid".to_string(),
                    "internal".to_string(),
                ]),
                ..Default::default()
            },
            linking_info: None,
        };

        let get_info = hex::decode("a101585ca50182684649444f5f325f30684649444f5f325f3102826c6465766963655075624b65796370726603500000000000000000000000000000000004a262726bf5627576f50983656361626c656668796272696468696e7465726e616c").unwrap();
        let v: BTreeMap<u32, Value> = serde_cbor_2::from_slice(&get_info)
            .map_err(|_| WebauthnCError::Cbor)
            .unwrap();

        let frame = CablePostHandshake::try_from(v).unwrap();
        assert_eq!(expected, frame);
    }

    #[test]
    fn posthandshake_ios16() {
        let _ = tracing_subscriber::fmt().try_init();
        let expected = CablePostHandshake {
            info: GetInfoResponse {
                versions: BTreeSet::from(["FIDO_2_0".to_string()]),
                aaguid: Some(uuid::uuid!("f24a8e70-d0d3-f82c-2937-32523cc4de5a")),
                options: Some(BTreeMap::from([
                    ("rk".to_string(), true),
                    ("uv".to_string(), true),
                ])),
                transports: Some(vec!["internal".to_string(), "hybrid".to_string()]),
                ..Default::default()
            },
            linking_info: None,
        };

        let get_info = hex::decode("a101583aa40181684649444f5f325f300350f24a8e70d0d3f82c293732523cc4de5a04a262726bf5627576f5098268696e7465726e616c66687962726964").unwrap();
        let v: BTreeMap<u32, Value> = serde_cbor_2::from_slice(&get_info)
            .map_err(|_| WebauthnCError::Cbor)
            .unwrap();

        let frame = CablePostHandshake::try_from(v).unwrap();
        assert_eq!(expected, frame);
    }

    #[derive(Debug)]
    struct DummyUi;
    impl UiCallback for DummyUi {
        fn request_pin(&self) -> Option<String> {
            None
        }
        fn request_touch(&self) {}
        fn processing(&self) {}
        fn fingerprint_enrollment_feedback(
            &self,
            _remaining_samples: u32,
            _feedback: Option<crate::types::EnrollSampleStatus>,
        ) {
        }
        fn cable_qr_code(&self, _request_type: crate::types::CableRequestType, _url: String) {}
        fn dismiss_qr_code(&self) {}
        fn cable_status_update(&self, _state: CableState) {}
    }

    /// Spins up a local loopback WebSocket server pretending to be a caBLE
    /// authenticator, connects a `Tunnel` initiator to it, and returns both
    /// the connected `Tunnel` and the server-side `(ws, crypter)` handle.
    async fn setup_loopback_tunnel(
        protocol_version: u32,
    ) -> (
        Tunnel,
        tokio_tungstenite::WebSocketStream<TcpStream>,
        Crypter,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri: Uri = format!("ws://{addr}/cable/connect/010203/001122").parse().unwrap();

        let psk: Psk = [0x42; 32];
        let local_identity = crypto_glue::ecdh_p256::new_secret();
        let peer_pub = local_identity.public_key();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_hdr_async(
                tcp,
                |_req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                 mut resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    resp.headers_mut().insert(
                        "Sec-WebSocket-Protocol",
                        HeaderValue::from_static("fido.cable"),
                    );
                    Ok(resp)
                },
            )
            .await
            .unwrap();

            // Receive initiator handshake
            let init_msg = match ws.next().await.unwrap().unwrap() {
                Message::Binary(b) => b,
                other => panic!("Expected binary handshake, got {:?}", other),
            };
            let (mut responder_crypter, resp_msg) =
                CableNoise::build_responder(None, psk, Some(&peer_pub), &init_msg).unwrap();
            ws.send(Message::Binary(resp_msg.into())).await.unwrap();

            // Send post-handshake GetInfoResponse
            let mut phm = hex::decode(
                "a101583aa40181684649444f5f325f300350f24a8e70d0d3f82c293732523cc4de5a04a262726bf5627576f5098268696e7465726e616c66687962726964",
            )
            .unwrap();
            if protocol_version == 0 {
                // Pad to 512-byte boundary with 16-bit padding indicator so
                // detect_protocol_version identifies v2.0 (revision 0).
                let pad_len = 512 - phm.len() - 2;
                phm.extend(std::iter::repeat(0u8).take(pad_len));
                phm.extend_from_slice(&(pad_len as u16).to_le_bytes());
            } else {
                responder_crypter.use_new_construction();
            }

            let enc_phm = responder_crypter.encrypt(&phm).unwrap();
            ws.send(Message::Binary(enc_phm.into())).await.unwrap();

            (ws, responder_crypter)
        });

        let ui = DummyUi;
        let tunnel = Tunnel::connect_initiator(&uri, psk, local_identity, &ui)
            .await
            .unwrap();
        let (ws, responder_crypter) = server_task.await.unwrap();
        assert_eq!(tunnel.protocol_version, protocol_version);
        (tunnel, ws, responder_crypter)
    }

    #[tokio::test]
    async fn shutdown_v21_sends_shutdown_frame_and_completes_on_peer_close() {
        let (mut tunnel, mut server_ws, mut server_crypter) = setup_loopback_tunnel(1).await;

        let server_task = tokio::spawn(async move {
            // Peer waits for encrypted Shutdown frame (0x00)
            let msg = server_ws.next().await.unwrap().unwrap();
            let bin = match msg {
                Message::Binary(b) => b,
                other => panic!("Expected binary Shutdown frame, got {:?}", other),
            };
            let mut buf = bin.to_vec();
            let len = server_crypter.decrypt(&mut buf).unwrap();
            let frame = CableFrame::from_bytes(1, &buf[..len]);
            assert_eq!(frame.message_type, CableFrameType::Shutdown);
            assert!(frame.data.is_empty());

            // Simulate authenticator immediately closing upon receiving Shutdown
            server_ws
                .close(Some(CloseFrame {
                    code: CloseCode::Normal,
                    reason: "".into(),
                }))
                .await
                .unwrap();
        });

        let start = std::time::Instant::now();
        tunnel.send_shutdown().await;
        tunnel.finish_close().await;
        server_task.await.unwrap();

        // Should complete far below the 500ms fallback window because peer closed promptly
        assert!(start.elapsed() < Duration::from_millis(400));
    }

    #[tokio::test]
    async fn shutdown_v21_sends_ws_close_when_peer_does_not_close() {
        let (mut tunnel, mut server_ws, mut server_crypter) = setup_loopback_tunnel(1).await;

        let server_task = tokio::spawn(async move {
            // 1. Expect encrypted Shutdown frame
            let msg = server_ws.next().await.unwrap().unwrap();
            let bin = match msg {
                Message::Binary(b) => b,
                other => panic!("Expected binary Shutdown frame, got {:?}", other),
            };
            let mut buf = bin.to_vec();
            let len = server_crypter.decrypt(&mut buf).unwrap();
            assert_eq!(
                CableFrame::from_bytes(1, &buf[..len]).message_type,
                CableFrameType::Shutdown
            );

            // 2. Peer does NOT close on its own; expect client WebSocket Close(Normal)
            let next_msg = server_ws.next().await.unwrap().unwrap();
            match next_msg {
                Message::Close(Some(cf)) => assert_eq!(cf.code, CloseCode::Normal),
                Message::Close(None) => {}
                other => panic!("Expected WebSocket Close frame, got {:?}", other),
            }
        });

        tunnel.send_shutdown().await;
        tunnel
            .close_gracefully(Duration::from_millis(50), Duration::from_millis(500))
            .await;
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_v20_skips_shutdown_frame_and_sends_ws_close() {
        let (mut tunnel, mut server_ws, _server_crypter) = setup_loopback_tunnel(0).await;

        let server_task = tokio::spawn(async move {
            // Protocol v2.0 has no Shutdown message type; first frame must be WS Close
            let next_msg = server_ws.next().await.unwrap().unwrap();
            match next_msg {
                Message::Close(Some(cf)) => assert_eq!(cf.code, CloseCode::Normal),
                Message::Close(None) => {}
                other => panic!(
                    "Expected WebSocket Close frame for v2.0 (no binary Shutdown), got {:?}",
                    other
                ),
            }
        });

        tunnel.send_shutdown().await;
        tunnel.finish_close().await;
        server_task.await.unwrap();
    }
}

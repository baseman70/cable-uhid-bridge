use std::collections::HashMap;
use std::time::{Duration, Instant};
use webauthn_authenticator_rs::types::CableRequestType;

use crate::ctap2::*;

/// Represents an assertion cached in memory to support two-stage
/// multi-credential selection (where the browser first requests an assertion,
/// then immediately sends a targeted second assertion for the chosen credential)
/// without prompting the user on their phone a second time.
#[derive(Debug, Clone)]
pub struct CachedAssertion {
    pub rp_id: String,
    pub client_data_hash: Vec<u8>,
    pub credential_id: Option<Vec<u8>>,
    pub response: Vec<u8>,
    pub created_at: Instant,
}

impl CachedAssertion {
    pub fn new(
        rp_id: String,
        client_data_hash: Vec<u8>,
        credential_id: Option<Vec<u8>>,
        response: Vec<u8>,
    ) -> Self {
        Self {
            rp_id,
            client_data_hash,
            credential_id,
            response,
            created_at: Instant::now(),
        }
    }

    /// Checks if this cached assertion satisfies an incoming GetAssertion request.
    pub fn matches(&self, req: &AssertionRequest, max_age: Duration) -> bool {
        if self.created_at.elapsed() > max_age {
            return false;
        }
        if self.rp_id != req.rp_id {
            return false;
        }
        // If client_data_hash is present in either, ensure they match cryptographically
        if !self.client_data_hash.is_empty()
            && !req.client_data_hash.is_empty()
            && self.client_data_hash != req.client_data_hash
        {
            return false;
        }
        // If the request specifies allowList credentials, verify our cached credential matches
        if !req.allow_list.is_empty() {
            if let Some(ref cached_id) = self.credential_id {
                return req.allow_list.iter().any(|id| id == cached_id);
            }
        }
        true
    }
}

/// The full allowList seen in a silent (up=false) pre-flight probe.
///
/// Browsers send the complete allowList in the silent probe, then narrow the
/// interactive GetAssertion down to whichever credential the authenticator
/// claimed to hold. The bridge cannot know which credentials live on the phone,
/// so it claims the first one. Remembering the full list lets the interactive
/// request be forwarded to the phone with every candidate, so the phone can use
/// whichever credential it actually holds (e.g. the second of two registered keys).
#[derive(Debug, Clone)]
pub struct ProbedAllowList {
    pub rp_id: String,
    pub credential_ids: Vec<Vec<u8>>,
    pub created_at: Instant,
}

impl ProbedAllowList {
    /// Checks whether an interactive request is the narrowed-down follow-up of this probe:
    /// same relying party, still fresh, and every requested credential was in the probe.
    pub fn covers(&self, req: &AssertionRequest, max_age: Duration) -> bool {
        self.created_at.elapsed() <= max_age
            && self.rp_id == req.rp_id
            && !req.allow_list.is_empty()
            && req
                .allow_list
                .iter()
                .all(|id| self.credential_ids.contains(id))
    }
}

/// Action to be taken by the transport layer in response to a CBOR command.
#[derive(Debug, PartialEq, Eq)]
pub enum EngineCborAction {
    /// Send CTAP status byte directly (e.g. CTAP2_ERR_OPERATION_DENIED or CTAP2_ERR_KEEPALIVE_CANCEL)
    SendStatus(u8),
    /// Send CTAP2_OK (0x00) with CBOR payload
    SendResponse(Vec<u8>),
    /// caBLE transaction needed
    StartCableTransaction {
        req_type: CableRequestType,
        rp_id: String,
        cable_payload: Vec<u8>,
    },
    /// Request was empty or unparseable, ignore
    Ignore,
}

/// Result of a completed or aborted transaction.
#[derive(Debug, PartialEq, Eq)]
pub enum TransactionResult {
    Success(Vec<u8>),
    UserCancelled,
    HostCancelled,
    HostReset,
    Failed(String),
}

/// The core bridge engine and state machine.
pub struct BridgeEngine {
    pub last_cancelled: Option<Instant>,
    pub cooldown_duration: Duration,
    pub assertion_cache: Option<CachedAssertion>,
    pub cache_ttl: Duration,
    pub pending_client_data_hash: Vec<u8>,
    pub probed_allow_list: Option<ProbedAllowList>,
    pub probe_ttl: Duration,
    /// Forward interactive GetAssertion requests to the phone without their allowList, so
    /// the phone offers whichever discoverable passkey it holds for the relying party.
    /// For relying parties that name a single credential the phone does not hold even
    /// though another of the user's registered credentials lives on the phone.
    pub drop_allow_list: bool,
    /// Credential ids the phone has signed with, per relying party, oldest first.
    ///
    /// The bridge cannot ask the phone which credentials it holds during a silent probe.
    /// A silent probe claims the most recently signed credential it names, so a host that
    /// narrows its request to the claimed credential and cannot read which credential
    /// signed (for example fido2-assert, whose output has no credential id) reports the
    /// right id when the phone signs with it. In memory only: learned from successful
    /// phone assertions after the daemon starts.
    pub held_credentials: HashMap<String, Vec<Vec<u8>>>,
    /// Credential ids the phone has been seen not to hold, per relying party.
    ///
    /// Learned when an interactive assertion succeeds with a credential that was not in
    /// the host's own allowList: the credentials the host asked for were not the ones the
    /// phone used. A silent probe skips these and returns CTAP2_ERR_NO_CREDENTIALS when
    /// every probed credential is in this list, so hosts that probe one credential per
    /// request get a miss for them. Removed again when the phone signs with the credential.
    /// Also in memory only.
    pub not_held_credentials: HashMap<String, Vec<Vec<u8>>>,
    /// The allowList the host sent with the pending interactive GetAssertion, before the
    /// bridge narrowed or expanded it. Used to tell what the host asked for.
    pub pending_allow_list: Vec<Vec<u8>>,
}

impl Default for BridgeEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl BridgeEngine {
    pub fn new() -> Self {
        Self {
            last_cancelled: None,
            cooldown_duration: Duration::from_millis(5000),
            assertion_cache: None,
            cache_ttl: Duration::from_secs(10),
            pending_client_data_hash: Vec::new(),
            probed_allow_list: None,
            probe_ttl: Duration::from_secs(30),
            drop_allow_list: false,
            held_credentials: HashMap::new(),
            not_held_credentials: HashMap::new(),
            pending_allow_list: Vec::new(),
        }
    }

    /// Check if the engine is currently in a cancellation cooldown window.
    pub fn is_in_cooldown(&self) -> bool {
        if let Some(cancelled_at) = self.last_cancelled {
            cancelled_at.elapsed() < self.cooldown_duration
        } else {
            false
        }
    }

    /// Record a cancellation or termination event to enter/extend cooldown.
    pub fn record_cancellation(&mut self) {
        self.last_cancelled = Some(Instant::now());
    }

    /// Reset cooldown manually (e.g. for testing or explicit session restart).
    #[allow(dead_code)]
    pub fn reset_cooldown(&mut self) {
        self.last_cancelled = None;
    }

    /// Handle an incoming CBOR message from the host browser.
    pub fn handle_cbor_request(&mut self, data: &[u8]) -> EngineCborAction {
        if data.is_empty() {
            return EngineCborAction::Ignore;
        }

        let ctap_cmd = data[0];

        match ctap_cmd {
            CTAP_CMD_GET_INFO => {
                tracing::debug!("GetInfo request");
                let get_info_cbor = build_get_info_response();
                EngineCborAction::SendResponse(get_info_cbor)
            }

            CTAP_CMD_GET_ASSERTION => {
                // Check cancellation cooldown: if active, reject immediately with KEEPALIVE_CANCEL
                // to instruct the browser client (Firefox/Chrome) to immediately abort the WebAuthn
                // ceremony instead of entering a retry loop.
                if self.is_in_cooldown() {
                    return EngineCborAction::SendStatus(CTAP2_ERR_KEEPALIVE_CANCEL);
                }

                let assertion_req = parse_assertion_request(data);
                self.pending_client_data_hash = assertion_req.client_data_hash.clone();
                self.pending_allow_list = assertion_req.allow_list.clone();
                tracing::debug!(
                    "GetAssertion request: rp='{}' up={} uv={} allowList({})=[{}]",
                    assertion_req.rp_id,
                    assertion_req.user_presence,
                    assertion_req.user_verification,
                    assertion_req.allow_list_len,
                    assertion_req
                        .allow_list
                        .iter()
                        .map(hex::encode)
                        .collect::<Vec<_>>()
                        .join(", ")
                );

                // Handle silent/pre-flight assertion checks (options: { "up": false })
                if !assertion_req.user_presence {
                    if assertion_req.allow_list_len == 0 {
                        // Registration pre-flight: check for resident credentials to exclude.
                        return EngineCborAction::SendStatus(CTAP2_ERR_NO_CREDENTIALS);
                    } else {
                        // Claim a credential the phone is known to hold (most recent first),
                        // else the first one not known to be missing. Only when every
                        // credential in the probe is known to be missing is the probe
                        // answered with CTAP2_ERR_NO_CREDENTIALS.
                        let rp_id = &assertion_req.rp_id;
                        let held = self
                            .held_credentials
                            .get(rp_id)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        let not_held = self
                            .not_held_credentials
                            .get(rp_id)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        let claimed = held
                            .iter()
                            .rev()
                            .find(|id| assertion_req.allow_list.contains(id))
                            .or_else(|| {
                                assertion_req
                                    .allow_list
                                    .iter()
                                    .find(|id| !not_held.contains(id))
                            })
                            .cloned();
                        let Some(cred_id) = claimed else {
                            tracing::info!(
                                "Silent probe for '{}' names only credentials the phone does not hold: answering no credentials",
                                rp_id
                            );
                            return EngineCborAction::SendStatus(CTAP2_ERR_NO_CREDENTIALS);
                        };

                        // Remember the full list so the interactive follow-up can offer every
                        // candidate to the phone, then resolve silently with a synthetic assertion.
                        self.probed_allow_list = Some(ProbedAllowList {
                            rp_id: assertion_req.rp_id.clone(),
                            credential_ids: assertion_req.allow_list.clone(),
                            created_at: Instant::now(),
                        });
                        let resp = build_silent_assertion_response(
                            &assertion_req.rp_id,
                            credential_descriptor(&cred_id),
                        );
                        return EngineCborAction::SendResponse(resp);
                    }
                }

                // Check assertion cache: two-stage multi-credential selection replay
                if let Some(cached) = self.assertion_cache.take() {
                    if cached.matches(&assertion_req, self.cache_ttl) {
                        tracing::info!("Satisfied GetAssertion request for '{}' from assertion cache (two-stage replay)", assertion_req.rp_id);
                        println!("⚡ Replayed cached assertion to browser for '{}' (two-stage selection completed seamlessly)!\n", assertion_req.rp_id);
                        return EngineCborAction::SendResponse(cached.response);
                    } else {
                        // Restore cache if it was not matched
                        self.assertion_cache = Some(cached);
                    }
                }

                // If the browser narrowed the allowList after a silent probe, restore the
                // full probed list for the phone. The probe is single-use.
                let mut expanded = None;
                if let Some(probe) = self.probed_allow_list.take() {
                    if probe.covers(&assertion_req, self.probe_ttl) {
                        if probe.credential_ids.len() > assertion_req.allow_list.len() {
                            tracing::info!(
                                "Expanding allowList for '{}' from {} to {} credential(s) seen in silent probe",
                                assertion_req.rp_id,
                                assertion_req.allow_list.len(),
                                probe.credential_ids.len()
                            );
                            expanded = replace_allow_list(data, &probe.credential_ids);
                        }
                    } else {
                        self.probed_allow_list = Some(probe);
                    }
                }

                if self.drop_allow_list && !assertion_req.allow_list.is_empty() {
                    tracing::info!(
                        "Dropping allowList ({} credential(s)) for '{}': phone will offer its own passkey",
                        assertion_req.allow_list.len(),
                        assertion_req.rp_id
                    );
                    expanded = replace_allow_list(data, &[]);
                }

                let (cable_payload, summary) =
                    prepare_get_assertion_for_cable(expanded.as_deref().unwrap_or(data));
                tracing::debug!("Prepared GetAssertion for caBLE: {}", summary);
                EngineCborAction::StartCableTransaction {
                    req_type: CableRequestType::GetAssertion,
                    rp_id: assertion_req.rp_id,
                    cable_payload,
                }
            }

            CTAP_CMD_MAKE_CREDENTIAL => {
                // Check cancellation cooldown: if active, reject immediately with KEEPALIVE_CANCEL
                if self.is_in_cooldown() {
                    return EngineCborAction::SendStatus(CTAP2_ERR_KEEPALIVE_CANCEL);
                }

                let (cable_payload, summary) = prepare_make_credential_for_cable(data);
                tracing::debug!("Prepared MakeCredential for caBLE: {}", summary);
                let rp_id = extract_make_credential_rp_id(&cable_payload);

                // Intercept and reject browser dummy touch / selection probes
                // (e.g. Chromium/Firefox MakeCredentialTask::GetTouchRequest with rpId 'make.me.blink' or '.dummy')
                if rp_id == "make.me.blink" || rp_id == ".dummy" || rp_id == "dummy" {
                    return EngineCborAction::SendStatus(CTAP2_ERR_OPERATION_DENIED);
                }

                EngineCborAction::StartCableTransaction {
                    req_type: CableRequestType::DiscoverableMakeCredential,
                    rp_id,
                    cable_payload,
                }
            }

            _other => EngineCborAction::SendStatus(CTAP2_ERR_UNSUPPORTED_OPTION),
        }
    }

    /// Records that the phone signed with `cred_id` for `rp_id`, after an interactive request
    /// that asked for `requested`.
    ///
    /// If the phone used a credential the host did not ask for, the host's requested
    /// credentials are marked as not held. A success with a credential clears its own
    /// not-held mark.
    fn record_phone_credential(&mut self, rp_id: &str, cred_id: &[u8], requested: &[Vec<u8>]) {
        let held = self.held_credentials.entry(rp_id.to_string()).or_default();
        held.retain(|id| id != cred_id);
        held.push(cred_id.to_vec());

        let not_held = self
            .not_held_credentials
            .entry(rp_id.to_string())
            .or_default();
        not_held.retain(|id| id != cred_id);
        if !requested.is_empty() && !requested.iter().any(|id| id == cred_id) {
            for id in requested {
                if !held.contains(id) && !not_held.contains(id) {
                    not_held.push(id.clone());
                }
            }
        }
    }

    /// Process the outcome of a caBLE transaction.
    /// Returns the CTAP status or response payload to send back on the channel,
    /// or None if no response should be sent (e.g. host reset).
    pub fn handle_transaction_outcome(
        &mut self,
        req_type: CableRequestType,
        rp_id: &str,
        result: TransactionResult,
    ) -> Option<EngineCborAction> {
        match result {
            TransactionResult::Success(resp) => {
                if req_type == CableRequestType::GetAssertion {
                    // Extract credential ID and cache response for rapid two-stage replay
                    let cred_id = extract_assertion_credential_id(&resp);
                    let requested = std::mem::take(&mut self.pending_allow_list);
                    if let Some(id) = &cred_id {
                        self.record_phone_credential(rp_id, id, &requested);
                    }
                    let client_data_hash = std::mem::take(&mut self.pending_client_data_hash);
                    self.assertion_cache = Some(CachedAssertion::new(
                        rp_id.to_string(),
                        client_data_hash,
                        cred_id,
                        resp.clone(),
                    ));
                }
                Some(EngineCborAction::SendResponse(resp))
            }
            TransactionResult::UserCancelled => {
                self.record_cancellation();
                // Return KEEPALIVE_CANCEL (0x2D) so the browser aborts WebAuthn immediately
                Some(EngineCborAction::SendStatus(CTAP2_ERR_KEEPALIVE_CANCEL))
            }
            TransactionResult::HostCancelled => {
                self.record_cancellation();
                Some(EngineCborAction::SendStatus(CTAP2_ERR_KEEPALIVE_CANCEL))
            }
            TransactionResult::HostReset => {
                self.record_cancellation();
                // Channel was re-initialized by host; no status sent on the old channel
                None
            }
            TransactionResult::Failed(err) => {
                tracing::info!("caBLE transaction for '{}' failed: {}", rp_id, err);
                self.record_cancellation();
                Some(EngineCborAction::SendStatus(CTAP2_ERR_KEEPALIVE_CANCEL))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::value::Value;

    fn make_test_get_assertion_cbor(rp_id: &str, up: bool, allow_list: Vec<Vec<u8>>) -> Vec<u8> {
        let mut map = Vec::new();
        map.push((Value::Integer(1.into()), Value::Text(rp_id.to_string())));
        map.push((Value::Integer(2.into()), Value::Bytes(vec![0xAA; 32]))); // clientDataHash

        if !allow_list.is_empty() {
            let desc_array: Vec<Value> = allow_list
                .into_iter()
                .map(|id| {
                    Value::Map(vec![
                        (Value::Text("id".into()), Value::Bytes(id)),
                        (Value::Text("type".into()), Value::Text("public-key".into())),
                    ])
                })
                .collect();
            map.push((Value::Integer(3.into()), Value::Array(desc_array)));
        }

        if !up {
            let opt_map = vec![(Value::Text("up".into()), Value::Bool(false))];
            map.push((Value::Integer(5.into()), Value::Map(opt_map)));
        }

        let mut cbor = vec![CTAP_CMD_GET_ASSERTION];
        ciborium::ser::into_writer(&Value::Map(map), &mut cbor).unwrap();
        cbor
    }

    fn make_test_make_credential_cbor(rp_id: &str) -> Vec<u8> {
        let rp_map = vec![
            (Value::Text("id".into()), Value::Text(rp_id.to_string())),
            (Value::Text("name".into()), Value::Text(rp_id.to_string())),
        ];
        let user_map = vec![
            (Value::Text("id".into()), Value::Bytes(vec![1, 2, 3])),
            (Value::Text("name".into()), Value::Text("user".into())),
        ];
        let cred_param = Value::Map(vec![
            (Value::Text("type".into()), Value::Text("public-key".into())),
            (Value::Text("alg".into()), Value::Integer((-7).into())),
        ]);

        let mut map = Vec::new();
        map.push((Value::Integer(1.into()), Value::Bytes(vec![0xAA; 32]))); // clientDataHash
        map.push((Value::Integer(2.into()), Value::Map(rp_map)));
        map.push((Value::Integer(3.into()), Value::Map(user_map)));
        map.push((Value::Integer(4.into()), Value::Array(vec![cred_param])));

        let mut cbor = vec![CTAP_CMD_MAKE_CREDENTIAL];
        ciborium::ser::into_writer(&Value::Map(map), &mut cbor).unwrap();
        cbor
    }

    fn make_test_assertion_response(cred_id: &[u8]) -> Vec<u8> {
        let desc = Value::Map(vec![
            (Value::Text("id".into()), Value::Bytes(cred_id.to_vec())),
            (Value::Text("type".into()), Value::Text("public-key".into())),
        ]);
        let resp_map = vec![
            (Value::Integer(1.into()), desc),
            (Value::Integer(2.into()), Value::Bytes(vec![0xAA; 37])),
            (Value::Integer(3.into()), Value::Bytes(vec![0xBB; 64])),
        ];
        let mut cbor = Vec::new();
        ciborium::ser::into_writer(&Value::Map(resp_map), &mut cbor).unwrap();
        cbor
    }

    #[test]
    fn test_engine_get_info() {
        let mut engine = BridgeEngine::new();
        let action = engine.handle_cbor_request(&[CTAP_CMD_GET_INFO]);
        if let EngineCborAction::SendResponse(resp) = action {
            assert!(!resp.is_empty());
            let val: Value = ciborium::from_reader(&resp[..]).unwrap();
            if let Value::Map(entries) = val {
                assert!(entries.iter().any(|(k, _)| *k == Value::Integer(1.into()))); // versions
                assert!(entries.iter().any(|(k, _)| *k == Value::Integer(4.into()))); // maxMsgSize
                assert!(entries.iter().any(|(k, _)| *k == Value::Integer(7.into()))); // maxCredentialCountInList
                assert!(entries.iter().any(|(k, _)| *k == Value::Integer(8.into()))); // maxCredentialIdLength
                assert!(entries.iter().any(|(k, _)| *k == Value::Integer(10.into())));
            // algorithms
            } else {
                panic!("Expected CBOR Map");
            }
        } else {
            panic!("Expected SendResponse for GetInfo, got {:?}", action);
        }
    }

    #[test]
    fn test_user_cancelled_returns_keepalive_cancel_and_activates_cooldown() {
        let mut engine = BridgeEngine::new();
        assert!(!engine.is_in_cooldown());

        let outcome = engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            "webauthn.io",
            TransactionResult::UserCancelled,
        );

        assert_eq!(
            outcome,
            Some(EngineCborAction::SendStatus(CTAP2_ERR_KEEPALIVE_CANCEL))
        );
        assert!(engine.is_in_cooldown());
    }

    #[test]
    fn test_host_cancelled_returns_keepalive_cancel_and_activates_cooldown() {
        let mut engine = BridgeEngine::new();
        let outcome = engine.handle_transaction_outcome(
            CableRequestType::DiscoverableMakeCredential,
            "webauthn.io",
            TransactionResult::HostCancelled,
        );

        assert_eq!(
            outcome,
            Some(EngineCborAction::SendStatus(CTAP2_ERR_KEEPALIVE_CANCEL))
        );
        assert!(engine.is_in_cooldown());
    }

    #[test]
    fn test_host_reset_activates_cooldown_and_returns_none() {
        let mut engine = BridgeEngine::new();
        let outcome = engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            "webauthn.io",
            TransactionResult::HostReset,
        );

        assert_eq!(outcome, None);
        assert!(engine.is_in_cooldown());
    }

    #[test]
    fn test_failed_transaction_returns_keepalive_cancel_and_activates_cooldown() {
        let mut engine = BridgeEngine::new();
        let outcome = engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            "webauthn.io",
            TransactionResult::Failed("Connection dropped".into()),
        );

        assert_eq!(
            outcome,
            Some(EngineCborAction::SendStatus(CTAP2_ERR_KEEPALIVE_CANCEL))
        );
        assert!(engine.is_in_cooldown());
    }

    #[test]
    fn test_cooldown_blocks_get_assertion_with_keepalive_cancel() {
        let mut engine = BridgeEngine::new();
        engine.record_cancellation();
        assert!(engine.is_in_cooldown());

        let req = make_test_get_assertion_cbor("webauthn.io", true, vec![]);
        let action = engine.handle_cbor_request(&req);

        // MUST be KEEPALIVE_CANCEL (0x2D) to stop browser retry loop
        assert_eq!(
            action,
            EngineCborAction::SendStatus(CTAP2_ERR_KEEPALIVE_CANCEL)
        );
    }

    #[test]
    fn test_cooldown_blocks_make_credential_with_keepalive_cancel() {
        let mut engine = BridgeEngine::new();
        engine.record_cancellation();
        assert!(engine.is_in_cooldown());

        let req = make_test_make_credential_cbor("webauthn.io");
        let action = engine.handle_cbor_request(&req);

        assert_eq!(
            action,
            EngineCborAction::SendStatus(CTAP2_ERR_KEEPALIVE_CANCEL)
        );
    }

    #[test]
    fn test_cooldown_handles_rapid_retries_without_leaking() {
        let mut engine = BridgeEngine::new();
        engine.record_cancellation();

        let req = make_test_get_assertion_cbor("webauthn.io", true, vec![]);
        for _ in 0..10 {
            let action = engine.handle_cbor_request(&req);
            assert_eq!(
                action,
                EngineCborAction::SendStatus(CTAP2_ERR_KEEPALIVE_CANCEL)
            );
        }
    }

    #[test]
    fn test_cooldown_expiration_allows_next_transaction() {
        let mut engine = BridgeEngine::new();
        // Set cancellation to 10 seconds ago (cooldown is 5 seconds)
        engine.last_cancelled = Some(Instant::now() - Duration::from_secs(10));
        assert!(!engine.is_in_cooldown());

        let req = make_test_get_assertion_cbor("webauthn.io", true, vec![]);
        let action = engine.handle_cbor_request(&req);

        match action {
            EngineCborAction::StartCableTransaction {
                req_type, rp_id, ..
            } => {
                assert_eq!(req_type, CableRequestType::GetAssertion);
                assert_eq!(rp_id, "webauthn.io");
            }
            other => panic!(
                "Expected StartCableTransaction after cooldown expiry, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_silent_get_assertion_preflight_allowlist_zero_returns_no_credentials() {
        let mut engine = BridgeEngine::new();
        let req = make_test_get_assertion_cbor("webauthn.io", false, vec![]);
        let action = engine.handle_cbor_request(&req);

        assert_eq!(
            action,
            EngineCborAction::SendStatus(CTAP2_ERR_NO_CREDENTIALS)
        );
    }

    #[test]
    fn test_silent_get_assertion_probe_returns_synthetic_assertion() {
        let mut engine = BridgeEngine::new();
        let cred_id = vec![10, 20, 30, 40];
        let req = make_test_get_assertion_cbor("webauthn.io", false, vec![cred_id.clone()]);
        let action = engine.handle_cbor_request(&req);

        if let EngineCborAction::SendResponse(resp) = action {
            assert!(!resp.is_empty());
            let val: Value = ciborium::from_reader(&resp[..]).unwrap();
            if let Value::Map(entries) = val {
                assert_eq!(entries.len(), 3);
            } else {
                panic!("Expected CBOR Map");
            }
        } else {
            panic!("Expected SendResponse for silent probe, got {:?}", action);
        }
    }

    /// The credential id a silent probe response claims to hold.
    fn claimed_credential(action: EngineCborAction) -> Vec<u8> {
        match action {
            EngineCborAction::SendResponse(resp) => {
                extract_assertion_credential_id(&resp).expect("probe response names a credential")
            }
            other => panic!("Expected SendResponse, got {:?}", other),
        }
    }

    /// Records a phone assertion for `rp_id` signed with `cred_id`, as the transport does.
    fn record_phone_assertion(engine: &mut BridgeEngine, rp_id: &str, cred_id: &[u8]) {
        let resp = build_silent_assertion_response(rp_id, credential_descriptor(cred_id));
        engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            rp_id,
            TransactionResult::Success(resp),
        );
    }

    #[test]
    fn test_probe_claims_first_credential_until_phone_has_signed() {
        let mut engine = BridgeEngine::new();
        let (a, c) = (vec![1u8; 16], vec![2u8; 16]);
        let probe =
            make_test_get_assertion_cbor("login.microsoft.com", false, vec![a.clone(), c.clone()]);
        assert_eq!(claimed_credential(engine.handle_cbor_request(&probe)), a);
    }

    #[test]
    fn test_probe_claims_credential_the_phone_signed_with() {
        let mut engine = BridgeEngine::new();
        let (a, c) = (vec![1u8; 16], vec![2u8; 16]);
        record_phone_assertion(&mut engine, "login.microsoft.com", &c);

        let probe =
            make_test_get_assertion_cbor("login.microsoft.com", false, vec![a.clone(), c.clone()]);
        assert_eq!(claimed_credential(engine.handle_cbor_request(&probe)), c);
    }

    #[test]
    fn test_probe_for_other_relying_party_does_not_inherit_held_credential() {
        let mut engine = BridgeEngine::new();
        let (a, c) = (vec![1u8; 16], vec![2u8; 16]);
        record_phone_assertion(&mut engine, "login.microsoft.com", &c);

        let probe = make_test_get_assertion_cbor("example.org", false, vec![a.clone(), c.clone()]);
        assert_eq!(claimed_credential(engine.handle_cbor_request(&probe)), a);
    }

    /// The phone holds `c`. The host asked for `a` (claimed by the probe), and the phone
    /// signed with `c` from the expanded list. Afterwards `a` is known not to be held.
    fn learn_phone_holds_other_credential(engine: &mut BridgeEngine, a: &[u8], c: &[u8]) {
        let probe = make_test_get_assertion_cbor(
            "login.microsoft.com",
            false,
            vec![a.to_vec(), c.to_vec()],
        );
        assert_eq!(claimed_credential(engine.handle_cbor_request(&probe)), a);

        let interactive =
            make_test_get_assertion_cbor("login.microsoft.com", true, vec![a.to_vec()]);
        assert_eq!(
            started_allow_list(engine.handle_cbor_request(&interactive)),
            vec![a.to_vec(), c.to_vec()]
        );
        let resp = build_silent_assertion_response("login.microsoft.com", credential_descriptor(c));
        engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            "login.microsoft.com",
            TransactionResult::Success(resp),
        );
    }

    #[test]
    fn test_one_credential_per_probe_skips_credential_known_not_held() {
        // libfido2 hosts (fido2-assert) probe each allowed credential in its own request.
        let mut engine = BridgeEngine::new();
        let (a, c) = (vec![1u8; 16], vec![2u8; 16]);
        learn_phone_holds_other_credential(&mut engine, &a, &c);

        let probe_a = make_test_get_assertion_cbor("login.microsoft.com", false, vec![a.clone()]);
        assert_eq!(
            engine.handle_cbor_request(&probe_a),
            EngineCborAction::SendStatus(CTAP2_ERR_NO_CREDENTIALS)
        );
        let probe_c = make_test_get_assertion_cbor("login.microsoft.com", false, vec![c.clone()]);
        assert_eq!(claimed_credential(engine.handle_cbor_request(&probe_c)), c);
    }

    #[test]
    fn test_new_credential_on_same_relying_party_is_claimed() {
        // A passkey registered after the phone was learned is not in the not-held list,
        // so a single-credential probe for it is still claimed.
        let mut engine = BridgeEngine::new();
        let (a, c, n) = (vec![1u8; 16], vec![2u8; 16], vec![4u8; 16]);
        learn_phone_holds_other_credential(&mut engine, &a, &c);

        let probe_n = make_test_get_assertion_cbor("login.microsoft.com", false, vec![n.clone()]);
        assert_eq!(claimed_credential(engine.handle_cbor_request(&probe_n)), n);
    }

    #[test]
    fn test_rejected_probe_keeps_probe_for_interactive_follow_up() {
        let mut engine = BridgeEngine::new();
        let (a, c) = (vec![1u8; 16], vec![2u8; 16]);
        engine.record_phone_credential("login.microsoft.com", &c, &[a.clone()]);

        // Claims c (held) and remembers the full list [a, c].
        let probe =
            make_test_get_assertion_cbor("login.microsoft.com", false, vec![a.clone(), c.clone()]);
        assert_eq!(claimed_credential(engine.handle_cbor_request(&probe)), c);

        // A rejected probe for a alone must not overwrite the remembered list.
        let rejected = make_test_get_assertion_cbor("login.microsoft.com", false, vec![a.clone()]);
        assert_eq!(
            engine.handle_cbor_request(&rejected),
            EngineCborAction::SendStatus(CTAP2_ERR_NO_CREDENTIALS)
        );

        // The narrowed follow-up is still expanded to the full probed list.
        let interactive =
            make_test_get_assertion_cbor("login.microsoft.com", true, vec![c.clone()]);
        assert_eq!(
            started_allow_list(engine.handle_cbor_request(&interactive)),
            vec![a, c]
        );
    }

    #[test]
    fn test_newer_phone_assertion_replaces_remembered_credential() {
        let mut engine = BridgeEngine::new();
        let (a, c) = (vec![1u8; 16], vec![2u8; 16]);
        record_phone_assertion(&mut engine, "login.microsoft.com", &c);
        record_phone_assertion(&mut engine, "login.microsoft.com", &a);

        let probe =
            make_test_get_assertion_cbor("login.microsoft.com", false, vec![c.clone(), a.clone()]);
        assert_eq!(claimed_credential(engine.handle_cbor_request(&probe)), a);
    }

    fn started_allow_list(action: EngineCborAction) -> Vec<Vec<u8>> {
        match action {
            EngineCborAction::StartCableTransaction { cable_payload, .. } => {
                parse_assertion_request(&cable_payload).allow_list
            }
            other => panic!("Expected StartCableTransaction, got {:?}", other),
        }
    }

    #[test]
    fn test_narrowed_assertion_is_expanded_to_probed_allow_list() {
        let mut engine = BridgeEngine::new();
        let (old_key, phone_key) = (vec![1u8; 64], vec![2u8; 32]);

        // Silent probe carries both registered credentials; bridge claims the first.
        let probe = make_test_get_assertion_cbor(
            "auth.cern.ch",
            false,
            vec![old_key.clone(), phone_key.clone()],
        );
        assert!(matches!(
            engine.handle_cbor_request(&probe),
            EngineCborAction::SendResponse(_)
        ));

        // Browser follows up with only the first credential; phone must see both.
        let real = make_test_get_assertion_cbor("auth.cern.ch", true, vec![old_key.clone()]);
        let forwarded = started_allow_list(engine.handle_cbor_request(&real));
        assert_eq!(forwarded, vec![old_key.clone(), phone_key]);

        // The probe is single-use: a later identical request is forwarded unchanged.
        let forwarded = started_allow_list(engine.handle_cbor_request(&real));
        assert_eq!(forwarded, vec![old_key]);
    }

    #[test]
    fn test_assertion_not_expanded_for_other_rp_unknown_credential_or_stale_probe() {
        let (a, b, c) = (vec![1u8; 16], vec![2u8; 16], vec![3u8; 16]);
        let probe = make_test_get_assertion_cbor("example.com", false, vec![a.clone(), b.clone()]);

        // Different relying party
        let mut engine = BridgeEngine::new();
        engine.handle_cbor_request(&probe);
        let real = make_test_get_assertion_cbor("other.com", true, vec![a.clone()]);
        assert_eq!(
            started_allow_list(engine.handle_cbor_request(&real)),
            vec![a.clone()]
        );

        // Credential that was not part of the probe
        let mut engine = BridgeEngine::new();
        engine.handle_cbor_request(&probe);
        let real = make_test_get_assertion_cbor("example.com", true, vec![c.clone()]);
        assert_eq!(
            started_allow_list(engine.handle_cbor_request(&real)),
            vec![c]
        );

        // Expired probe
        let mut engine = BridgeEngine::new();
        engine.probe_ttl = Duration::from_millis(0);
        engine.handle_cbor_request(&probe);
        std::thread::sleep(Duration::from_millis(5));
        let real = make_test_get_assertion_cbor("example.com", true, vec![a.clone()]);
        assert_eq!(
            started_allow_list(engine.handle_cbor_request(&real)),
            vec![a]
        );
    }

    #[test]
    fn test_drop_allow_list_forwards_discoverable_request() {
        let mut engine = BridgeEngine::new();
        engine.drop_allow_list = true;
        let real = make_test_get_assertion_cbor("auth.cern.ch", true, vec![vec![1u8; 64]]);
        match engine.handle_cbor_request(&real) {
            EngineCborAction::StartCableTransaction {
                cable_payload,
                rp_id,
                ..
            } => {
                let forwarded = parse_assertion_request(&cable_payload);
                assert_eq!(rp_id, "auth.cern.ch");
                assert_eq!(forwarded.allow_list_len, 0);
                assert_eq!(forwarded.client_data_hash, vec![0xAA; 32]);
            }
            other => panic!("Expected StartCableTransaction, got {:?}", other),
        }
    }

    #[test]
    fn test_discoverable_assertion_stays_discoverable_after_probe() {
        let mut engine = BridgeEngine::new();
        let probe = make_test_get_assertion_cbor("example.com", false, vec![vec![1u8; 16]]);
        engine.handle_cbor_request(&probe);

        let real = make_test_get_assertion_cbor("example.com", true, vec![]);
        assert!(started_allow_list(engine.handle_cbor_request(&real)).is_empty());
    }

    #[test]
    fn test_make_credential_dummy_probes_rejected_without_cable() {
        let mut engine = BridgeEngine::new();

        for dummy in &["make.me.blink", ".dummy", "dummy"] {
            let req = make_test_make_credential_cbor(dummy);
            let action = engine.handle_cbor_request(&req);
            assert_eq!(
                action,
                EngineCborAction::SendStatus(CTAP2_ERR_OPERATION_DENIED),
                "Failed dummy probe check for rpId: {}",
                dummy
            );
        }
    }

    #[test]
    fn test_make_credential_legitimate_starts_cable() {
        let mut engine = BridgeEngine::new();
        let req = make_test_make_credential_cbor("webauthn.io");
        let action = engine.handle_cbor_request(&req);

        match action {
            EngineCborAction::StartCableTransaction {
                req_type, rp_id, ..
            } => {
                assert_eq!(req_type, CableRequestType::DiscoverableMakeCredential);
                assert_eq!(rp_id, "webauthn.io");
            }
            other => panic!("Expected StartCableTransaction, got {:?}", other),
        }
    }

    #[test]
    fn test_get_assertion_interactive_starts_cable() {
        let mut engine = BridgeEngine::new();
        let req = make_test_get_assertion_cbor("webauthn.io", true, vec![]);
        let action = engine.handle_cbor_request(&req);

        match action {
            EngineCborAction::StartCableTransaction {
                req_type, rp_id, ..
            } => {
                assert_eq!(req_type, CableRequestType::GetAssertion);
                assert_eq!(rp_id, "webauthn.io");
            }
            other => panic!("Expected StartCableTransaction, got {:?}", other),
        }
    }

    #[test]
    fn test_two_stage_assertion_replay_matches_credential() {
        let mut engine = BridgeEngine::new();
        let cred_id = vec![0xCA, 0xFE, 0xBA, 0xBE];
        let assertion_resp = make_test_assertion_response(&cred_id);

        // Stage 1: Phone completes assertion via caBLE
        let outcome = engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            "webauthn.io",
            TransactionResult::Success(assertion_resp.clone()),
        );
        assert_eq!(
            outcome,
            Some(EngineCborAction::SendResponse(assertion_resp.clone()))
        );
        assert!(engine.assertion_cache.is_some());

        // Stage 2: Browser immediately sends targeted GetAssertion with matching credential
        let follow_up = make_test_get_assertion_cbor("webauthn.io", true, vec![cred_id.clone()]);
        let action = engine.handle_cbor_request(&follow_up);

        // Must return cached response directly without starting a new caBLE transaction!
        assert_eq!(action, EngineCborAction::SendResponse(assertion_resp));
    }

    #[test]
    fn test_two_stage_assertion_replay_miss_different_credential() {
        let mut engine = BridgeEngine::new();
        let cred_id = vec![0xCA, 0xFE, 0xBA, 0xBE];
        let other_cred = vec![0xDE, 0xAD, 0x00, 0x01];
        let assertion_resp = make_test_assertion_response(&cred_id);

        engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            "webauthn.io",
            TransactionResult::Success(assertion_resp),
        );

        // Browser sends GetAssertion with completely different credential ID
        let follow_up = make_test_get_assertion_cbor("webauthn.io", true, vec![other_cred]);
        let action = engine.handle_cbor_request(&follow_up);

        // Must not match cache; should start a new transaction
        match action {
            EngineCborAction::StartCableTransaction { .. } => {}
            other => panic!(
                "Expected StartCableTransaction on credential miss, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_two_stage_assertion_replay_miss_different_rp() {
        let mut engine = BridgeEngine::new();
        let cred_id = vec![0xCA, 0xFE, 0xBA, 0xBE];
        let assertion_resp = make_test_assertion_response(&cred_id);

        engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            "webauthn.io",
            TransactionResult::Success(assertion_resp),
        );

        // Request for different RP
        let follow_up = make_test_get_assertion_cbor("github.com", true, vec![cred_id]);
        let action = engine.handle_cbor_request(&follow_up);

        match action {
            EngineCborAction::StartCableTransaction { rp_id, .. } => {
                assert_eq!(rp_id, "github.com");
            }
            other => panic!("Expected StartCableTransaction on RP miss, got {:?}", other),
        }
    }

    #[test]
    fn test_two_stage_assertion_replay_expired() {
        let mut engine = BridgeEngine::new();
        let cred_id = vec![0xCA, 0xFE, 0xBA, 0xBE];
        let assertion_resp = make_test_assertion_response(&cred_id);

        engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            "webauthn.io",
            TransactionResult::Success(assertion_resp),
        );

        // Age the cache past TTL (10s)
        if let Some(ref mut cached) = engine.assertion_cache {
            cached.created_at = Instant::now() - Duration::from_secs(15);
        }

        let follow_up = make_test_get_assertion_cbor("webauthn.io", true, vec![cred_id]);
        let action = engine.handle_cbor_request(&follow_up);

        match action {
            EngineCborAction::StartCableTransaction { .. } => {}
            other => panic!(
                "Expected StartCableTransaction on expired cache, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_empty_request_ignored() {
        let mut engine = BridgeEngine::new();
        let action = engine.handle_cbor_request(&[]);
        assert_eq!(action, EngineCborAction::Ignore);
    }

    #[test]
    fn test_unsupported_ctap_command() {
        let mut engine = BridgeEngine::new();
        let action = engine.handle_cbor_request(&[0x77, 0x00]);
        assert_eq!(
            action,
            EngineCborAction::SendStatus(CTAP2_ERR_UNSUPPORTED_OPTION)
        );
    }

    #[test]
    fn test_two_stage_assertion_replay_matches_discoverable_none_credential() {
        let mut engine = BridgeEngine::new();
        let dummy_resp = vec![0x00, 0xAA, 0xBB];

        let _ = engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            "webauthn.io",
            TransactionResult::Success(dummy_resp.clone()),
        );

        // Subsequent targeted assertion request with allowList should match when cached cred_id is None
        let req2 = make_test_get_assertion_cbor("webauthn.io", true, vec![vec![1, 2, 3]]);
        let action = engine.handle_cbor_request(&req2);
        assert_eq!(action, EngineCborAction::SendResponse(dummy_resp));
    }

    #[test]
    fn test_two_stage_assertion_replay_matches_same_client_data_hash_and_single_use() {
        let mut engine = BridgeEngine::new();
        let cred_id = vec![0xCA, 0xFE, 0xBA, 0xBE];
        let hash = vec![0x55; 32];
        let assertion_resp = make_test_assertion_response(&cred_id);

        // Stage 1: Request arrives, setting pending_client_data_hash
        let mut map1 = Vec::new();
        map1.push((
            Value::Integer(1.into()),
            Value::Text("webauthn.io".to_string()),
        ));
        map1.push((Value::Integer(2.into()), Value::Bytes(hash.clone())));
        let mut cbor1 = vec![CTAP_CMD_GET_ASSERTION];
        ciborium::ser::into_writer(&Value::Map(map1), &mut cbor1).unwrap();

        let action1 = engine.handle_cbor_request(&cbor1);
        assert!(matches!(
            action1,
            EngineCborAction::StartCableTransaction { .. }
        ));

        // Complete transaction 1: populates cache with pending_client_data_hash
        let outcome = engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            "webauthn.io",
            TransactionResult::Success(assertion_resp.clone()),
        );
        assert_eq!(
            outcome,
            Some(EngineCborAction::SendResponse(assertion_resp.clone()))
        );
        assert!(engine.assertion_cache.is_some());

        // Stage 2: Follow-up with identical clientDataHash matches and replays!
        let mut map2 = Vec::new();
        map2.push((
            Value::Integer(1.into()),
            Value::Text("webauthn.io".to_string()),
        ));
        map2.push((Value::Integer(2.into()), Value::Bytes(hash)));
        map2.push((
            Value::Integer(3.into()),
            Value::Array(vec![Value::Map(vec![
                (Value::Text("id".into()), Value::Bytes(cred_id)),
                (Value::Text("type".into()), Value::Text("public-key".into())),
            ])]),
        ));
        let mut cbor2 = vec![CTAP_CMD_GET_ASSERTION];
        ciborium::ser::into_writer(&Value::Map(map2.clone()), &mut cbor2).unwrap();

        let action2 = engine.handle_cbor_request(&cbor2);
        assert_eq!(action2, EngineCborAction::SendResponse(assertion_resp));

        // Cache must be consumed! A subsequent request cannot replay the same cache again.
        assert!(engine.assertion_cache.is_none());
        let action3 = engine.handle_cbor_request(&cbor2);
        assert!(matches!(
            action3,
            EngineCborAction::StartCableTransaction { .. }
        ));
    }

    #[test]
    fn test_two_stage_assertion_replay_miss_different_client_data_hash() {
        let mut engine = BridgeEngine::new();
        let cred_id = vec![0xCA, 0xFE, 0xBA, 0xBE];
        let hash1 = vec![0x11; 32];
        let hash2 = vec![0x22; 32];
        let assertion_resp = make_test_assertion_response(&cred_id);

        // Stage 1 with hash1
        let mut map1 = Vec::new();
        map1.push((
            Value::Integer(1.into()),
            Value::Text("webauthn.io".to_string()),
        ));
        map1.push((Value::Integer(2.into()), Value::Bytes(hash1)));
        let mut cbor1 = vec![CTAP_CMD_GET_ASSERTION];
        ciborium::ser::into_writer(&Value::Map(map1), &mut cbor1).unwrap();

        let _ = engine.handle_cbor_request(&cbor1);
        let _ = engine.handle_transaction_outcome(
            CableRequestType::GetAssertion,
            "webauthn.io",
            TransactionResult::Success(assertion_resp),
        );

        // Stage 2 with completely different hash2 must NOT match cache
        let mut map2 = Vec::new();
        map2.push((
            Value::Integer(1.into()),
            Value::Text("webauthn.io".to_string()),
        ));
        map2.push((Value::Integer(2.into()), Value::Bytes(hash2)));
        map2.push((
            Value::Integer(3.into()),
            Value::Array(vec![Value::Map(vec![
                (Value::Text("id".into()), Value::Bytes(cred_id)),
                (Value::Text("type".into()), Value::Text("public-key".into())),
            ])]),
        ));
        let mut cbor2 = vec![CTAP_CMD_GET_ASSERTION];
        ciborium::ser::into_writer(&Value::Map(map2), &mut cbor2).unwrap();

        let action2 = engine.handle_cbor_request(&cbor2);
        assert!(matches!(
            action2,
            EngineCborAction::StartCableTransaction { .. }
        ));
    }
}

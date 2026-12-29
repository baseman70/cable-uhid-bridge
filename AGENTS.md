# Working on cable-uhid-bridge

This Rust daemon exposes a virtual FIDO2 security key through Linux `/dev/uhid` and connects browser WebAuthn requests to phone passkeys over FIDO Hybrid Transport (caBLE).

## Follow the request

- Start in `src/main.rs` for daemon startup and request dispatch. See `src/vhid.rs` for the virtual HID device and `src/ctaphid.rs` for packet framing and assembly.
- See `src/ctap2.rs` for CBOR and CTAP2 messages. Check `src/engine.rs` for credential probes, interactive transactions, cancellation and retry cooldowns. Keep credential selection scoped to the relying party.
- Check `src/bridge_ui.rs` and `src/ui.rs` for user interaction. Look for tests alongside the affected code.

## Verification and reporting

Follow [CONTRIBUTING.md](CONTRIBUTING.md) and the [PR template](.github/pull_request_template.md). The documented prerequisites are `pkg-config`, `dbus`, `clang` and `libxkbcommon`. For contribution validation, use the following checks from the repository root.

```sh
cargo build
cargo test
cargo fmt -- --check
cargo clippy -- -D warnings
```

Unit tests cover CBOR parsing, CTAPHID framing and engine behavior. They cannot establish how a real browser and phone interact. For request-flow changes, report the browser, phone, site and observed result separately. Identify any checks you could not perform. Update relevant documentation with behavior changes.

For bug reports, follow the guide's environment and diagnostic checklist. Redact credential IDs, account names, user handles and other sensitive data from debug logs and diagnostic excerpts before sharing them. Keep raw logs and real credentials out of commits and test fixtures.

Never commit, push, release, install or deploy unless the user explicitly requests that action in the current request.

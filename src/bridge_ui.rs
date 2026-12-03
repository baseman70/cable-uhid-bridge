use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tracing::{error, info, warn};
use webauthn_authenticator_rs::{
    types::{CableRequestType, CableState, EnrollSampleStatus},
    ui::UiCallback,
};

#[derive(Debug, Clone)]
pub struct BridgeUi {
    pub rp_id: String,
    child: Arc<Mutex<Option<Child>>>,
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    cancelled: Arc<AtomicBool>,
}

impl BridgeUi {
    pub fn new(rp_id: String) -> Self {
        Self {
            rp_id,
            child: Arc::new(Mutex::new(None)),
            stdin: Arc::new(Mutex::new(None)),
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        if self.cancelled.load(Ordering::SeqCst) {
            return true;
        }
        if let Ok(mut guard) = self.child.lock() {
            if let Some(child) = guard.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    // Check if process exited specifically via cancellation (code 2 / EXIT_CODE_CANCEL)
                    if status.code() == Some(crate::ui::EXIT_CODE_CANCEL) {
                        self.cancelled.store(true, Ordering::SeqCst);
                        return true;
                    } else if status.code() == Some(0) {
                        // Exited cleanly after success
                        return false;
                    } else {
                        // Exited with error (e.g. no display server / headless mode)
                        // Take the dead child so we don't keep polling it; fallback to terminal QR!
                        let _ = guard.take();
                        return false;
                    }
                }
            }
        }
        false
    }

    #[allow(dead_code)]
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.close();
    }

    pub fn close(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    pub fn notify_done(&self) {
        if let Ok(mut guard) = self.stdin.lock() {
            if let Some(stdin) = guard.as_mut() {
                let _ = writeln!(stdin, "DONE");
                let _ = stdin.flush();
            }
        }
    }
}

const RUNUSER_PATHS: &[&str] = &["/usr/sbin/runuser", "/sbin/runuser", "/usr/bin/runuser"];

/// Validates that `path` is an absolute regular file owned by root or `allowed_uid`,
/// and is not world-writable (nor group-writable when owned by root).
pub fn is_safe_executable(path: &Path, allowed_uid: u32) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return false,
    };
    if !meta.is_file() {
        return false;
    }
    let uid = meta.uid();
    if uid != 0 && uid != allowed_uid {
        return false;
    }
    let mode = meta.mode();
    if (mode & 0o002) != 0 {
        return false;
    }
    if uid == 0 && (mode & 0o020) != 0 {
        return false;
    }
    true
}

/// Validates a non-root POSIX username before passing it to `runuser -u`.
pub fn is_valid_unix_username(user: &str) -> bool {
    if user.is_empty() || user.len() > 32 || user == "root" {
        return false;
    }
    let mut bytes = user.bytes();
    let first = match bytes.next() {
        Some(b) => b,
        None => return false,
    };
    if !(first.is_ascii_lowercase() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Parses a strictly numeric, non-root UID string (e.g. `SUDO_UID`).
pub fn parse_non_root_uid(uid_str: &str) -> Option<u32> {
    if uid_str.is_empty() || !uid_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let uid: u32 = uid_str.parse().ok()?;
    (uid != 0).then_some(uid)
}

/// Validates a `WAYLAND_DISPLAY` socket name (single filename, no path separators or traversal).
pub fn is_valid_wayland_display(display: &str) -> bool {
    !display.is_empty()
        && !display.contains('/')
        && !display.contains("..")
        && !display.contains('\0')
}

fn find_trusted_runuser() -> Option<&'static Path> {
    for candidate in RUNUSER_PATHS {
        let path = Path::new(candidate);
        if is_safe_executable(path, 0) {
            return Some(path);
        }
    }
    None
}

/// Resolves the executable path, handling Linux's `/proc/self/exe -> path (deleted)`
/// symlink behavior when a binary has been updated or recompiled on disk.
/// Only falls back to the stripped path if it passes ownership and permission checks.
pub fn resolve_executable_path(mut exe: PathBuf) -> PathBuf {
    if !exe.exists() {
        let s = exe.to_string_lossy();
        if let Some(clean) = s.strip_suffix(" (deleted)") {
            let clean_path = PathBuf::from(clean);
            let euid = unsafe { libc::geteuid() };
            if is_safe_executable(&clean_path, euid) {
                exe = clean_path;
            }
        }
    }
    exe
}

impl UiCallback for BridgeUi {
    fn request_pin(&self) -> Option<String> {
        None
    }

    fn request_touch(&self) {
        info!("caBLE touch requested");
    }

    fn processing(&self) {
        info!("caBLE processing...");
    }

    fn fingerprint_enrollment_feedback(
        &self,
        _remaining_samples: u32,
        _feedback: Option<EnrollSampleStatus>,
    ) {
    }

    fn cable_qr_code(&self, request_type: CableRequestType, url: String) {
        info!("caBLE QR code received for {}", self.rp_id);
        let mode = if request_type == CableRequestType::MakeCredential
            || request_type == CableRequestType::DiscoverableMakeCredential
        {
            "register"
        } else {
            "authenticate"
        };

        // Also render text QR in terminal for logs/headless debugging
        if let Ok(qr) = qrcode::QrCode::new(&url) {
            let code = qr
                .render::<qrcode::render::unicode::Dense1x2>()
                .dark_color(qrcode::render::unicode::Dense1x2::Light)
                .light_color(qrcode::render::unicode::Dense1x2::Dark)
                .build();
            println!("\n{code}\n");
        }

        // Spawn GUI window
        if let Ok(exe_path) = std::env::current_exe() {
            let is_privileged = unsafe { libc::getuid() == 0 || libc::geteuid() == 0 };

            let mut cmd = if is_privileged {
                if !exe_path.exists() || exe_path.to_string_lossy().ends_with(" (deleted)") {
                    warn!("Refusing to spawn GUI while privileged: executable replaced on disk");
                    return;
                }

                let sudo_user = match std::env::var("SUDO_USER") {
                    Ok(u) if is_valid_unix_username(&u) => u,
                    _ => {
                        warn!("Refusing to spawn GUI as root without valid SUDO_USER");
                        return;
                    }
                };

                let raw_uid = std::env::var("SUDO_UID").ok();
                let sudo_uid = match raw_uid.as_deref().and_then(parse_non_root_uid) {
                    Some(uid) => uid,
                    None => {
                        warn!("Refusing to spawn GUI as root without valid SUDO_UID");
                        return;
                    }
                };

                if !is_safe_executable(&exe_path, sudo_uid) {
                    error!("Refusing to spawn GUI: unsafe executable {:?}", exe_path);
                    return;
                }

                let runuser_path = match find_trusted_runuser() {
                    Some(p) => p,
                    None => {
                        error!("Refusing to spawn GUI as root: trusted runuser not found");
                        return;
                    }
                };

                let mut c = Command::new(runuser_path);
                c.arg("-u").arg(&sudo_user).arg("--").arg(&exe_path);
                let xdg = format!("/run/user/{}", sudo_uid);
                c.env("XDG_RUNTIME_DIR", &xdg);
                if let Ok(w) = std::env::var("WAYLAND_DISPLAY") {
                    if is_valid_wayland_display(&w) {
                        c.env("WAYLAND_DISPLAY", w);
                    }
                } else if Path::new(&format!("{}/wayland-1", xdg)).exists() {
                    c.env("WAYLAND_DISPLAY", "wayland-1");
                } else if Path::new(&format!("{}/wayland-0", xdg)).exists() {
                    c.env("WAYLAND_DISPLAY", "wayland-0");
                }
                c
            } else {
                let exe = resolve_executable_path(exe_path);
                let euid = unsafe { libc::geteuid() };
                if !is_safe_executable(&exe, euid) {
                    error!("Refusing to spawn GUI: unsafe executable {:?}", exe);
                    return;
                }
                Command::new(exe)
            };

            cmd.arg("--ui")
                .arg("--rp")
                .arg(&self.rp_id)
                .arg("--url")
                .arg(&url)
                .arg("--mode")
                .arg(mode)
                .stdin(Stdio::piped())
                .stdout(Stdio::null());

            match cmd.spawn() {
                Ok(mut child) => {
                    if let Some(stdin) = child.stdin.take() {
                        if let Ok(mut s) = self.stdin.lock() {
                            *s = Some(stdin);
                        }
                    }
                    if let Ok(mut c) = self.child.lock() {
                        *c = Some(child);
                    }
                }
                Err(e) => {
                    error!("Failed to spawn caBLE GUI modal: {:?}", e);
                }
            }
        }
    }

    fn dismiss_qr_code(&self) {
        info!("caBLE QR code dismissed (phone connected via BLE)");
        if let Ok(mut guard) = self.stdin.lock() {
            if let Some(stdin) = guard.as_mut() {
                let _ = writeln!(stdin, "QR_SCANNED");
                let _ = stdin.flush();
            }
        }
    }

    fn cable_status_update(&self, state: CableState) {
        info!("caBLE status update: {:?}", state);
        let msg = match state {
            CableState::ConnectingToTunnelServer => "Connecting to secure relay...",
            CableState::Handshaking => "Establishing encrypted tunnel...",
            CableState::WaitingForAuthenticatorResponse => {
                "Phone connected! Waiting for Face ID / Touch ID..."
            }
            CableState::Processing => "Processing passkey on phone...",
            _ => "Scan QR code with phone camera",
        };

        if let Ok(mut guard) = self.stdin.lock() {
            if let Some(stdin) = guard.as_mut() {
                let _ = writeln!(stdin, "STATUS:{}", msg);
                let _ = stdin.flush();
            }
        }
    }
}

impl Drop for BridgeUi {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bridge_ui_init_not_cancelled() {
        let ui = BridgeUi::new("webauthn.io".to_string());
        assert_eq!(ui.rp_id, "webauthn.io");
        assert!(!ui.is_cancelled());
    }

    #[test]
    fn test_bridge_ui_cancel() {
        let ui = BridgeUi::new("webauthn.io".to_string());
        ui.cancel();
        assert!(ui.is_cancelled());
    }

    #[test]
    fn test_bridge_ui_close_marks_cancelled() {
        let ui = BridgeUi::new("webauthn.io".to_string());
        ui.close();
        assert!(ui.is_cancelled());
    }

    #[test]
    fn test_resolve_executable_path_existing() {
        let path = std::path::PathBuf::from("/bin/sh");
        let resolved = resolve_executable_path(path.clone());
        assert_eq!(resolved, path);
    }

    #[test]
    fn test_resolve_executable_path_deleted_suffix() {
        // When a binary is updated while running, Linux appends ' (deleted)'
        let fake_deleted = std::path::PathBuf::from("/bin/sh (deleted)");
        let resolved = resolve_executable_path(fake_deleted);
        assert_eq!(resolved, std::path::PathBuf::from("/bin/sh"));
    }

    #[test]
    fn test_resolve_executable_path_nonexistent_without_suffix() {
        let fake = std::path::PathBuf::from("/nonexistent/binary/path");
        let resolved = resolve_executable_path(fake.clone());
        assert_eq!(resolved, fake);
    }

    #[test]
    fn test_is_valid_unix_username() {
        assert!(is_valid_unix_username("alice"));
        assert!(is_valid_unix_username("_svc-user_1"));
        assert!(!is_valid_unix_username(""));
        assert!(!is_valid_unix_username("root"));
        assert!(!is_valid_unix_username("Alice"));
        assert!(!is_valid_unix_username("-bad"));
        assert!(!is_valid_unix_username("bad/user"));
        assert!(!is_valid_unix_username(&"a".repeat(33)));
    }

    #[test]
    fn test_parse_non_root_uid() {
        assert_eq!(parse_non_root_uid("1000"), Some(1000));
        assert_eq!(parse_non_root_uid("0"), None);
        assert_eq!(parse_non_root_uid(""), None);
        assert_eq!(parse_non_root_uid("-1"), None);
        assert_eq!(parse_non_root_uid("1000a"), None);
    }

    #[test]
    fn test_is_valid_wayland_display() {
        assert!(is_valid_wayland_display("wayland-0"));
        assert!(is_valid_wayland_display("wayland-1"));
        assert!(!is_valid_wayland_display(""));
        assert!(!is_valid_wayland_display("foo/wayland-0"));
        assert!(!is_valid_wayland_display(".."));
        assert!(!is_valid_wayland_display("wayland\0"));
    }

    #[test]
    fn test_is_safe_executable() {
        assert!(is_safe_executable(Path::new("/bin/sh"), 1000));
        assert!(!is_safe_executable(Path::new("/tmp"), 0));
        assert!(!is_safe_executable(Path::new("relative/path"), 0));
        assert!(!is_safe_executable(
            Path::new("/nonexistent/binary/path"),
            0
        ));
    }
}

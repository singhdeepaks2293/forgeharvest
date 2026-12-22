//! M2 SSH transport (russh client). Read-only by construction: only static
//! catalogue commands are ever sent, each linted before send; no forwarding,
//! no agent, no shell escape. Host-key fingerprint captured in
//! check_server_key; pin decision made by caller (m2::check_pin) — a
//! mismatch against a pre-supplied expected fingerprint aborts the handshake.
use russh::client::{self, Handler};
use russh::{ChannelMsg, Disconnect};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Default)]
pub struct KeyCapture {
    pub seen: Arc<Mutex<Option<String>>>,
    pub expected: Option<String>,
    pub mismatch: Arc<Mutex<bool>>,
}

struct Client {
    capture: KeyCapture,
}

impl Handler for Client {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        let fp = format!(
            "{}",
            server_public_key.fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
        );
        *self.capture.seen.lock().unwrap() = Some(fp.clone());
        if let Some(exp) = &self.capture.expected {
            if exp != &fp {
                *self.capture.mismatch.lock().unwrap() = true;
                return Ok(false);
            }
        }
        Ok(true)
    }
}

pub struct SshSession {
    handle: client::Handle<Client>,
    shell: Option<russh::Channel<russh::client::Msg>>,
    pub fingerprint: String,
    jump_handle: Option<client::Handle<Client>>,
    pub jump_fingerprint: Option<String>,
}

fn config(timeout: Duration) -> Arc<client::Config> {
    Arc::new(client::Config {
        inactivity_timeout: Some(timeout),
        ..Default::default()
    })
}

async fn auth(
    handle: &mut client::Handle<Client>,
    username: &str,
    password: &str,
) -> Result<(), String> {
    let res = handle
        .authenticate_password(username.to_string(), password.to_string())
        .await
        .map_err(|e| format!("ssh auth error: {e}"))?;
    if res.success() {
        Ok(())
    } else {
        Err("ssh authentication failed".into())
    }
}

impl SshSession {
    pub async fn connect(
        host: &str,
        port: u16,
        username: &str,
        password: &str,
        expected_fingerprint: Option<String>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let capture = KeyCapture {
            expected: expected_fingerprint,
            ..Default::default()
        };
        let client = Client { capture: capture.clone() };
        let mut handle = tokio::time::timeout(
            timeout,
            client::connect(config(timeout), (host, port), client),
        )
        .await
        .map_err(|_| "ssh connect timeout".to_string())?
        .map_err(|e| {
            if *capture.mismatch.lock().unwrap() {
                "host-key fingerprint mismatch: quarantine".to_string()
            } else {
                format!("ssh connect failed: {e}")
            }
        })?;
        let fingerprint = capture.seen.lock().unwrap().clone().unwrap_or_default();
        auth(&mut handle, username, password).await?;
        Ok(Self { handle, shell: None, fingerprint, jump_handle: None, jump_fingerprint: None })
    }

    /// Connect via jump host: direct-tcpip channel through jump session,
    /// then SSH over that stream. Jump fingerprint captured + returned.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_via_jump(
        jump_host: &str,
        jump_port: u16,
        jump_username: &str,
        jump_password: &str,
        jump_expected: Option<String>,
        host: &str,
        port: u16,
        username: &str,
        password: &str,
        expected_fingerprint: Option<String>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let jump_capture = KeyCapture { expected: jump_expected, ..Default::default() };
        let jump_client = Client { capture: jump_capture.clone() };
        let mut jump = tokio::time::timeout(
            timeout,
            client::connect(config(timeout), (jump_host, jump_port), jump_client),
        )
        .await
        .map_err(|_| "jump ssh connect timeout".to_string())?
        .map_err(|e| format!("jump ssh connect failed: {e}"))?;
        let jump_fp = jump_capture.seen.lock().unwrap().clone().unwrap_or_default();
        auth(&mut jump, jump_username, jump_password).await?;
        let channel = jump
            .channel_open_direct_tcpip(host.to_string(), port as u32, "127.0.0.1".to_string(), 0)
            .await
            .map_err(|e| format!("jump direct-tcpip rejected: {e}"))?;
        let stream = channel.into_stream();
        let capture = KeyCapture { expected: expected_fingerprint, ..Default::default() };
        let client = Client { capture: capture.clone() };
        let mut handle = tokio::time::timeout(
            timeout,
            client::connect_stream(config(timeout), stream, client),
        )
        .await
        .map_err(|_| "ssh via jump connect timeout".to_string())?
        .map_err(|e| format!("ssh via jump connect failed: {e}"))?;
        let fingerprint = capture.seen.lock().unwrap().clone().unwrap_or_default();
        auth(&mut handle, username, password).await?;
        Ok(Self {
            handle,
            shell: None,
            fingerprint,
            jump_handle: Some(jump),
            jump_fingerprint: Some(jump_fp),
        })
    }

    /// Run one static catalogue command via exec channel. Lint first:
    /// write/debug/pipe-write commands never reach the wire.
    pub async fn exec(&mut self, command: &str, timeout: Duration) -> Result<String, String> {
        crate::lint_command(command)?;
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| format!("ssh channel failed: {e}"))?;
        channel
            .exec(true, command)
            .await
            .map_err(|e| format!("ssh exec failed: {e}"))?;
        let mut out: Vec<u8> = Vec::new();
        let mut saw_exit = false;
        loop {
            match tokio::time::timeout(timeout, channel.wait()).await {
                Err(_) => return Err(format!("truncated: command timeout: {command}")),
                Ok(None) => break,
                Ok(Some(ChannelMsg::Data { data })) => {
                    out.extend_from_slice(&data);
                    if out.len() > crate::MAX_OUTPUT_BYTES {
                        return Err("output exceeds cap (adversarial guard)".into());
                    }
                }
                Ok(Some(ChannelMsg::ExtendedData { data, .. })) => {
                    out.extend_from_slice(&data);
                }
                Ok(Some(ChannelMsg::ExitStatus { .. })) => saw_exit = true,
                Ok(Some(ChannelMsg::Eof)) => {}
                Ok(Some(_)) => {}
            }
        }
        if !saw_exit {
            return Err(format!("truncated: no exit status for: {command}"));
        }
        Ok(String::from_utf8_lossy(&out).replace("\r\n", "\n"))
    }


    fn prompt_at_end(buf: &str) -> bool {
        let last = buf.lines().last().unwrap_or("").trim_end();
        // hostname# / hostname> prompt, no spaces
        !last.is_empty() && last.len() < 80
            && (last.ends_with('#') || last.ends_with('>'))
            && last.split_whitespace().count() <= 2
            && !last.contains(':')
    }

    async fn read_until_prompt(
        channel: &mut russh::Channel<russh::client::Msg>,
        timeout: Duration,
    ) -> Result<String, String> {
        let mut out: Vec<u8> = Vec::new();
        loop {
            let text = String::from_utf8_lossy(&out).replace("\r\n", "\n");
            // Prompt may be the entire first packet with no preceding
            // newline/banner (ForgeReplica CE smoke); accept a lone
            // prompt token as well as prompt-after-output.
            if Self::prompt_at_end(&text)
                && (text.contains('\n') || text.trim().split_whitespace().count() == 1)
            {
                return Ok(text);
            }
            match tokio::time::timeout(timeout, channel.wait()).await {
                Err(_) => return Err("truncated: shell prompt timeout".into()),
                Ok(None) => return Err("truncated: shell closed before prompt".into()),
                Ok(Some(ChannelMsg::Data { data })) => {
                    out.extend_from_slice(&data);
                    if out.len() > crate::MAX_OUTPUT_BYTES {
                        return Err("output exceeds cap (adversarial guard)".into());
                    }
                }
                Ok(Some(ChannelMsg::ExtendedData { data, .. })) => out.extend_from_slice(&data),
                Ok(Some(_)) => {}
            }
        }
    }

    /// Run one static catalogue command on the single interactive shell
    /// channel (session-init persists; prompt sentinel = completion proof).
    /// Echo and trailing prompt stripped. Timeout/close = truncated.
    pub async fn exec_shell(&mut self, command: &str, timeout: Duration) -> Result<String, String> {
        crate::lint_command(command)?;
        if self.shell.is_none() {
            let channel = self.handle.channel_open_session().await
                .map_err(|e| format!("ssh channel failed: {e}"))?;
            channel.request_pty(false, "vt100", 200, 50, 0, 0, &[]).await
                .map_err(|e| format!("pty failed: {e}"))?;
            channel.request_shell(true).await
                .map_err(|e| format!("shell failed: {e}"))?;
            self.shell = Some(channel);
            let ch = self.shell.as_mut().unwrap();
            let _banner = Self::read_until_prompt(ch, timeout).await?;
        }
        let channel = self.shell.as_mut().unwrap();
        let line = format!("{command}\n");
        channel.data(line.as_bytes()).await
            .map_err(|e| format!("ssh send failed: {e}"))?;
        let raw = Self::read_until_prompt(channel, timeout).await
            .map_err(|e| format!("{e}: {command}"))?;
        // strip echo line (contains command) and trailing prompt line
        let mut lines: Vec<&str> = raw.lines().collect();
        if !lines.is_empty() && lines[0].contains(command) {
            lines.remove(0);
        }
        if let Some(last) = lines.last() {
            if Self::prompt_at_end(last) {
                lines.pop();
            }
        }
        Ok(lines.join("\n") + "\n")
    }

    pub async fn close(self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "English")
            .await;
        if let Some(j) = self.jump_handle {
            let _ = j.disconnect(Disconnect::ByApplication, "", "English").await;
        }
    }
}

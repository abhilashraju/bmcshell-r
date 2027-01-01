use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use crossterm::terminal::{self, disable_raw_mode, enable_raw_mode};
use russh::client::{self, Config, Handle, Handler, KeyboardInteractiveAuthResponse};
use russh::{ChannelMsg, Disconnect};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::error::{BmcError, Result};
use crate::state::SharedState;

pub struct ClientHandler;

#[async_trait]
impl Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::ssh_key::PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        // BMC lab targets frequently reprovision host keys; accept by default.
        Ok(true)
    }
}

pub struct CommandOutput {
    pub stdout: String,
    pub stdout_bytes: Vec<u8>,
    pub stderr: String,
    pub exit_code: u32,
}

#[derive(Clone)]
pub struct SshManager {
    state: SharedState,
    sessions: Arc<Mutex<HashMap<String, Arc<Handle<ClientHandler>>>>>,
    active_key: Arc<Mutex<Option<String>>>,
}

impl SshManager {
    pub fn new(state: SharedState) -> Self {
        Self {
            state,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            active_key: Arc::new(Mutex::new(None)),
        }
    }

    fn cache_key(host: &str, port: u16, user: &str) -> String {
        format!("{}:{}:{}", host, port, user)
    }

    async fn get_or_connect(&self) -> Result<Arc<Handle<ClientHandler>>> {
        let (host, port, user, password) = {
            let s = self.state.read().await;
            (
                s.host()?.to_string(),
                s.ssh_port,
                s.username.clone(),
                s.password.clone(),
            )
        };

        let key = {
            let active = self.active_key.lock().await;
            active
                .clone()
                .unwrap_or_else(|| Self::cache_key(&host, port, &user))
        };

        {
            let mut map = self.sessions.lock().await;
            if let Some(handle) = map.get(&key) {
                if !handle.is_closed() {
                    return Ok(Arc::clone(handle));
                }
                map.remove(&key);
            }
        }

        let handle = connect_other(&host, port, &user, password).await?;
        crate::state::remember_connected_machine(&self.state).await;

        let arc_handle = Arc::new(handle);
        let new_key = Self::cache_key(&host, port, &user);
        {
            let mut map = self.sessions.lock().await;
            map.insert(new_key.clone(), Arc::clone(&arc_handle));
        }
        {
            let mut active = self.active_key.lock().await;
            if active.is_none() {
                *active = Some(new_key);
            }
        }

        Ok(arc_handle)
    }

    pub async fn exec_command(&self, command: &str) -> Result<CommandOutput> {
        self.exec_raw(command, None, Duration::from_secs(30)).await
    }

    /// Run a command on the active session (with sudo privilege unless logged in as root),
    /// optionally feeding `stdin` to it.
    pub async fn exec_raw(
        &self,
        command: &str,
        stdin: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<CommandOutput> {
        let handle = self.get_or_connect().await?;
        let command = self.privileged(command).await;
        run_on(&handle, &command, stdin, timeout).await
    }

    async fn privileged(&self, command: &str) -> String {
        if self.state.read().await.username == "root" {
            command.to_string()
        } else {
            with_sudo(command)
        }
    }

    /// Stream stdout/stderr lines from a long-running remote command until it exits or `cancel` is notified.
    pub async fn stream_command<F>(
        &self,
        command: &str,
        cancel: Arc<tokio::sync::Notify>,
        mut on_line: F,
    ) -> Result<()>
    where
        F: FnMut(&str) + Send,
    {
        let handle = self.get_or_connect().await?;
        let command = self.privileged(command).await;
        let command = command.as_str();
        let mut channel = handle
            .channel_open_session()
            .await
            .map_err(|e| BmcError::Ssh(format!("Failed to open SSH channel: {}", e)))?;

        channel
            .exec(true, command)
            .await
            .map_err(|e| BmcError::Ssh(format!("Failed to exec '{}': {}", command, e)))?;

        let mut buf = Vec::new();
        loop {
            tokio::select! {
                _ = cancel.notified() => {
                    let _ = channel.close().await;
                    break;
                }
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) => {
                            buf.extend_from_slice(&data);
                            while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                                let line_bytes: Vec<u8> = buf.drain(..=pos).collect();
                                let line = String::from_utf8_lossy(&line_bytes);
                                on_line(line.trim_end_matches(&['\r', '\n'][..]));
                            }
                        }
                        Some(ChannelMsg::ExtendedData { data, ext }) if ext == 1 => {
                            let s = String::from_utf8_lossy(&data);
                            for l in s.lines() {
                                if !l.is_empty() {
                                    eprintln!("{}", l);
                                }
                            }
                        }
                        Some(ChannelMsg::Close) | None => break,
                        _ => {}
                    }
                }
            }
        }
        if !buf.is_empty() {
            let line = String::from_utf8_lossy(&buf);
            on_line(line.trim_end_matches(&['\r', '\n'][..]));
        }
        Ok(())
    }

    pub async fn interactive_shell(&self) -> Result<()> {
        let handle = self.get_or_connect().await?;
        let mut channel = handle
            .channel_open_session()
            .await
            .map_err(|e| BmcError::Ssh(format!("Failed to open SSH channel: {}", e)))?;

        let (cols, rows) = terminal::size().unwrap_or((80, 24));
        channel
            .request_pty(false, "xterm-256color", cols as u32, rows as u32, 0, 0, &[])
            .await
            .map_err(|e| BmcError::Ssh(format!("PTY request failed: {}", e)))?;

        channel
            .request_shell(false)
            .await
            .map_err(|e| BmcError::Ssh(format!("Shell request failed: {}", e)))?;

        let _raw_guard = RawModeGuard::new()?;
        let mut stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        let mut buf = [0u8; 1024];

        loop {
            tokio::select! {
                read_res = stdin.read(&mut buf) => {
                    match read_res {
                        Ok(0) => {
                            let _ = channel.eof().await;
                            break;
                        }
                        Ok(n) => {
                            if channel.data(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => return Err(BmcError::Io(e)),
                    }
                }
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) => {
                            stdout.write_all(&data).await?;
                            stdout.flush().await?;
                        }
                        Some(ChannelMsg::ExtendedData { data, .. }) => {
                            stdout.write_all(&data).await?;
                            stdout.flush().await?;
                        }
                        Some(ChannelMsg::ExitStatus { .. }) | None => break,
                        _ => {}
                    }
                }
            }
        }

        Ok(())
    }

    pub async fn list_sessions(&self) -> Vec<(String, bool)> {
        let map = self.sessions.lock().await;
        map.iter()
            .map(|(k, h)| (k.clone(), !h.is_closed()))
            .collect()
    }

    pub async fn select_session(&self, key: &str) -> Result<()> {
        let map = self.sessions.lock().await;
        if !map.contains_key(key) {
            return Err(BmcError::Ssh(format!("Unknown session key: {}", key)));
        }
        let mut active = self.active_key.lock().await;
        *active = Some(key.to_string());
        Ok(())
    }

    pub async fn active_session(&self) -> Option<String> {
        self.active_key.lock().await.clone()
    }

    pub async fn clear_sessions(&self) -> usize {
        let mut map = self.sessions.lock().await;
        let count = map.len();
        for (_, handle) in map.drain() {
            let _ = handle
                .disconnect(Disconnect::ByApplication, "bmcshell cleared sessions", "en")
                .await;
        }
        let mut active = self.active_key.lock().await;
        *active = None;
        count
    }
}

/// Run `cmd` as root: `sudo sh -c '<cmd>'`, so pipes, redirects and chains are all privileged.
/// Commands that already start with `sudo` are left untouched.
///
/// Not `sudo -i`: it hands the command to root's login shell with every special character but `$`
/// backslash-escaped, so `$VAR` is expanded by that shell before the script sees it.
pub(crate) fn with_sudo(cmd: &str) -> String {
    let cmd = cmd.trim();
    if cmd == "sudo" || cmd.starts_with("sudo ") {
        cmd.to_string()
    } else {
        format!("sudo sh -c '{}'", cmd.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::with_sudo;

    #[test]
    fn commands_run_as_one_script_under_sudo() {
        assert_eq!(with_sudo("sudo dmesg"), "sudo dmesg");
        assert_eq!(with_sudo("echo $HOME | wc -c"), "sudo sh -c 'echo $HOME | wc -c'");
        assert_eq!(with_sudo("echo 'a b'"), "sudo sh -c 'echo '\\''a b'\\'''");
    }
}

/// Open and authenticate a new SSH session (keys from ~/.ssh first, then
/// keyboard-interactive with `password`).
pub async fn connect_other(
    host: &str,
    port: u16,
    user: &str,
    password: Option<String>,
) -> Result<Handle<ClientHandler>> {
    let config = Arc::new(Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        keepalive_interval: Some(Duration::from_secs(15)),
        ..Default::default()
    });

    let mut handle = tokio::time::timeout(
        Duration::from_secs(15),
        client::connect(config, (host, port), ClientHandler),
    )
    .await
    .map_err(|_| BmcError::Ssh(format!("SSH connect to {}:{} timed out", host, port)))?
    .map_err(|e| BmcError::Ssh(format!("Connect to {}:{} failed: {}", host, port, e)))?;

    let mut authenticated = false;

    // 1. Try SSH private keys from ~/.ssh/
    for key_name in ["id_ed25519", "id_rsa"] {
        if let Some(key_path) = ssh_dir().map(|d| d.join(key_name)) {
            if key_path.exists() {
                if let Ok(key_pair) = russh_keys::load_secret_key(&key_path, None) {
                    if let Ok(true) = handle
                        .authenticate_publickey(user, Arc::new(key_pair))
                        .await
                    {
                        authenticated = true;
                        break;
                    }
                }
            }
        }
    }

    // 2. Keyboard-interactive (BMC sshd offers `publickey,keyboard-interactive`,
    //    not plain `password`). Answer every prompt with the configured password.
    if !authenticated {
        if let Some(ref pw) = password {
            let rejected = || {
                BmcError::Ssh(format!(
                    "SSH authentication rejected for {}@{}:{} (verify username/password with `display_session`)",
                    user, host, port
                ))
            };
            let timeout_err = || BmcError::Ssh("SSH keyboard-interactive timed out".to_string());

            let mut resp = tokio::time::timeout(
                Duration::from_secs(15),
                handle.authenticate_keyboard_interactive_start(user, None),
            )
            .await
            .map_err(|_| timeout_err())?
            .map_err(|e| BmcError::Ssh(format!("SSH auth error: {}", e)))?;

            let mut rounds = 0usize;
            loop {
                match resp {
                    KeyboardInteractiveAuthResponse::Success => {
                        authenticated = true;
                        break;
                    }
                    KeyboardInteractiveAuthResponse::Failure => return Err(rejected()),
                    KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                        rounds += 1;
                        if rounds > 3 {
                            return Err(rejected());
                        }
                        let answers = vec![pw.clone(); prompts.len()];
                        resp = tokio::time::timeout(
                            Duration::from_secs(15),
                            handle.authenticate_keyboard_interactive_respond(answers),
                        )
                        .await
                        .map_err(|_| timeout_err())?
                        .map_err(|e| BmcError::Ssh(format!("SSH auth error: {}", e)))?;
                    }
                }
            }
        }
    }

    if !authenticated {
        return Err(BmcError::Ssh(
            "SSH authentication failed (no valid key and no password set; run `password <pw>`)"
                .to_string(),
        ));
    }

    Ok(handle)
}

/// Execute `command` on an already-authenticated session, optionally piping `stdin` to it.
pub async fn run_on(
    handle: &Handle<ClientHandler>,
    command: &str,
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> Result<CommandOutput> {
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| BmcError::Ssh(format!("Failed to open SSH channel: {}", e)))?;

    channel
        .exec(true, command)
        .await
        .map_err(|e| BmcError::Ssh(format!("Failed to exec '{}': {}", command, e)))?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = 0u32;

    let exec_res = tokio::time::timeout(timeout, async {
        if let Some(input) = stdin {
            channel
                .data(input)
                .await
                .map_err(|e| BmcError::Ssh(format!("Failed to send data: {}", e)))?;
            channel
                .eof()
                .await
                .map_err(|e| BmcError::Ssh(format!("Failed to send EOF: {}", e)))?;
        }
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext } => {
                    if ext == 1 {
                        stderr.extend_from_slice(&data);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    exit_code = exit_status;
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        Ok::<(), BmcError>(())
    })
    .await;

    match exec_res {
        Err(_) => {
            return Err(BmcError::Ssh(format!(
                "Remote command '{}' timed out after {}s",
                command,
                timeout.as_secs()
            )))
        }
        Ok(Err(e)) => return Err(e),
        Ok(Ok(())) => {}
    }

    Ok(CommandOutput {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stdout_bytes: stdout,
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        exit_code,
    })
}

fn ssh_dir() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".ssh"))
}

struct RawModeGuard;

impl RawModeGuard {
    fn new() -> Result<Self> {
        enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
    }
}

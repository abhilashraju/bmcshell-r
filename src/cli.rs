use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use colored::Colorize;
use reqwest::Method;
use reedline::{
    Completer, CompletionResult, Prompt, PromptEditMode, PromptHistorySearch, Span, Suggestion,
};
use serde_json::Value;

use crate::completer::{
    introspect_missing, missing_introspection, plan_completion, resolve_remote, Completion, Pair,
};
use crate::crypto_cmds::{self};
use crate::dbus::{self};
use crate::dt_sysctl::{self};
use crate::error::{BmcError, Result};
use crate::extra_cmds::{self};
use crate::hw_cmds::{self};
use crate::net_cmds::{self};
use crate::redfish::{build_links_and_targets, RedfishClient};
use crate::remote::{self};
use crate::rf_cmds::{self};
use crate::ssh::SshManager;
use crate::state::{MenuAction, MenuEntry, SharedState};
use crate::sys_cmds::{self};

pub const COMMANDS: &[&str] = &[
    "machine",
    "m",
    "machines",
    "ms",
    "username",
    "password",
    "overrideport",
    "scheme",
    "sshport",
    "tls-insecure",
    "display_session",
    "lastcurl",
    "display",
    "redirect",
    "closeredirected",
    "sleep",
    "token",
    "get",
    "post",
    "postFile",
    "post_with_type",
    "patch",
    "delete",
    "apis",
    "s",
    "select_all",
    "select_recur",
    "seq",
    "graphql",
    "subscribe",
    "delete_subscribe",
    "event_filters",
    "rf.index_uris",
    "rf.search",
    "ssh",
    "sshkeysetup",
    "cmd",
    "ro.cmd",
    "ro.ls",
    "ls",
    "ro.mv",
    "mv",
    "ro.rm",
    "rm",
    "os",
    "persistent_data",
    "list-ssh-sessions",
    "select-ssh-session",
    "active-ssh-session",
    "ssh-clear-sessions",
    "shellhome",
    "webroot",
    "schemaroot",
    "yamlroot",
    "interfaceroot",
    "setdebuglevel",
    "r",
    "repeat",
    "repeatpar",
    "save",
    "list",
    "system",
    "whoami",
    "help",
    "clear",
    "exit",
    "quit",
];

pub struct ShellHelper {
    state: SharedState,
    ssh: SshManager,
}

impl ShellHelper {
    pub fn new(state: SharedState, ssh: SshManager) -> Self {
        Self { state, ssh }
    }
}

impl Completer for ShellHelper {
    fn complete(&mut self, line: &str, pos: usize) -> CompletionResult {
        // The state lock must be released before asking the BMC: the SSH layer takes it too.
        let missing = {
            let guard = self.state.try_read().ok();
            guard.and_then(|s| missing_introspection(line, pos, &s))
        };
        if let Some((service, path)) = missing {
            introspect_missing(&self.ssh, &self.state, service, path);
        }
        let outcome = {
            let guard = self.state.try_read().ok();
            plan_completion(line, pos, guard.as_deref())
        };
        let (start, pairs) = match outcome {
            Completion::Ready(start, pairs) => (start, pairs),
            Completion::Remote(start, req) => (start, resolve_remote(&self.ssh, &req)),
        };
        let suggestions: Vec<Suggestion> = pairs
            .into_iter()
            .map(|Pair { display, replacement }| Suggestion {
                // A finished argument gets a space so the next TAB moves on to the following
                // argument; a directory (`/`) stays open so the next TAB lists its contents.
                append_whitespace: !replacement.ends_with('/'),
                value: replacement,
                display_override: Some(display),
                span: Span::new(start, pos),
                ..Suggestion::default()
            })
            .collect();
        CompletionResult::fresh(suggestions)
    }
}

/// The plain-text prompt line (see `AppState::prompt`).
pub struct ShellPrompt(pub String);

impl Prompt for ShellPrompt {
    fn render_prompt_left(&self) -> std::borrow::Cow<'_, str> {
        self.0.as_str().into()
    }
    fn render_prompt_right(&self) -> std::borrow::Cow<'_, str> {
        "".into()
    }
    fn render_prompt_indicator(&self, _mode: PromptEditMode) -> std::borrow::Cow<'_, str> {
        "".into()
    }
    fn render_prompt_multiline_indicator(&self) -> std::borrow::Cow<'_, str> {
        "::: ".into()
    }
    fn render_prompt_history_search_indicator(
        &self,
        history_search: PromptHistorySearch,
    ) -> std::borrow::Cow<'_, str> {
        format!("(search: {}) ", history_search.term).into()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DispatchOutcome {
    Continue,
    Exit,
}

/// Runs a line typed at the prompt and records it in the command history.
pub fn dispatch_line<'a>(
    line: &'a str,
    state: &'a SharedState,
    redfish: &'a RedfishClient,
    ssh: &'a SshManager,
) -> Pin<Box<dyn Future<Output = Result<DispatchOutcome>> + Send + 'a>> {
    dispatch_line_impl(line, state, redfish, ssh, true)
}

/// Runs a line of a script. Only the command that started the script (`r <file>`) is in the
/// history, not the lines it runs, so `save` stores that command.
pub fn dispatch_script_line<'a>(
    line: &'a str,
    state: &'a SharedState,
    redfish: &'a RedfishClient,
    ssh: &'a SshManager,
) -> Pin<Box<dyn Future<Output = Result<DispatchOutcome>> + Send + 'a>> {
    dispatch_line_impl(line, state, redfish, ssh, false)
}

fn dispatch_line_impl<'a>(
    line: &'a str,
    state: &'a SharedState,
    redfish: &'a RedfishClient,
    ssh: &'a SshManager,
    record: bool,
) -> Pin<Box<dyn Future<Output = Result<DispatchOutcome>> + Send + 'a>> {
    Box::pin(async move {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(DispatchOutcome::Continue);
        }

        // `cmd | local-cmd` and `cmd > file`: the command's output goes to a local shell command.
        let (command, tail) = match crate::pipeline::split(trimmed) {
            Some((command, tail)) => (command, Some(tail)),
            None => (trimmed, None),
        };
        let args = shell_words::split(command)
            .map_err(|e| BmcError::InvalidArgs(format!("Parse error: {}", e)))?;

        if record && !matches!(args.first().map(String::as_str), Some("save")) {
            state.write().await.command_history.push(trimmed.to_string());
        }

        let Some(tail) = tail else {
            return dispatch_args(&args, state, redfish, ssh).await;
        };
        let (outcome, output) = crate::pipeline::capture(dispatch_args(&args, state, redfish, ssh)).await?;
        let outcome = outcome?;
        crate::pipeline::run_tail(&tail, &output).await?;
        Ok(outcome)
    })
}

pub fn dispatch_args<'a>(
    args: &'a [String],
    state: &'a SharedState,
    redfish: &'a RedfishClient,
    ssh: &'a SshManager,
) -> Pin<Box<dyn Future<Output = Result<DispatchOutcome>> + Send + 'a>> {
    Box::pin(async move {
        if args.is_empty() {
            return Ok(DispatchOutcome::Continue);
        }

        let cmd = args[0].as_str();
        let rest = &args[1..];

        match cmd {
            "exit" | "quit" => return Ok(DispatchOutcome::Exit),
            "help" | "?" => crate::help::run(rest),
            "clear" => {
                // Erase the screen and scrollback, then home the cursor.
                print!("\x1b[2J\x1b[3J\x1b[H");
                std::io::Write::flush(&mut std::io::stdout())?;
            }

            // ── Session & Configuration ─────────────────────────────────────
            "machine" | "m" => {
                let host = require_arg(rest, 0, "machine <host>")?;
                let mut s = state.write().await;
                s.machine = Some(host.to_string());
                s.token = None;
                s.save_persisted();
                s.write_output(&format!("{} {}", "Target machine set to:".green(), host));
            }
            "machines" | "ms" => {
                let filter = rest.first().map(String::as_str).unwrap_or("*");
                let entries = load_machines_entries(state, filter).await?;
                state.write().await.endpoints_stack.push(entries);
                display_current(state).await;
            }
            "username" => {
                let user = require_arg(rest, 0, "username <user>")?;
                let mut s = state.write().await;
                s.username = user.to_string();
                s.save_persisted();
                println!("{} {}", "Username set to:".green(), user);
            }
            "password" => {
                let pw = require_arg(rest, 0, "password <password>")?;
                let mut s = state.write().await;
                s.password = Some(pw.to_string());
                s.save_persisted();
                println!("{}", "Password updated (kept in memory only).".green());
            }
            "overrideport" => {
                let port_str = require_arg(rest, 0, "overrideport <port|none>")?;
                let mut s = state.write().await;
                if port_str == "none" || port_str == "0" {
                    s.port_override = None;
                    println!("{}", "Port override cleared.".green());
                } else {
                    let port: u16 = port_str
                        .parse()
                        .map_err(|_| BmcError::InvalidArgs("Invalid port number".to_string()))?;
                    s.port_override = Some(port);
                    println!("{} {}", "Port override set to:".green(), port);
                }
                s.save_persisted();
            }
            "scheme" => {
                let scheme = require_arg(rest, 0, "scheme <https|http>")?;
                if scheme != "https" && scheme != "http" {
                    return Err(BmcError::InvalidArgs(
                        "Scheme must be 'https' or 'http'".to_string(),
                    ));
                }
                let mut s = state.write().await;
                s.scheme = scheme.to_string();
                s.save_persisted();
                println!("{} {}", "Scheme set to:".green(), scheme);
            }
            "sshport" => {
                let port: u16 = require_arg(rest, 0, "sshport <port>")?
                    .parse()
                    .map_err(|_| BmcError::InvalidArgs("Invalid SSH port".to_string()))?;
                let mut s = state.write().await;
                s.ssh_port = port;
                s.save_persisted();
                println!("{} {}", "SSH port set to:".green(), port);
            }
            "tls-insecure" => {
                let flag: bool = require_arg(rest, 0, "tls-insecure <true|false>")?
                    .parse()
                    .map_err(|_| BmcError::InvalidArgs("Expected true or false".to_string()))?;
                let mut s = state.write().await;
                s.insecure_tls = flag;
                s.save_persisted();
                if flag {
                    println!(
                        "{}",
                        "Warning: TLS certificate verification disabled for lab/self-signed BMCs."
                            .yellow()
                    );
                } else {
                    println!("{}", "TLS certificate verification enabled.".green());
                }
            }
            "display_session" => {
                let s = state.read().await;
                println!("Machine:      {}", s.machine.as_deref().unwrap_or("<none>"));
                println!("Scheme:       {}", s.scheme);
                println!(
                    "Port:         {}",
                    s.port_override
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "default".to_string())
                );
                println!("SSH Port:     {}", s.ssh_port);
                println!("Username:     {}", s.username);
                println!(
                    "Password:     {}",
                    if s.password.is_some() { "<set>" } else { "<unset>" }
                );
                println!(
                    "Token:        {}",
                    if s.token.is_some() { "<set>" } else { "<unset>" }
                );
                println!("Insecure TLS: {}", s.insecure_tls);
                println!("Shell Home:   {}", s.shell_home);
                println!("Debug Level:  {}", s.debug_level);
                println!("Cached URIs:  {}", s.uri_cache.len());
            }
            "lastcurl" => {
                let s = state.read().await;
                match &s.last_curl {
                    Some(c) => println!("{}", c),
                    None => println!("{}", "No Redfish request executed yet.".yellow()),
                }
            }
            "display" => {
                display_current(state).await;
            }
            "redirect" => {
                let file_path = require_arg(rest, 0, "redirect <filename>")?;
                let file = std::fs::File::create(file_path)?;
                state.write().await.redirect_file = Some(file);
                println!("{} {}", "Output redirected to".green(), file_path);
            }
            "closeredirected" => {
                state.write().await.redirect_file = None;
                println!("{}", "Output redirection closed.".green());
            }
            "sleep" => {
                let sec: u64 = require_arg(rest, 0, "sleep <seconds>")?
                    .parse()
                    .map_err(|_| BmcError::InvalidArgs("Invalid seconds value".to_string()))?;
                tokio::time::sleep(Duration::from_secs(sec)).await;
            }
            "shellhome" => {
                let raw = require_arg(rest, 0, "shellhome <path>")?;
                let normalized = if raw.ends_with('/') {
                    raw.to_string()
                } else {
                    format!("{}/", raw)
                };
                let mut s = state.write().await;
                s.shell_home = normalized.clone();
                s.save_persisted();
                println!("{} {}", "Shell home set to:".green(), normalized);
            }
            "webroot" => {
                let p = require_arg(rest, 0, "webroot <path>")?;
                state.write().await.webroot = Some(p.to_string());
                println!("{} {}", "webroot set to:".green(), p);
            }
            "schemaroot" => {
                let p = require_arg(rest, 0, "schemaroot <path>")?;
                state.write().await.schemaroot = Some(p.to_string());
                println!("{} {}", "schemaroot set to:".green(), p);
            }
            "yamlroot" => {
                let p = require_arg(rest, 0, "yamlroot <path>")?;
                state.write().await.yamlroot = Some(p.to_string());
                println!("{} {}", "yamlroot set to:".green(), p);
            }
            "interfaceroot" => {
                let p = require_arg(rest, 0, "interfaceroot <path>")?;
                state.write().await.interfaceroot = Some(p.to_string());
                println!("{} {}", "interfaceroot set to:".green(), p);
            }
            "setdebuglevel" => {
                // `setdebuglevel [level]` or `setdebuglevel -l|--level <level>`; defaults to debug.
                let level = match rest {
                    [flag, level, ..] if flag == "-l" || flag == "--level" => level.as_str(),
                    [level, ..] => level.as_str(),
                    [] => "debug",
                };
                sys_cmds::run_privileged(ssh, state, &format!("bmcweb loglevel {}", level)).await?;
                state.write().await.debug_level = level.to_string();
                println!("{} {}", "Debug level set to:".green(), level);
            }

            // ── Redfish & GraphQL Commands ──────────────────────────────────
            "token" => {
                let tok = redfish.authenticate().await?;
                println!(
                    "{} (length {})",
                    "Authenticated successfully.".green(),
                    tok.len()
                );
            }
            "get" => {
                let (path, data, output) = parse_get_args(rest)?;
                let (_status, body) = redfish
                    .request(Method::GET, &path, data.as_deref())
                    .await?;
                if let Some(out_path) = output {
                    tokio::fs::write(&out_path, &body).await?;
                    println!("{} {}", "Saved response to".green(), out_path);
                } else {
                    if let Ok(json) = serde_json::from_str::<Value>(&body) {
                        let links = build_links_and_targets(&json);
                        state.write().await.endpoints_stack.push(links);
                    }
                    state.write().await.write_output(&body);
                }
            }
            "post" => {
                let path = require_arg(rest, 0, "post <path> [json]")?;
                let body = match rest.get(1) {
                    Some(arg) if arg.starts_with('@') => {
                        Some(tokio::fs::read_to_string(&arg[1..]).await?)
                    }
                    Some(arg) => Some(arg.clone()),
                    None => None,
                };
                let (status, resp) = redfish
                    .request(Method::POST, path, body.as_deref())
                    .await?;
                println!("{} {}", "HTTP".green(), status);
                if !resp.is_empty() {
                    state.write().await.write_output(&resp);
                }
            }
            "postFile" => {
                let path = require_arg(rest, 0, "postFile <path> <file> [content-type]")?;
                let file_path = require_arg(rest, 1, "postFile <path> <file> [content-type]")?;
                let content_type = rest
                    .get(2)
                    .map(String::as_str)
                    .unwrap_or("application/octet-stream");
                let bytes = tokio::fs::read(file_path).await?;
                let (status, resp) = redfish
                    .post_with_type(path, bytes, content_type, false)
                    .await?;
                println!("{} {}", "HTTP".green(), status);
                if !resp.is_empty() {
                    state.write().await.write_output(&resp);
                }
            }
            "post_with_type" => {
                let path = require_arg(rest, 0, "post_with_type <path> <data> <content-type>")?;
                let data = require_arg(rest, 1, "post_with_type <path> <data> <content-type>")?;
                let content_type =
                    require_arg(rest, 2, "post_with_type <path> <data> <content-type>")?;
                let (status, resp) = redfish
                    .post_with_type(path, data.as_bytes().to_vec(), content_type, false)
                    .await?;
                println!("{} {}", "HTTP".green(), status);
                if !resp.is_empty() {
                    state.write().await.write_output(&resp);
                }
            }
            "patch" => {
                let path = require_arg(rest, 0, "patch <path> <json>")?;
                let body = require_arg(rest, 1, "patch <path> <json>")?;
                let (status, resp) = redfish.request(Method::PATCH, path, Some(body)).await?;
                println!("{} {}", "HTTP".green(), status);
                if !resp.is_empty() {
                    state.write().await.write_output(&resp);
                }
            }
            "delete" => {
                let path = require_arg(rest, 0, "delete <path>")?;
                let (status, resp) = redfish.request(Method::DELETE, path, None).await?;
                println!("{} {}", "HTTP".green(), status);
                if !resp.is_empty() {
                    state.write().await.write_output(&resp);
                }
            }
            "apis" => {
                let (_status, body) = redfish.request(Method::GET, "/redfish/v1", None).await?;
                let json: Value = serde_json::from_str(&body)?;
                let links = build_links_and_targets(&json);
                state.write().await.endpoints_stack.push(links);
                display_current(state).await;
            }
            "s" => {
                let (idx, data, file, is_patch, output) = parse_select_args(rest)?;
                let body_data = if let Some(f) = file {
                    Some(tokio::fs::read_to_string(f).await?)
                } else {
                    data
                };
                execute_menu_index(
                    idx,
                    body_data.as_deref(),
                    is_patch,
                    output.as_deref(),
                    true,
                    state,
                    redfish,
                )
                .await?;
            }
            "select_all" => {
                let entries = state
                    .read()
                    .await
                    .endpoints_stack
                    .last()
                    .cloned()
                    .unwrap_or_default();
                if entries.is_empty() {
                    println!("No endpoints available. Run `get` or `apis` first.");
                } else {
                    for (idx, entry) in entries.iter().enumerate() {
                        if entry.action == MenuAction::Get && entry.url != "back" {
                            execute_menu_index(idx, None, false, None, false, state, redfish)
                                .await?;
                        }
                    }
                }
            }
            "select_recur" => {
                select_recur_impl(state, redfish).await?;
            }
            "seq" => {
                let seq_str = require_arg(rest, 0, "seq <i1,i2,...>")?;
                for part in seq_str.split(',') {
                    let idx: usize = part.trim().parse().map_err(|_| {
                        BmcError::InvalidArgs(format!("Invalid index in seq: {}", part))
                    })?;
                    execute_menu_index(idx, None, false, None, true, state, redfish).await?;
                }
            }
            "graphql" => {
                let (query, vars, endpoint) = parse_graphql_args(rest)?;
                let resp = redfish.graphql(&query, &vars, &endpoint).await?;
                state.write().await.write_output(&resp);
            }
            "subscribe" => {
                let (ip, port, target) = parse_subscribe_args(rest)?;
                let payload = serde_json::json!({
                    "Destination": format!("https://{}:{}/{}", ip, port, target),
                    "Protocol": "Redfish",
                    "DeliveryRetryPolicy": "RetryForever"
                })
                .to_string();
                let (status, resp) = redfish
                    .request(Method::POST, "EventService/Subscriptions", Some(&payload))
                    .await?;
                println!("{} {}", "HTTP".green(), status);
                if !resp.is_empty() {
                    state.write().await.write_output(&resp);
                }
            }
            "delete_subscribe" => {
                let id = require_arg(rest, 0, "delete_subscribe <subscription_id>")?;
                let path = format!("EventService/Subscriptions/{}", id);
                let (status, resp) = redfish.request(Method::DELETE, &path, None).await?;
                println!("{} {}", "HTTP".green(), status);
                if !resp.is_empty() {
                    state.write().await.write_output(&resp);
                }
            }
            "event_filters" => {
                let filter = require_arg(rest, 0, "event_filters <filter1,filter2>")?;
                state.write().await.event_filters = Some(filter.to_string());
                println!("{} {}", "Event filters set to:".green(), filter);
            }
            "rf.index_uris" => {
                let max_uris = rest
                    .first()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(500);
                println!("Indexing Redfish URIs (max {})...", max_uris);
                let count = redfish.index_uris(max_uris).await?;
                println!("{} {} URIs.", "Indexed".green(), count);
            }
            "rf.search" => {
                let pattern = require_arg(rest, 0, "rf.search <pattern>")?;
                let matches = redfish.search_uris(pattern).await;
                if matches.is_empty() {
                    println!(
                        "{}",
                        "No matching URIs (run `rf.index_uris` first).".yellow()
                    );
                } else {
                    for m in matches {
                        println!("{}", m);
                    }
                }
            }

            // ── SSH & Remote OS Commands ────────────────────────────────────
            "ssh" => {
                ssh.interactive_shell().await?;
            }
            "sshkeysetup" => {
                setup_ssh_key(ssh).await?;
            }
            "cmd" | "ro.cmd" => {
                if rest.is_empty() {
                    return Err(BmcError::InvalidArgs("Usage: cmd <command...>".to_string()));
                }
                let command = rest.join(" ");
                run_ssh_and_print(ssh, state, &command).await?;
            }
            "ro.ls" | "ls" => {
                let path = rest.first().map(String::as_str).unwrap_or(".");
                run_ssh_and_print(ssh, state, &format!("ls -alhS {}", path)).await?;
            }
            "ro.mv" | "mv" => {
                let src = require_arg(rest, 0, "ro.mv <src> <dst>")?;
                let dst = require_arg(rest, 1, "ro.mv <src> <dst>")?;
                run_ssh_and_print(ssh, state, &format!("mv {} {}", src, dst)).await?;
            }
            "ro.rm" | "rm" => {
                let path = require_arg(rest, 0, "ro.rm <path>")?;
                run_ssh_and_print(ssh, state, &format!("rm {}", path)).await?;
            }
            "os" => {
                run_ssh_and_print(ssh, state, "cat /etc/os-release && cat /etc/timestamp").await?;
            }
            "persistent_data" => {
                run_ssh_and_print(ssh, state, "cat /home/root/bmcweb_persistent_data.json").await?;
            }
            "list-ssh-sessions" => {
                let sessions = ssh.list_sessions().await;
                if sessions.is_empty() {
                    println!("No cached SSH sessions.");
                } else {
                    for (key, alive) in sessions {
                        println!(
                            "  {} [{}]",
                            key,
                            if alive { "connected" } else { "closed" }
                        );
                    }
                }
            }
            "select-ssh-session" => {
                let key = require_arg(rest, 0, "select-ssh-session <host:port:user>")?;
                ssh.select_session(key).await?;
                println!("{} {}", "Active SSH session:".green(), key);
            }
            "active-ssh-session" => match ssh.active_session().await {
                Some(k) => println!("Active SSH session: {}", k),
                None => println!("No active SSH session."),
            },
            "ssh-clear-sessions" => {
                let n = ssh.clear_sessions().await;
                println!("Cleared {} SSH session(s).", n);
            }

            // ── Scripts & Local Utilities ───────────────────────────────────
            "r" => {
                let script_name = require_arg(rest, 0, "r <filename> [arg1] [arg2] ...")?;
                let script_args = &rest[1..];
                run_script_file(script_name, script_args, state, redfish, ssh).await?;
            }
            "repeat" => {
                let script_name = require_arg(rest, 0, "repeat <filename> <count> [args...]")?;
                let count: usize = require_arg(rest, 1, "repeat <filename> <count> [args...]")?
                    .parse()
                    .map_err(|_| BmcError::InvalidArgs("Invalid repeat count".to_string()))?;
                let script_args = &rest[2..];
                for i in 1..=count {
                    println!("{}", format!("--- Iteration {}/{} ---", i, count).cyan());
                    run_script_file(script_name, script_args, state, redfish, ssh).await?;
                }
            }
            "repeatpar" => {
                let script_name =
                    require_arg(rest, 0, "repeatpar <filename> <count> [args...]")?;
                let count: usize =
                    require_arg(rest, 1, "repeatpar <filename> <count> [args...]")?
                        .parse()
                        .map_err(|_| BmcError::InvalidArgs("Invalid repeat count".to_string()))?;
                let script_args = rest[2..].to_vec();
                let mut tasks = Vec::with_capacity(count);
                for _ in 0..count {
                    let s_name = script_name.to_string();
                    let s_args = script_args.clone();
                    let st = state.clone();
                    let rf = redfish.clone();
                    let sh = ssh.clone();
                    tasks.push(tokio::spawn(async move {
                        run_script_file(&s_name, &s_args, &st, &rf, &sh).await
                    }));
                }
                for t in tasks {
                    t.await
                        .map_err(|e| BmcError::InvalidArgs(format!("Task join error: {}", e)))??;
                }
            }
            "save" => {
                let script_name = require_arg(rest, 0, "save <filename> <count>")?;
                let count: usize = require_arg(rest, 1, "save <filename> <count>")?
                    .parse()
                    .map_err(|_| BmcError::InvalidArgs("Invalid count".to_string()))?;
                let (shell_home, lines) = {
                    let s = state.read().await;
                    let total = s.command_history.len();
                    let skip = total.saturating_sub(count);
                    (s.shell_home.clone(), s.command_history[skip..].to_vec())
                };
                let target_path = PathBuf::from(&shell_home).join(script_name);
                tokio::fs::write(&target_path, lines.join("\n") + "\n").await?;
                println!("{} {}", "Saved script to".green(), target_path.display());
            }
            "list" => {
                let shell_home = state.read().await.shell_home.clone();
                let mut dir = tokio::fs::read_dir(&shell_home).await?;
                while let Some(entry) = dir.next_entry().await? {
                    println!("{}", entry.file_name().to_string_lossy());
                }
            }
            "system" => {
                if rest.is_empty() {
                    return Err(BmcError::InvalidArgs("Usage: system <command...>".to_string()));
                }
                let out = tokio::process::Command::new("sh")
                    .arg("-c")
                    .arg(rest.join(" "))
                    .output()
                    .await?;
                print!("{}", String::from_utf8_lossy(&out.stdout));
                eprint!("{}", String::from_utf8_lossy(&out.stderr));
            }
            "whoami" => {
                println!(
                    "bmcshell (Rust) — user: {}, machine: {}",
                    state.read().await.username,
                    state
                        .read()
                        .await
                        .machine
                        .as_deref()
                        .unwrap_or("<none>")
                );
            }

            other => {
                if !remote::dispatch(other, rest, state, ssh).await?
                    && !dbus::dispatch(other, rest, state, ssh).await?
                    && !sys_cmds::dispatch(other, rest, state, ssh).await?
                    && !rf_cmds::dispatch(other, rest, state, redfish, ssh).await?
                    && !dt_sysctl::dispatch(other, rest, state, ssh).await?
                    && !hw_cmds::dispatch(other, rest, state, ssh).await?
                    && !net_cmds::dispatch(other, rest, state, redfish, ssh).await?
                    && !crypto_cmds::dispatch(other, rest, state, ssh).await?
                    && !extra_cmds::dispatch(other, rest, state, redfish, ssh).await?
                {
                    println!(
                        "{}",
                        format!("Command not found: {} (type `help`)", other).yellow()
                    );
                }
            }
        }

        Ok(DispatchOutcome::Continue)
    })
}

async fn display_current(state: &SharedState) {
    let s = state.read().await;
    match s.endpoints_stack.last() {
        None => println!("Empty"),
        Some(entries) if entries.is_empty() => println!("Empty"),
        Some(entries) => {
            println!("\n*****************************************************\n");
            for (i, entry) in entries.iter().enumerate() {
                let tag = match entry.action {
                    MenuAction::Get => "GET",
                    MenuAction::Post => "POST",
                    MenuAction::Machine => "MACHINE",
                };
                println!("{}) [{}] {}", i, tag, entry.url);
            }
            println!("\n*****************************************************\n");
        }
    }
}

fn execute_menu_index<'a>(
    idx: usize,
    data: Option<&'a str>,
    is_patch: bool,
    output: Option<&'a str>,
    show_menu: bool,
    state: &'a SharedState,
    redfish: &'a RedfishClient,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let entry = {
            let s = state.read().await;
            let top = s.endpoints_stack.last().ok_or_else(|| {
                BmcError::InvalidArgs(
                    "No endpoints available. Run `get`, `apis`, or `machines` first.".to_string(),
                )
            })?;
            top.get(idx).cloned().ok_or_else(|| {
                BmcError::InvalidArgs(format!("Index {} out of range (0..{})", idx, top.len()))
            })?
        };

        if entry.action == MenuAction::Machine {
            let mut s = state.write().await;
            s.machine = Some(entry.url.clone());
            s.token = None;
            s.save_persisted();
            println!("{} {}", "Target machine set to:".green(), entry.url);
            return Ok(());
        }

        if entry.url == "back" {
            let mut s = state.write().await;
            if s.endpoints_stack.len() > 1 {
                s.endpoints_stack.pop();
            }
            drop(s);
            if show_menu {
                display_current(state).await;
            }
            return Ok(());
        }

        let method = if is_patch {
            Method::PATCH
        } else if entry.action == MenuAction::Post {
            Method::POST
        } else {
            Method::GET
        };

        let (_status, resp) = redfish.request(method.clone(), &entry.url, data).await?;
        if let Some(out_path) = output {
            tokio::fs::write(out_path, &resp).await?;
            println!("{} {}", "Saved response to".green(), out_path);
        } else {
            state.write().await.write_output(&resp);
        }

        if show_menu && method == Method::GET {
            if let Ok(json) = serde_json::from_str::<Value>(&resp) {
                let next = build_links_and_targets(&json);
                state.write().await.endpoints_stack.push(next);
            }
            display_current(state).await;
        }

        Ok(())
    })
}

fn select_recur_impl<'a>(
    state: &'a SharedState,
    redfish: &'a RedfishClient,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let entries = state
            .read()
            .await
            .endpoints_stack
            .last()
            .cloned()
            .unwrap_or_default();
        for (idx, entry) in entries.iter().enumerate() {
            if entry.action == MenuAction::Get && entry.url != "back" {
                execute_menu_index(idx, None, false, None, true, state, redfish).await?;
                select_recur_impl(state, redfish).await?;
            }
        }
        let mut s = state.write().await;
        if s.endpoints_stack.len() > 1 {
            s.endpoints_stack.pop();
        }
        Ok(())
    })
}

async fn load_machines_entries(state: &SharedState, filter: &str) -> Result<Vec<MenuEntry>> {
    let shell_home = state.read().await.shell_home.clone();
    let machines = crate::state::read_machines(&shell_home).ok_or_else(|| {
        BmcError::InvalidArgs("No `machines` file found in current dir or shellhome.".to_string())
    })?;
    let needle = if filter == "*" {
        None
    } else {
        Some(filter.to_lowercase())
    };

    let entries = machines
        .iter()
        .map(String::as_str)
        .filter(|l| match &needle {
            None => true,
            Some(n) => l.to_lowercase().contains(n),
        })
        .map(|l| MenuEntry {
            url: l.to_string(),
            action: MenuAction::Machine,
        })
        .collect();
    Ok(entries)
}

async fn setup_ssh_key(ssh: &SshManager) -> Result<()> {
    let ssh_dir = dirs::home_dir()
        .map(|h| h.join(".ssh"))
        .ok_or_else(|| BmcError::Ssh("Cannot locate home directory".to_string()))?;

    let pub_key_path = ["id_ed25519.pub", "id_rsa.pub"]
        .into_iter()
        .map(|n| ssh_dir.join(n))
        .find(|p| p.exists())
        .ok_or_else(|| {
            BmcError::Ssh("No ~/.ssh/id_ed25519.pub or ~/.ssh/id_rsa.pub found".to_string())
        })?;

    let pub_key = tokio::fs::read_to_string(&pub_key_path).await?;
    let trimmed = pub_key.trim().replace('\'', "'\\''");
    let cmd = format!(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && grep -qxF '{}' ~/.ssh/authorized_keys 2>/dev/null || echo '{}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys",
        trimmed, trimmed
    );
    let out = ssh.exec_command(&cmd).await?;
    if out.exit_code == 0 {
        println!(
            "{} {}",
            "SSH public key installed from".green(),
            pub_key_path.display()
        );
    } else {
        return Err(BmcError::Ssh(format!(
            "Failed to install SSH key (exit {}): {}",
            out.exit_code, out.stderr
        )));
    }
    Ok(())
}

fn run_script_file<'a>(
    script_name: &'a str,
    script_args: &'a [String],
    state: &'a SharedState,
    redfish: &'a RedfishClient,
    ssh: &'a SshManager,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let shell_home = state.read().await.shell_home.clone();
        let path = PathBuf::from(&shell_home).join(script_name);
        let mut content = tokio::fs::read_to_string(&path).await?;
        for (i, arg) in script_args.iter().enumerate() {
            content = content.replace(&format!("${}", i + 1), arg);
        }
        for line in content.lines() {
            if let DispatchOutcome::Exit = dispatch_script_line(line, state, redfish, ssh).await? {
                break;
            }
        }
        Ok(())
    })
}

pub(crate) async fn run_ssh_and_print(
    ssh: &SshManager,
    state: &SharedState,
    command: &str,
) -> Result<()> {
    let out = ssh.exec_command(command).await?;
    if !out.stdout.is_empty() {
        let trimmed = out.stdout.trim_end_matches('\n');
        state.write().await.write_output(trimmed);
    }
    if !out.stderr.is_empty() {
        eprint!("{}", out.stderr.red());
        if !out.stderr.ends_with('\n') {
            eprintln!();
        }
    }
    if out.exit_code != 0 {
        println!(
            "{}",
            format!("Remote command exited with status {}", out.exit_code).yellow()
        );
    }
    Ok(())
}

fn require_arg<'a>(args: &'a [String], idx: usize, usage: &str) -> Result<&'a str> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| BmcError::InvalidArgs(format!("Usage: {}", usage)))
}

fn parse_get_args(args: &[String]) -> Result<(String, Option<String>, Option<String>)> {
    let path = require_arg(args, 0, "get <path> [--data <json>] [--output <file>]")?.to_string();

    let mut data = None;
    let mut output = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--data" | "-d" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| BmcError::InvalidArgs("--data requires a value".to_string()))?;
                data = Some(val.clone());
                i += 2;
            }
            "--output" | "-o" => {
                let val = args.get(i + 1).ok_or_else(|| {
                    BmcError::InvalidArgs("--output requires a value".to_string())
                })?;
                output = Some(val.clone());
                i += 2;
            }
            unknown => {
                return Err(BmcError::InvalidArgs(format!(
                    "Unknown flag for get: {}",
                    unknown
                )));
            }
        }
    }
    Ok((path, data, output))
}

fn parse_select_args(
    args: &[String],
) -> Result<(usize, Option<String>, Option<String>, bool, Option<String>)> {
    let idx: usize = require_arg(
        args,
        0,
        "s <index> [--data <json>] [--file <path>] [--patch] [--output <file>]",
    )?
    .parse()
    .map_err(|_| BmcError::InvalidArgs("Invalid menu index".to_string()))?;

    let mut data = None;
    let mut file = None;
    let mut is_patch = false;
    let mut output = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--data" | "-d" => {
                data = Some(
                    args.get(i + 1)
                        .ok_or_else(|| BmcError::InvalidArgs("--data requires a value".into()))?
                        .clone(),
                );
                i += 2;
            }
            "--file" | "-f" => {
                file = Some(
                    args.get(i + 1)
                        .ok_or_else(|| BmcError::InvalidArgs("--file requires a value".into()))?
                        .clone(),
                );
                i += 2;
            }
            "--patch" | "-p" => {
                is_patch = true;
                i += 1;
            }
            "--output" | "-o" => {
                output = Some(
                    args.get(i + 1)
                        .ok_or_else(|| BmcError::InvalidArgs("--output requires a value".into()))?
                        .clone(),
                );
                i += 2;
            }
            unknown => {
                return Err(BmcError::InvalidArgs(format!(
                    "Unknown flag for s: {}",
                    unknown
                )));
            }
        }
    }
    Ok((idx, data, file, is_patch, output))
}

fn parse_graphql_args(args: &[String]) -> Result<(String, Vec<(String, String)>, String)> {
    let mut query: Option<String> = None;
    let mut vars = Vec::new();
    let mut endpoint = "/graphql".to_string();
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--query" | "-q" => {
                query = Some(
                    args.get(i + 1)
                        .ok_or_else(|| BmcError::InvalidArgs("--query requires a value".into()))?
                        .clone(),
                );
                i += 2;
            }
            "--var" | "-v" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| BmcError::InvalidArgs("--var requires k=v".into()))?;
                let (k, v) = raw.split_once('=').ok_or_else(|| {
                    BmcError::InvalidArgs(format!("Expected key=value, got: {}", raw))
                })?;
                vars.push((k.to_string(), v.to_string()));
                i += 2;
            }
            "--endpoint" | "-e" => {
                endpoint = args
                    .get(i + 1)
                    .ok_or_else(|| BmcError::InvalidArgs("--endpoint requires a value".into()))?
                    .clone();
                i += 2;
            }
            positional if query.is_none() => {
                query = Some(positional.to_string());
                i += 1;
            }
            unknown => {
                return Err(BmcError::InvalidArgs(format!(
                    "Unknown argument for graphql: {}",
                    unknown
                )));
            }
        }
    }

    let q = query.ok_or_else(|| {
        BmcError::InvalidArgs(
            "Usage: graphql <query> [--var k=v ...] [--endpoint /graphql]".to_string(),
        )
    })?;
    Ok((q, vars, endpoint))
}

fn parse_subscribe_args(args: &[String]) -> Result<(String, u16, String)> {
    let ip = require_arg(args, 0, "subscribe <ip> [--port 8443] [--target events]")?.to_string();
    let mut port = 8443u16;
    let mut target = "events".to_string();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" | "-p" => {
                port = args
                    .get(i + 1)
                    .ok_or_else(|| BmcError::InvalidArgs("--port requires a value".into()))?
                    .parse()
                    .map_err(|_| BmcError::InvalidArgs("Invalid port".into()))?;
                i += 2;
            }
            "--target" | "-t" => {
                target = args
                    .get(i + 1)
                    .ok_or_else(|| BmcError::InvalidArgs("--target requires a value".into()))?
                    .clone();
                i += 2;
            }
            unknown => {
                return Err(BmcError::InvalidArgs(format!(
                    "Unknown flag for subscribe: {}",
                    unknown
                )));
            }
        }
    }
    Ok((ip, port, target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_get_args() {
        let args: Vec<String> = vec![
            "Systems/system".into(),
            "--data".into(),
            "{\"k\":1}".into(),
            "--output".into(),
            "out.json".into(),
        ];
        let (path, data, output) = parse_get_args(&args).unwrap();
        assert_eq!(path, "Systems/system");
        assert_eq!(data.as_deref(), Some("{\"k\":1}"));
        assert_eq!(output.as_deref(), Some("out.json"));
    }

    #[test]
    fn test_parse_graphql_args() {
        let args: Vec<String> = vec![
            "{ systems { id } }".into(),
            "--var".into(),
            "id=system0".into(),
            "--endpoint".into(),
            "/redfish/v1/graphql".into(),
        ];
        let (q, vars, ep) = parse_graphql_args(&args).unwrap();
        assert_eq!(q, "{ systems { id } }");
        assert_eq!(vars, vec![("id".to_string(), "system0".to_string())]);
        assert_eq!(ep, "/redfish/v1/graphql");
    }

    #[test]
    fn test_parse_subscribe_args() {
        let args: Vec<String> = vec![
            "9.10.239.128".into(),
            "--port".into(),
            "9443".into(),
            "--target".into(),
            "ev".into(),
        ];
        let (ip, port, target) = parse_subscribe_args(&args).unwrap();
        assert_eq!(ip, "9.10.239.128");
        assert_eq!(port, 9443);
        assert_eq!(target, "ev");
    }

    #[test]
    fn test_completer_matches_prefix() {
        let state = crate::state::new_shared_state(crate::state::AppState::default());
        let mut helper = ShellHelper::new(state.clone(), SshManager::new(state));
        let result = helper.complete("ro.", 3);
        let suggestions = result.suggestions();
        let names: Vec<&str> = suggestions.iter().map(|s| s.value.as_str()).collect();
        assert!(names.contains(&"ro.cmd"));
        assert!(names.contains(&"ro.ls"));
        assert!(suggestions.iter().all(|s| s.span == Span::new(0, 3)));
        assert!(suggestions.iter().all(|s| s.append_whitespace));
    }
}

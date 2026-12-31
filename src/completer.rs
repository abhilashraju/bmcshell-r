use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::arg_specs::{self, ArgKind};
use crate::cli::COMMANDS;
use crate::crypto_cmds::CRYPTO_COMMANDS;
use crate::dbus::DBUS_COMMANDS;
use crate::dt_sysctl::DT_SYSCTL_COMMANDS;
use crate::extra_cmds::EXTRA_COMMANDS;
use crate::hw_cmds::HW_COMMANDS;
use crate::net_cmds::NET_COMMANDS;
use crate::remote::REMOTE_COMMANDS;
use crate::rf_cmds::RF_COMMANDS;
use crate::ssh::SshManager;
use crate::state::{AppState, SharedState};
use crate::sys_cmds::SYS_COMMANDS;

/// One completion candidate: what to show in the menu and what to insert in the line.
#[derive(Debug, Clone)]
pub struct Pair {
    pub display: String,
    pub replacement: String,
}

/// Upper bound for a single command run on the BMC while completing.
const REMOTE_TIMEOUT: Duration = Duration::from_secs(4);

/// How long the editor waits for a remote lookup, which may include opening the SSH session.
const REMOTE_WAIT: Duration = Duration::from_secs(8);

/// A completion that needs the BMC (over SSH) to be answered.
///
/// It is returned instead of a result so that the caller can release the shared-state lock
/// before talking to the BMC (the SSH layer takes that lock itself).
pub struct RemoteRequest {
    kind: ArgKind,
    prefix: String,
    machine: Option<String>,
}

pub enum Completion {
    Ready(usize, Vec<Pair>),
    Remote(usize, RemoteRequest),
}

/// Completes `line` using only local information; BMC-backed completions yield no candidates.
#[cfg(test)]
pub fn complete_line(line: &str, pos: usize, state: Option<&AppState>) -> (usize, Vec<Pair>) {
    match plan_completion(line, pos, state) {
        Completion::Ready(start, pairs) => (start, pairs),
        Completion::Remote(start, _) => (start, Vec::new()),
    }
}

/// Resolves a [`RemoteRequest`] by querying the BMC; yields no candidates when it is unreachable.
pub fn resolve_remote(ssh: &SshManager, req: &RemoteRequest) -> Vec<Pair> {
    match req.kind {
        ArgKind::RemoteFile => complete_remote_path(ssh, &req.prefix),
        ArgKind::RemoteBinary => {
            let names = cached_remote_list(ssh, &req.machine, "bin", "ls -1 /usr/bin 2>/dev/null");
            names
                .iter()
                .filter(|n| format!("/usr/bin/{n}").starts_with(&req.prefix) || n.starts_with(&req.prefix))
                .map(|n| pair(format!("/usr/bin/{n}")))
                .collect()
        }
        ArgKind::RemoteCommand => {
            let names = cached_remote_list(ssh, &req.machine, "bin", "ls -1 /usr/bin 2>/dev/null");
            filter_pairs(names.iter().map(String::as_str), &req.prefix)
        }
        ArgKind::Service => {
            let names = cached_remote_list(ssh, &req.machine, "svc", SERVICE_LIST_CMD);
            filter_pairs(names.iter().map(String::as_str), &req.prefix)
        }
        ArgKind::NetIface => {
            let names = remote_lines(ssh, "ls /sys/class/net 2>/dev/null");
            filter_pairs(names.iter().map(String::as_str), &req.prefix)
        }
        ArgKind::I2cBus => {
            let mut buses: Vec<String> = remote_lines(ssh, "ls /dev 2>/dev/null")
                .into_iter()
                .filter_map(|n| n.strip_prefix("i2c-").map(str::to_string))
                .collect();
            buses.sort_by_key(|b| b.parse::<u32>().unwrap_or(u32::MAX));
            filter_pairs(buses.iter().map(String::as_str), &req.prefix)
        }
        ArgKind::SshSession => {
            let ssh = ssh.clone();
            let keys: Vec<String> = run_remote(async move {
                ssh.list_sessions().await.into_iter().map(|(k, _)| k).collect()
            })
            .unwrap_or_default();
            filter_pairs(keys.iter().map(String::as_str), &req.prefix)
        }
        _ => Vec::new(),
    }
}

const SERVICE_LIST_CMD: &str =
    "systemctl list-units --type=service --all --no-legend --no-pager --plain 2>/dev/null | awk '{print $1}'";

fn pair(s: String) -> Pair {
    Pair {
        display: s.clone(),
        replacement: s,
    }
}

/// Runs `fut` on the tokio runtime and waits for it from this (synchronous) thread.
///
/// Line editing happens inside the async `main`, so `block_on` is not available here; the
/// future is spawned instead and its result handed back over a channel. When the wait runs out
/// the future is left running (not cancelled), so a slow first SSH connection still completes
/// and is reused by the next lookup.
fn run_remote<T, F>(fut: F) -> Option<T>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let handle = tokio::runtime::Handle::try_current().ok()?;
    let (tx, rx) = std::sync::mpsc::channel();
    handle.spawn(async move {
        let _ = tx.send(fut.await);
    });
    rx.recv_timeout(REMOTE_WAIT).ok()
}

/// Output lines of `command` run on the BMC.
fn remote_lines(ssh: &SshManager, command: &str) -> Vec<String> {
    let ssh = ssh.clone();
    let command = command.to_string();
    run_remote(async move {
        match ssh.exec_raw(&command, None, REMOTE_TIMEOUT).await {
            Ok(out) => out.stdout,
            Err(_) => String::new(),
        }
    })
    .map(|stdout| {
        stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    })
    .unwrap_or_default()
}

/// Like [`remote_lines`] but remembers non-empty answers per machine (the lists are large and
/// rarely change), as the Java `RemoteBinaryCompleter` does.
fn cached_remote_list(
    ssh: &SshManager,
    machine: &Option<String>,
    what: &'static str,
    command: &str,
) -> Vec<String> {
    static CACHE: OnceLock<Mutex<HashMap<(String, &'static str), Vec<String>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (machine.clone().unwrap_or_default(), what);
    if let Some(hit) = cache.lock().ok().and_then(|c| c.get(&key).cloned()) {
        return hit;
    }
    let mut names = remote_lines(ssh, command);
    names.sort();
    names.dedup();
    if !names.is_empty() {
        if let Ok(mut c) = cache.lock() {
            c.insert(key, names.clone());
        }
    }
    names
}

/// Splits a typed remote path into the directory to list, the text to keep in front of every
/// candidate, and the file-name prefix to filter by.
fn split_remote_path(prefix: &str) -> (String, String, String) {
    match prefix.rfind('/') {
        Some(idx) => {
            let dir = &prefix[..=idx];
            (dir.to_string(), dir.to_string(), prefix[idx + 1..].to_string())
        }
        None => (".".to_string(), String::new(), prefix.to_string()),
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Directory argument for `ls`, keeping a leading `~/` expandable by the remote shell.
fn remote_dir_arg(dir: &str) -> String {
    match dir.strip_prefix("~/") {
        Some("") => "~/".to_string(),
        Some(rest) => format!("~/{}", shell_quote(rest)),
        None => shell_quote(dir),
    }
}

fn parse_remote_listing(output: &str, keep: &str, name_prefix: &str) -> Vec<Pair> {
    let mut names: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != "./" && *l != "../")
        .filter(|l| l.starts_with(name_prefix))
        .filter(|l| !l.starts_with('.') || name_prefix.starts_with('.'))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| Pair {
            display: n.to_string(),
            replacement: format!("{keep}{n}"),
        })
        .collect()
}

fn complete_remote_path(ssh: &SshManager, prefix: &str) -> Vec<Pair> {
    let (dir, keep, name_prefix) = split_remote_path(prefix);
    let ssh = ssh.clone();
    let command = format!("ls -1Ap {} 2>/dev/null", remote_dir_arg(&dir));
    let listing = run_remote(async move {
        ssh.exec_raw(&command, None, REMOTE_TIMEOUT)
            .await
            .map(|o| o.stdout)
            .unwrap_or_default()
    })
    .unwrap_or_default();
    parse_remote_listing(&listing, &keep, &name_prefix)
}

/// Candidates for an argument of the given kind, or a [`RemoteRequest`] when the BMC is needed.
fn complete_kind(
    kind: ArgKind,
    token_start: usize,
    prefix: &str,
    state: Option<&AppState>,
) -> Completion {
    let ready = |pairs| Completion::Ready(token_start, pairs);
    match kind {
        ArgKind::Enum(values) => ready(filter_pairs(values.iter().copied(), prefix)),
        ArgKind::LocalFile => ready(complete_local_path(prefix)),
        ArgKind::Script => ready(match state {
            Some(s) => {
                let files = list_dir_files(Path::new(&s.shell_home));
                filter_pairs(files.iter().map(String::as_str), prefix)
            }
            None => Vec::new(),
        }),
        ArgKind::Machine => ready(match state {
            Some(s) => {
                let machines = list_machines(&s.shell_home);
                filter_pairs(machines.iter().map(String::as_str), prefix)
            }
            None => Vec::new(),
        }),
        ArgKind::UriCache => ready(match state {
            Some(s) => filter_pairs(s.uri_cache.iter().map(String::as_str), prefix),
            None => Vec::new(),
        }),
        ArgKind::Service => match state {
            Some(s) if !s.sys.service_names.is_empty() => ready(filter_pairs(
                s.sys.service_names.iter().map(String::as_str),
                prefix,
            )),
            _ => remote(kind, token_start, prefix, state),
        },
        ArgKind::RemoteFile
        | ArgKind::RemoteBinary
        | ArgKind::RemoteCommand
        | ArgKind::SshSession
        | ArgKind::NetIface
        | ArgKind::I2cBus => remote(kind, token_start, prefix, state),
    }
}

fn remote(kind: ArgKind, token_start: usize, prefix: &str, state: Option<&AppState>) -> Completion {
    Completion::Remote(
        token_start,
        RemoteRequest {
            kind,
            prefix: prefix.to_string(),
            machine: state.and_then(|s| s.machine.clone()),
        },
    )
}

/// Entries of the `machines` file (in the shell home or the current directory).
fn list_machines(shell_home: &str) -> Vec<String> {
    let candidates = [Path::new(shell_home).join("machines"), PathBuf::from("machines")];
    let Some(path) = candidates.into_iter().find(|p| p.exists()) else {
        return Vec::new();
    };
    std::fs::read_to_string(path)
        .map(|c| {
            c.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Every command the shell understands.
pub fn all_commands() -> impl Iterator<Item = &'static str> {
    COMMANDS
        .iter()
        .chain(REMOTE_COMMANDS.iter())
        .chain(DBUS_COMMANDS.iter())
        .chain(SYS_COMMANDS.iter())
        .chain(RF_COMMANDS.iter())
        .chain(DT_SYSCTL_COMMANDS.iter())
        .chain(HW_COMMANDS.iter())
        .chain(NET_COMMANDS.iter())
        .chain(CRYPTO_COMMANDS.iter())
        .chain(EXTRA_COMMANDS.iter())
        .copied()
}

pub fn is_known_command(cmd: &str) -> bool {
    all_commands().any(|c| c == cmd)
}

/// Works out what should be offered at `pos` in `line`.
pub fn plan_completion(line: &str, pos: usize, state: Option<&AppState>) -> Completion {
    let before = &line[..pos];
    let token_start = before
        .rfind(char::is_whitespace)
        .map(|i| i + 1)
        .unwrap_or(0);
    let prefix = &before[token_start..];
    let head = before[..token_start].trim_end();

    if !head.is_empty() && !prefix.starts_with('-') {
        if let Some(c) = complete_by_spec(head, token_start, prefix, state) {
            return c;
        }
    }
    let (start, pairs) = complete_known(line, pos, state);
    Completion::Ready(start, pairs)
}

/// Completes a flag value or positional argument from the per-command specs in `arg_specs`.
fn complete_by_spec(
    head: &str,
    token_start: usize,
    prefix: &str,
    state: Option<&AppState>,
) -> Option<Completion> {
    let tokens: Vec<String> =
        shell_words::split(head).unwrap_or_else(|_| head.split_whitespace().map(str::to_string).collect());
    let cmd = tokens.first()?.as_str();
    let prev = tokens.last()?.as_str();
    let args_so_far = &tokens[1..];

    if !args_so_far.is_empty() && prev.starts_with('-') {
        if let Some(kind) = arg_specs::flag_value_kind(cmd, prev) {
            return Some(complete_kind(kind, token_start, prefix, state));
        }
        if arg_specs::find_flag(cmd, prev).is_some_and(|f| !f.2) {
            // Value of a flag whose values are free-form: nothing to offer.
            return None;
        }
    }

    let idx = count_positional_args(args_so_far, cmd);
    let kind = arg_specs::positional_kind(cmd, idx)?;
    Some(complete_kind(kind, token_start, prefix, state))
}

/// Completions for command names, flag names and the arguments that need no spec lookup.
fn complete_known(line: &str, pos: usize, state: Option<&AppState>) -> (usize, Vec<Pair>) {
    let before = &line[..pos];

    // Find start of the current whitespace-delimited token
    let token_start = before
        .rfind(char::is_whitespace)
        .map(|i| i + 1)
        .unwrap_or(0);
    let prefix = &before[token_start..];
    let head = before[..token_start].trim_end();

    // 1. Completing the command name itself
    if head.is_empty() {
        let matches = all_commands()
            .filter(|cmd| cmd.starts_with(prefix))
            .map(|cmd| Pair {
                display: cmd.to_string(),
                replacement: cmd.to_string(),
            })
            .collect();
        return (0, matches);
    }

    let tokens: Vec<String> = shell_words::split(head).unwrap_or_else(|_| {
        head.split_whitespace().map(str::to_string).collect()
    });
    let Some(cmd) = tokens.first().map(String::as_str) else {
        return (token_start, Vec::new());
    };
    let prev = tokens.last().map(String::as_str).unwrap_or("");
    let args_so_far = &tokens[1..];

    // 2. Completing a flag name when current token starts with '-'
    if prefix.starts_with('-') {
        let flags = arg_specs::flag_names(cmd);
        let matches = filter_pairs(flags.iter().copied(), prefix);
        return (token_start, matches);
    }

    // 3. Flag-specific value completions
    if let Some(cands) = complete_after_flag(cmd, prev, args_so_far, state) {
        return (token_start, filter_pairs(cands.iter().map(String::as_str), prefix));
    }

    // 4. Positional argument completions by command
    let positional_idx = count_positional_args(args_so_far, cmd);

    match cmd {
        "scheme" if positional_idx == 0 => {
            return (token_start, filter_pairs(["https", "http"].into_iter(), prefix));
        }
        "tls-insecure" if positional_idx == 0 => {
            return (token_start, filter_pairs(["true", "false"].into_iter(), prefix));
        }
        "setdebuglevel" if positional_idx == 0 => {
            return (
                token_start,
                filter_pairs(["debug", "info", "warn", "error"].into_iter(), prefix),
            );
        }
        "overrideport" if positional_idx == 0 => {
            return (
                token_start,
                filter_pairs(["none", "443", "8443"].into_iter(), prefix),
            );
        }
        "r" | "repeat" | "repeatpar" | "save" if positional_idx == 0 => {
            if let Some(s) = state {
                let files = list_dir_files(Path::new(&s.shell_home));
                return (
                    token_start,
                    filter_pairs(files.iter().map(String::as_str), prefix),
                );
            }
        }
        "redirect" if positional_idx == 0 => {
            return (token_start, complete_local_path(prefix));
        }
        "postFile" if positional_idx == 1 => {
            return (token_start, complete_local_path(prefix));
        }
        "get" | "post" | "patch" | "delete" | "postFile" | "post_with_type" | "rf.search"
            if positional_idx == 0 =>
        {
            if let Some(s) = state {
                return (
                    token_start,
                    filter_pairs(s.uri_cache.iter().map(String::as_str), prefix),
                );
            }
        }
        "s" if positional_idx == 0 => {
            if let Some(s) = state {
                if let Some(entries) = s.endpoints_stack.last() {
                    let idxs: Vec<String> = (0..entries.len()).map(|i| i.to_string()).collect();
                    return (
                        token_start,
                        filter_pairs(idxs.iter().map(String::as_str), prefix),
                    );
                }
            }
        }
        // D-Bus positional completions
        "bs.tree" | "bs.search" if positional_idx == 0 => {
            if let Some(s) = state {
                return (
                    token_start,
                    filter_pairs(s.dbus.bus_names.iter().map(String::as_str), prefix),
                );
            }
        }
        "bs.introspect" | "bs.managed_objects" | "bs.call" | "bs.property" | "bs.setproperty" => {
            if let Some(s) = state {
                match positional_idx {
                    0 => {
                        return (
                            token_start,
                            filter_pairs(s.dbus.bus_names.iter().map(String::as_str), prefix),
                        );
                    }
                    1 => {
                        let svc = resolve_svc(args_so_far, s);
                        if let Some(svc) = svc {
                            if let Some(paths) = s.dbus.path_names.get(&svc) {
                                return (
                                    token_start,
                                    filter_pairs(paths.iter().map(String::as_str), prefix),
                                );
                            }
                        }
                    }
                    2 if matches!(cmd, "bs.call" | "bs.property" | "bs.setproperty") => {
                        let ifaces = lookup_interfaces(args_so_far, s);
                        return (
                            token_start,
                            filter_pairs(ifaces.iter().map(|i| i.name.as_str()), prefix),
                        );
                    }
                    3 if cmd == "bs.call" => {
                        let cands = lookup_members(args_so_far, s, &["method"]);
                        return (
                            token_start,
                            filter_pairs(cands.iter().map(String::as_str), prefix),
                        );
                    }
                    3 if matches!(cmd, "bs.property" | "bs.setproperty") => {
                        let cands = lookup_members(args_so_far, s, &["property"]);
                        return (
                            token_start,
                            filter_pairs(cands.iter().map(String::as_str), prefix),
                        );
                    }
                    4 if matches!(cmd, "bs.call" | "bs.setproperty") => {
                        let kind = if cmd == "bs.call" { "method" } else { "property" };
                        let cands = lookup_signatures(args_so_far, s, kind);
                        return (
                            token_start,
                            filter_pairs(cands.iter().map(String::as_str), prefix),
                        );
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }

    (token_start, Vec::new())
}

fn complete_after_flag(
    cmd: &str,
    prev: &str,
    args_so_far: &[String],
    state: Option<&AppState>,
) -> Option<Vec<String>> {
    let s = state?;
    let bs = cmd.starts_with("bs.");
    match prev {
        "--ser" | "-s" | "--sender" if bs => Some(s.dbus.bus_names.clone()),
        "--path" | "-p" if bs => {
            let svc = resolve_svc(args_so_far, s)?;
            Some(s.dbus.path_names.get(&svc).cloned().unwrap_or_default())
        }
        "--iface" | "-i" if bs => {
            let ifaces = lookup_interfaces(args_so_far, s);
            Some(ifaces.into_iter().map(|i| i.name).collect())
        }
        "--method" | "-m" if bs => Some(lookup_members(args_so_far, s, &["method"])),
        "--prop" | "--property" if bs => Some(lookup_members(args_so_far, s, &["property"])),
        "--signal" if bs => Some(lookup_members(args_so_far, s, &["signal"])),
        "--member" if bs => Some(lookup_members(args_so_far, s, &["signal", "method"])),
        "--signature" | "--sig" if bs => {
            let target_iface = find_flag_val(args_so_far, &["--iface", "-i"])
                .or_else(|| s.dbus.current_interface.clone())?;
            let target_member = find_flag_val(
                args_so_far,
                &["--method", "-m", "--prop", "--property", "--signal"],
            );
            let ifaces = lookup_interfaces(args_so_far, s);
            let sigs = ifaces
                .into_iter()
                .filter(|i| i.name == target_iface)
                .flat_map(|i| i.members)
                .filter(|m| {
                    target_member
                        .as_deref()
                        .map(|tm| m.name == tm)
                        .unwrap_or(true)
                })
                .filter_map(|m| m.signature)
                .collect();
            Some(sigs)
        }
        "--type" | "-t" if cmd == "bs.monitor.start" => Some(vec![
            "method_call".into(),
            "method_return".into(),
            "error".into(),
            "signal".into(),
        ]),
        "--capture" | "-c" if cmd == "bs.monitor.start" => {
            Some(vec!["true".into(), "false".into()])
        }
        "--node" | "-n" if cmd.starts_with("dt.") => Some(s.sys.dt_nodes.clone()),
        "--type" | "-t" if cmd == "dt.list" => Some(vec![
            "CPU", "MEMORY", "SPI", "I2C", "USB", "GPIO", "UART", "NETWORK", "CRYPTO", "CLOCK",
            "INTERRUPT", "DISPLAY", "TIMER", "DMA", "WATCHDOG", "THERMAL", "REGULATOR", "SYSCON",
        ].into_iter().map(str::to_string).collect()),
        "--format" | "-f" if cmd == "dt.prop" => {
            Some(vec!["hex".into(), "string".into(), "raw".into()])
        }
        _ => None,
    }
}

fn count_positional_args(args_so_far: &[String], cmd: &str) -> usize {
    let mut pos = 0usize;
    let mut i = 0;
    while i < args_so_far.len() {
        let tok = args_so_far[i].as_str();
        if tok.starts_with('-') {
            if arg_specs::is_boolean_flag(cmd, tok) {
                i += 1;
            } else {
                i += 2;
            }
        } else {
            pos += 1;
            i += 1;
        }
    }
    pos
}

fn find_flag_val(args: &[String], keys: &[&str]) -> Option<String> {
    for i in 0..args.len() {
        if keys.contains(&args[i].as_str()) {
            if let Some(v) = args.get(i + 1) {
                return Some(v.clone());
            }
        }
    }
    None
}

fn resolve_svc(args_so_far: &[String], s: &AppState) -> Option<String> {
    find_flag_val(args_so_far, &["--ser", "-s"])
        .or_else(|| {
            args_so_far
                .iter()
                .find(|t| !t.starts_with('-'))
                .cloned()
        })
        .or_else(|| s.dbus.current_service.clone())
}

fn resolve_path(args_so_far: &[String], s: &AppState) -> Option<String> {
    find_flag_val(args_so_far, &["--path", "-p"])
        .or_else(|| {
            args_so_far
                .iter()
                .filter(|t| !t.starts_with('-'))
                .nth(1)
                .cloned()
        })
        .or_else(|| s.dbus.current_path.clone())
}

fn lookup_interfaces(args_so_far: &[String], s: &AppState) -> Vec<crate::state::DbusInterface> {
    let Some(svc) = resolve_svc(args_so_far, s) else {
        return Vec::new();
    };
    let Some(path) = resolve_path(args_so_far, s) else {
        return Vec::new();
    };
    let key = format!("{}{}", svc, path);
    s.dbus.introspectables.get(&key).cloned().unwrap_or_default()
}

fn lookup_members(args_so_far: &[String], s: &AppState, kinds: &[&str]) -> Vec<String> {
    let target_iface = find_flag_val(args_so_far, &["--iface", "-i"])
        .or_else(|| {
            args_so_far
                .iter()
                .filter(|t| !t.starts_with('-'))
                .nth(2)
                .cloned()
        })
        .or_else(|| s.dbus.current_interface.clone());
    let Some(iface_name) = target_iface else {
        return Vec::new();
    };
    lookup_interfaces(args_so_far, s)
        .into_iter()
        .filter(|i| i.name == iface_name)
        .flat_map(|i| i.members)
        .filter(|m| kinds.contains(&m.kind.as_str()))
        .map(|m| m.name)
        .collect()
}

/// Signatures of the member named by the fourth positional argument (`kind` is `method` or
/// `property`), as listed by `busctl introspect`.
fn lookup_signatures(args_so_far: &[String], s: &AppState, kind: &str) -> Vec<String> {
    let positional: Vec<&String> = args_so_far.iter().filter(|t| !t.starts_with('-')).collect();
    let (Some(iface_name), Some(member)) = (positional.get(2), positional.get(3)) else {
        return Vec::new();
    };
    lookup_interfaces(args_so_far, s)
        .into_iter()
        .filter(|i| &i.name == *iface_name)
        .flat_map(|i| i.members)
        .filter(|m| m.kind == kind && &m.name == *member)
        .filter_map(|m| m.signature)
        .collect()
}

/// The `(service, path)` whose introspection must be loaded before the member of a `bs.call`,
/// `bs.property` or `bs.setproperty` line can be completed, when it is not cached yet.
pub fn missing_introspection(line: &str, pos: usize, state: &AppState) -> Option<(String, String)> {
    let before = &line[..pos];
    let token_start = before.rfind(char::is_whitespace).map(|i| i + 1)?;
    let prefix = &before[token_start..];
    if prefix.starts_with('-') {
        return None;
    }
    let tokens: Vec<String> = shell_words::split(before[..token_start].trim_end())
        .unwrap_or_else(|_| before[..token_start].split_whitespace().map(str::to_string).collect());
    let cmd = tokens.first()?.as_str();
    if !matches!(cmd, "bs.call" | "bs.property" | "bs.setproperty") {
        return None;
    }
    let args = &tokens[1..];
    let prev = args.last().map(String::as_str).unwrap_or("");
    let wants_members = if prev.starts_with('-') {
        matches!(
            prev,
            "--iface" | "-i" | "--method" | "-m" | "--prop" | "--property" | "--signature" | "--sig"
        )
    } else {
        count_positional_args(args, cmd) >= 2
    };
    if !wants_members {
        return None;
    }
    let svc = resolve_svc(args, state)?;
    let path = resolve_path(args, state)?;
    if state.dbus.introspectables.contains_key(&format!("{}{}", svc, path)) {
        return None;
    }
    Some((svc, path))
}

/// Loads (and caches in the shell state) the introspection of `service` + `path` from the BMC.
/// Gives up quietly after [`REMOTE_WAIT`]; the lookup keeps running and is cached when done.
pub fn introspect_missing(ssh: &SshManager, state: &SharedState, service: String, path: String) {
    let (ssh, state) = (ssh.clone(), state.clone());
    let _ = run_remote(async move {
        let _ = crate::dbus::populate_introspectables(&state, &ssh, &service, &path).await;
    });
}

fn filter_pairs<'a>(items: impl Iterator<Item = &'a str>, prefix: &str) -> Vec<Pair> {
    let mut seen = Vec::new();
    for item in items {
        if item.starts_with(prefix) && !seen.contains(&item) {
            seen.push(item);
        }
    }
    seen.into_iter()
        .map(|s| Pair {
            display: s.to_string(),
            replacement: s.to_string(),
        })
        .collect()
}

fn list_dir_files(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .collect();
    out.sort();
    out
}

fn complete_local_path(prefix: &str) -> Vec<Pair> {
    let expanded = if let Some(rest) = prefix.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            home.join(rest).to_string_lossy().into_owned()
        } else {
            prefix.to_string()
        }
    } else {
        prefix.to_string()
    };

    let (dir_to_read, typed_dir, file_prefix) = if prefix.ends_with('/') {
        (PathBuf::from(&expanded), prefix.to_string(), "")
    } else if let Some(idx) = prefix.rfind('/') {
        let exp_dir = expanded.rsplit_once('/').map(|(d, _)| d).unwrap_or(".");
        let dir_path = if exp_dir.is_empty() { "/" } else { exp_dir };
        (
            PathBuf::from(dir_path),
            prefix[..=idx].to_string(),
            &prefix[idx + 1..],
        )
    } else {
        (PathBuf::from("."), String::new(), prefix)
    };

    let Ok(entries) = std::fs::read_dir(&dir_to_read) else {
        return Vec::new();
    };

    let mut pairs = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') && !file_prefix.starts_with('.') {
            continue;
        }
        if !name.starts_with(file_prefix) {
            continue;
        }
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        let suffix = if is_dir { "/" } else { "" };
        let full = format!("{}{}{}", typed_dir, name, suffix);
        pairs.push(Pair {
            display: format!("{}{}", name, suffix),
            replacement: full,
        });
    }
    pairs.sort_by(|a, b| a.display.cmp(&b.display));
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{DbusInterface, DbusMember};

    #[test]
    fn completes_command_flags_and_enum_values() {
        let (start, pairs) = complete_line("bs.call --m", 11, None);
        assert_eq!(start, 8);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].replacement, "--method");

        let (start2, pairs2) = complete_line("scheme h", 8, None);
        assert_eq!(start2, 7);
        let vals: Vec<_> = pairs2.into_iter().map(|p| p.replacement).collect();
        assert_eq!(vals, vec!["https", "http"]);
    }

    #[test]
    fn completes_redfish_uris_and_dbus_cache() {
        let mut s = AppState::default();
        s.uri_cache.insert("/redfish/v1/Systems".to_string());
        s.uri_cache.insert("/redfish/v1/Managers".to_string());
        s.dbus.bus_names = vec![
            "xyz.openbmc_project.Network".to_string(),
            "xyz.openbmc_project.Settings".to_string(),
        ];
        s.dbus.path_names.insert(
            "xyz.openbmc_project.Network".to_string(),
            vec!["/xyz/openbmc_project/network".to_string()],
        );
        s.dbus.introspectables.insert(
            "xyz.openbmc_project.Network/xyz/openbmc_project/network".to_string(),
            vec![DbusInterface {
                name: "xyz.openbmc_project.Network.SystemConfiguration".to_string(),
                members: vec![DbusMember {
                    name: "HostName".to_string(),
                    kind: "property".to_string(),
                    signature: Some("s".to_string()),
                }],
            }],
        );

        let (_, rf) = complete_line("get /redfish/v1/S", 17, Some(&s));
        assert_eq!(rf[0].replacement, "/redfish/v1/Systems");

        let (_, svc) = complete_line("bs.tree xyz.openbmc_project.N", 29, Some(&s));
        assert_eq!(svc[0].replacement, "xyz.openbmc_project.Network");

        let line = "bs.property --ser xyz.openbmc_project.Network --path /xyz/openbmc_project/network --iface xyz.openbmc_project.Network.SystemConfiguration --prop H";
        let (_, props) = complete_line(line, line.len(), Some(&s));
        assert_eq!(props[0].replacement, "HostName");
    }

    fn replacements(pairs: Vec<Pair>) -> Vec<String> {
        pairs.into_iter().map(|p| p.replacement).collect()
    }

    #[test]
    fn completes_flags_from_generated_table() {
        let (start, pairs) = complete_line("tcpdump.save --", 15, None);
        assert_eq!(start, 13);
        assert!(!pairs.is_empty());
        assert!(pairs.iter().all(|p| p.replacement.starts_with("--")));
    }

    #[test]
    fn completes_dt_flag_values() {
        let line = "dt.prop --format ";
        let s = AppState::default();
        let (_, pairs) = complete_line(line, line.len(), Some(&s));
        assert_eq!(replacements(pairs), vec!["hex", "string", "raw"]);
    }

    #[test]
    fn completes_local_file_flag_values() {
        let dir = std::env::temp_dir().join(format!("bmcshell_cmpl_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("alpha.txt"), "").unwrap();
        let line = format!("get /x --output {}/al", dir.display());
        let (start, pairs) = complete_line(&line, line.len(), None);
        assert_eq!(start, "get /x --output ".len());
        assert_eq!(replacements(pairs), vec![format!("{}/alpha.txt", dir.display())]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn completes_script_names_and_machines_from_shell_home() {
        let dir = std::env::temp_dir().join(format!("bmcshell_home_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("myscript"), "").unwrap();
        std::fs::write(dir.join("machines"), "# c\nbmc1\nbmc2\n").unwrap();
        let mut s = AppState::default();
        s.shell_home = dir.to_string_lossy().into_owned();

        let (_, pairs) = complete_line("r my", 4, Some(&s));
        assert_eq!(replacements(pairs), vec!["myscript"]);
        assert_eq!(list_machines(&s.shell_home), vec!["bmc1", "bmc2"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn remote_completions_need_the_bmc() {
        let s = AppState::default();
        assert!(matches!(
            plan_completion("ro.cat /et", 10, Some(&s)),
            Completion::Remote(7, _)
        ));
        let (_, pairs) = complete_line("ro.cat /et", 10, Some(&s));
        assert!(pairs.is_empty());
    }

    #[test]
    fn remote_path_helpers() {
        assert_eq!(
            split_remote_path("/etc/ho"),
            ("/etc/".to_string(), "/etc/".to_string(), "ho".to_string())
        );
        assert_eq!(
            split_remote_path("ho"),
            (".".to_string(), String::new(), "ho".to_string())
        );
        assert_eq!(remote_dir_arg("~/"), "~/");
        assert_eq!(remote_dir_arg("~/a b/"), "~/'a b/'");
        assert_eq!(remote_dir_arg("/it's/"), "'/it'\\''s/'");

        let listing = "./\n../\n.hidden\nhosts\nhostname\nhome/\nfoo\n";
        let got = replacements(parse_remote_listing(listing, "/etc/", "ho"));
        assert_eq!(got, vec!["/etc/home/", "/etc/hostname", "/etc/hosts"]);
    }

    #[test]
    fn completes_second_positional_dbus_args() {
        let mut s = AppState::default();
        s.dbus.bus_names = vec!["xyz.openbmc_project.Network".to_string()];
        s.dbus.path_names.insert(
            "xyz.openbmc_project.Network".to_string(),
            vec!["/xyz/openbmc_project/network".to_string()],
        );
        let line = "bs.call xyz.openbmc_project.Network ";
        let (start, pairs) = complete_line(line, line.len(), Some(&s));
        assert_eq!(start, line.len());
        assert_eq!(replacements(pairs), vec!["/xyz/openbmc_project/network"]);
    }

    fn dbus_state() -> AppState {
        let mut s = AppState::default();
        s.dbus.bus_names = vec!["xyz.S".to_string()];
        s.dbus.path_names.insert("xyz.S".to_string(), vec!["/p".to_string()]);
        s.dbus.introspectables.insert(
            "xyz.S/p".to_string(),
            vec![DbusInterface {
                name: "xyz.I".to_string(),
                members: vec![
                    DbusMember { name: "Do".into(), kind: "method".into(), signature: Some("ss".into()) },
                    DbusMember { name: "Prop".into(), kind: "property".into(), signature: Some("b".into()) },
                ],
            }],
        );
        s
    }

    #[test]
    fn completes_bs_call_interface_method_and_signature() {
        let s = dbus_state();
        for (line, want) in [
            ("bs.call xyz.S /p ", "xyz.I"),
            ("bs.call xyz.S /p xyz.I ", "Do"),
            ("bs.call xyz.S /p xyz.I Do ", "ss"),
            ("bs.setproperty xyz.S /p xyz.I Prop ", "b"),
        ] {
            let (_, pairs) = complete_line(line, line.len(), Some(&s));
            assert_eq!(replacements(pairs), vec![want], "{line}");
        }
    }

    #[test]
    fn introspection_is_requested_only_when_missing() {
        let mut s = dbus_state();
        let line = "bs.call xyz.S /p xyz.I ";
        assert_eq!(missing_introspection(line, line.len(), &s), None);
        s.dbus.introspectables.clear();
        assert_eq!(
            missing_introspection(line, line.len(), &s),
            Some(("xyz.S".to_string(), "/p".to_string()))
        );
        // Still choosing the path: nothing to introspect yet.
        let early = "bs.call xyz.S ";
        assert_eq!(missing_introspection(early, early.len(), &s), None);
        let flag = "bs.call --ser xyz.S --path /p --iface ";
        assert!(missing_introspection(flag, flag.len(), &s).is_some());
    }
}

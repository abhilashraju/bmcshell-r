use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use colored::Colorize;
use tokio::sync::Notify;

use crate::cli::run_ssh_and_print;
use crate::error::{BmcError, Result};
use crate::ssh::SshManager;
use crate::state::{BusMonitor, SharedState};

const JOURNAL_MAX_LINES: usize = 1000;

pub const SYS_COMMANDS: &[&str] = &[
    // Service
    "service.list",
    "service",
    "service.show",
    "service.status",
    "service.start",
    "service.stop",
    "service.restart",
    "service.log",
    "service.cat",
    "service.enable",
    "service.dependencies",
    "service.graph",
    "service.graph.clear",
    "service.graph.cache",
    "service.help",
    // Journal
    "journal.start",
    "js",
    "journal.search",
    "journal.searchN",
    "journal.prevboot",
    "journal.stop",
    "journal.clear",
    "journal.show",
    "journal.help",
    // Kernel
    "kernel.start",
    "kernel.dmesg",
    "kernel.search",
    "kernel.searchN",
    "kernel.boot",
    "kernel.bootN",
    "kernel.errors",
    "kernel.errorsN",
    "kernel.warnings",
    "kernel.warningsN",
    "kernel.since",
    "kernel.sinceN",
    "kernel.level",
    "kernel.setLevel",
    "kernel.ring",
    "kernel.ringN",
    "kernel.ringClear",
    "kernel.stop",
    "kernel.help",
    // Proc
    "proc.fd",
    "pfd",
    "proc.fd-sockets",
    "pfds",
    "proc.unix-sockets",
    "punix",
    "proc.tcp-sockets",
    "ptcp",
    "proc.udp-sockets",
    "pudp",
    "proc.find-socket-users",
    "psu",
    "proc.find-all-sockets",
    "psall",
    "proc.find-by-inode",
    "pinode",
    "proc.status",
    "pstat",
    "proc.cmdline",
    "pcmd",
    "proc.environ",
    "penv",
    "proc.maps",
    "pmaps",
    "proc.search-unix-socket",
    "psearch",
    "proc.ss",
    "pss",
    "proc.ss-unix",
    "pssunix",
    "proc.socket-refcount",
    "pref",
    "proc.inspect-process",
    "pinspect",
    "proc.help",
    "phelp",
    // Local System & Certs
    "sys.ls",
    "sys.cat",
    "sys.pwd",
    "sys.ping",
    "sys.wget",
    "sys.vi",
    "sc.vi",
    "sys.cmd",
    "sc",
    "sys.cert-details",
    "sys.cert-subject",
    "sys.cert-issuer",
    "sys.cert-dates",
    "sys.cert-startdate",
    "sys.cert-enddate",
    "sys.cert-fingerprint",
    "sys.cert-serial",
    "sys.cert-pubkey",
    "sys.cert-modulus",
    "sys.cert-email",
    "sys.cert-checkend",
    "sys.cert-purpose",
    "sys.cert-pem",
    "sys.cert-summary",
    "sys.cert-create",
];

pub async fn dispatch(
    cmd: &str,
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
) -> Result<bool> {
    match cmd {
        // ── Service Commands ────────────────────────────────────────────────
        "service.list" => cmd_service_list(state, ssh, true).await?,
        "service" => cmd_service(rest, state, ssh).await?,
        "service.show" => {
            let parsed = parse_opts(rest, &["--ser", "-s", "--reg", "-r"], &[]);
            let svc = resolve_service(state, parsed.get("--ser").or(parsed.pos(0))).await?;
            let reg = parsed.get("--reg").or(parsed.pos(1)).unwrap_or(".");
            run_ssh_and_print(ssh, state, &format!("systemctl show {} | grep -i {}", svc, reg)).await?;
        }
        "service.status" => run_svc_cmd(rest, state, ssh, "systemctl status").await?,
        "service.start" => run_svc_cmd(rest, state, ssh, "systemctl start").await?,
        "service.stop" => run_svc_cmd(rest, state, ssh, "systemctl stop").await?,
        "service.restart" => run_svc_cmd(rest, state, ssh, "systemctl restart").await?,
        "service.log" => run_svc_cmd(rest, state, ssh, "journalctl -u").await?,
        "service.cat" => run_svc_cmd(rest, state, ssh, "systemctl cat").await?,
        "service.enable" => run_svc_cmd(rest, state, ssh, "systemctl enable").await?,
        "service.dependencies" => run_svc_cmd(rest, state, ssh, "systemctl list-dependencies").await?,
        "service.graph" => cmd_service_graph(rest, state, ssh).await?,
        "service.graph.clear" => {
            let mut s = state.write().await;
            let n = s.sys.service_graph_cache.len();
            s.sys.service_graph_cache.clear();
            println!("{}", format!("Cache cleared. Removed {} cached entries.", n).green());
        }
        "service.graph.cache" => {
            let s = state.read().await;
            println!("Total cached entries: {}", s.sys.service_graph_cache.len());
            for k in s.sys.service_graph_cache.keys() {
                println!("  {}", k);
            }
        }
        "service.help" => print_service_help(),

        // ── Journal Commands ────────────────────────────────────────────────
        "journal.start" | "js" => cmd_journal_start(rest, state, ssh).await?,
        "journal.search" => cmd_journal_search(rest, state, ssh, 100).await?,
        "journal.searchN" => {
            let (terms, n) = parse_terms_and_n(rest, 100)?;
            cmd_journal_search(&terms, state, ssh, n).await?;
        }
        "journal.prevboot" => {
            let parsed = parse_opts(rest, &["-n"], &[]);
            let boot: usize = parsed.pos(0).unwrap_or("1").parse().unwrap_or(1);
            let n: usize = parsed.get("-n").unwrap_or("100").parse().unwrap_or(100);
            if boot == 0 {
                println!("Boot offset must be a positive number (e.g., 1 for last boot).");
            } else {
                run_privileged(ssh, state, &format!("journalctl -b -{} | head -n {}", boot, n)).await?;
            }
        }
        "journal.stop" => stop_journal_monitor(state).await,
        "journal.clear" => {
            run_privileged(ssh, state, "journalctl --rotate; journalctl --vacuum-time=1s").await?;
        }
        "journal.show" => {
            let s = state.read().await;
            println!("\n=== Captured Journal Logs ===\n");
            if let Ok(lines) = s.sys.journal_lines.lock() {
                if lines.is_empty() {
                    println!("(no captured journal logs)");
                } else {
                    for l in lines.iter() {
                        println!("{}", l);
                    }
                }
            }
            println!();
        }
        "journal.help" => print_journal_help(),

        // ── Kernel Commands ─────────────────────────────────────────────────
        "kernel.start" => start_kernel_monitor("journalctl -k -f", "Kernel log", state, ssh).await?,
        "kernel.dmesg" => start_kernel_monitor("dmesg -w", "Kernel dmesg", state, ssh).await?,
        "kernel.search" => {
            stop_kernel_monitor(state).await;
            cmd_kernel_search(rest, state, ssh, 100).await?;
        }
        "kernel.searchN" => {
            stop_kernel_monitor(state).await;
            let (terms, n) = parse_terms_and_n(rest, 100)?;
            cmd_kernel_search(&terms, state, ssh, n).await?;
        }
        "kernel.boot" => {
            stop_kernel_monitor(state).await;
            run_privileged(ssh, state, "journalctl -k -b").await?;
        }
        "kernel.bootN" => {
            stop_kernel_monitor(state).await;
            let n = parse_n_opt(rest, 100)?;
            run_privileged(ssh, state, &format!("journalctl -k -b | tail -n {}", n)).await?;
        }
        "kernel.errors" => {
            stop_kernel_monitor(state).await;
            run_privileged(ssh, state, "journalctl -k -p err | tail -n 100").await?;
        }
        "kernel.errorsN" => {
            stop_kernel_monitor(state).await;
            let n = parse_n_opt(rest, 100)?;
            run_privileged(ssh, state, &format!("journalctl -k -p err | tail -n {}", n)).await?;
        }
        "kernel.warnings" => {
            stop_kernel_monitor(state).await;
            run_privileged(ssh, state, "journalctl -k -p warning | tail -n 100").await?;
        }
        "kernel.warningsN" => {
            stop_kernel_monitor(state).await;
            let n = parse_n_opt(rest, 100)?;
            run_privileged(ssh, state, &format!("journalctl -k -p warning | tail -n {}", n)).await?;
        }
        "kernel.since" => {
            stop_kernel_monitor(state).await;
            let ts = require_arg(rest, 0, "kernel.since '<timeSpec>'")?;
            run_privileged(ssh, state, &format!("journalctl -k --since '{}'", ts)).await?;
        }
        "kernel.sinceN" => {
            stop_kernel_monitor(state).await;
            let (terms, n) = parse_terms_and_n(rest, 100)?;
            let ts = require_arg(&terms, 0, "kernel.sinceN '<timeSpec>' [-n 100]")?;
            run_privileged(ssh, state, &format!("journalctl -k --since '{}' | tail -n {}", ts, n)).await?;
        }
        "kernel.level" => {
            stop_kernel_monitor(state).await;
            run_ssh_and_print(ssh, state, "cat /proc/sys/kernel/printk").await?;
            println!("\nFormat: console_loglevel default_message_loglevel minimum_console_loglevel default_console_loglevel");
            println!("Log levels: 0=emerg 1=alert 2=crit 3=err 4=warn 5=notice 6=info 7=debug");
        }
        "kernel.setLevel" => {
            let lvl: i32 = require_arg(rest, 0, "kernel.setLevel <0-7>")?
                .parse()
                .map_err(|_| BmcError::InvalidArgs("Level must be 0..7".to_string()))?;
            if !(0..=7).contains(&lvl) {
                return Err(BmcError::InvalidArgs("Log level must be between 0 and 7".to_string()));
            }
            stop_kernel_monitor(state).await;
            run_ssh_and_print(ssh, state, &format!("echo {} > /proc/sys/kernel/printk", lvl)).await?;
            println!("Kernel console log level set to: {}", lvl);
        }
        "kernel.ring" => {
            stop_kernel_monitor(state).await;
            run_privileged(ssh, state, "dmesg").await?;
        }
        "kernel.ringN" => {
            stop_kernel_monitor(state).await;
            let n = parse_n_opt(rest, 100)?;
            run_privileged(ssh, state, &format!("dmesg | tail -n {}", n)).await?;
        }
        "kernel.ringClear" => {
            stop_kernel_monitor(state).await;
            run_privileged(ssh, state, "dmesg -C").await?;
            println!("Kernel ring buffer cleared.");
        }
        "kernel.stop" => stop_kernel_monitor(state).await,
        "kernel.help" => print_kernel_help(),

        // ── Proc Commands ───────────────────────────────────────────────────
        "proc.fd" | "pfd" => {
            let pid = require_arg(rest, 0, "proc.fd <pid>")?;
            run_ssh_and_print(ssh, state, &format!("ls -l /proc/{}/fd/", pid)).await?;
        }
        "proc.fd-sockets" | "pfds" => {
            let pid = require_arg(rest, 0, "proc.fd-sockets <pid>")?;
            run_ssh_and_print(ssh, state, &format!("ls -l /proc/{}/fd/ | grep socket", pid)).await?;
        }
        "proc.unix-sockets" | "punix" => {
            run_ssh_and_print(ssh, state, "cat /proc/net/unix").await?;
        }
        "proc.tcp-sockets" | "ptcp" => {
            run_ssh_and_print(ssh, state, "cat /proc/net/tcp").await?;
        }
        "proc.udp-sockets" | "pudp" => {
            run_ssh_and_print(ssh, state, "cat /proc/net/udp").await?;
        }
        "proc.find-socket-users" | "psu" => {
            let sock = require_arg(rest, 0, "proc.find-socket-users <socket_path>")?;
            let c = format!(
                "for pid in /proc/[0-9]*; do for fd in $pid/fd/*; do if readlink $fd 2>/dev/null | grep -q \"{}\"; then echo \"PID: $(basename $pid), FD: $(basename $fd), CMD: $(cat $pid/cmdline 2>/dev/null | tr '\\0' ' ')\"; fi; done; done",
                sock
            );
            run_ssh_and_print(ssh, state, &c).await?;
        }
        "proc.find-all-sockets" | "psall" => {
            let c = "for pid in /proc/[0-9]*; do sockets=$(ls -l $pid/fd 2>/dev/null | grep socket | wc -l); if [ $sockets -gt 0 ]; then echo \"PID: $(basename $pid), Sockets: $sockets, CMD: $(cat $pid/cmdline 2>/dev/null | tr '\\0' ' ')\"; fi; done";
            run_ssh_and_print(ssh, state, c).await?;
        }
        "proc.find-by-inode" | "pinode" => {
            let inode = require_arg(rest, 0, "proc.find-by-inode <inode>")?;
            let c = format!(
                "for pid in /proc/[0-9]*; do if ls -l $pid/fd 2>/dev/null | grep -q \"socket:\\[{}\\]\"; then echo \"PID: $(basename $pid), CMD: $(cat $pid/cmdline 2>/dev/null | tr '\\0' ' ')\"; ls -l $pid/fd 2>/dev/null | grep \"socket:\\[{}\\]\"; fi; done",
                inode, inode
            );
            run_ssh_and_print(ssh, state, &c).await?;
        }
        "proc.status" | "pstat" => {
            let pid = require_arg(rest, 0, "proc.status <pid>")?;
            run_ssh_and_print(ssh, state, &format!("cat /proc/{}/status", pid)).await?;
        }
        "proc.cmdline" | "pcmd" => {
            let pid = require_arg(rest, 0, "proc.cmdline <pid>")?;
            run_ssh_and_print(ssh, state, &format!("cat /proc/{}/cmdline | tr '\\0' ' ' && echo", pid)).await?;
        }
        "proc.environ" | "penv" => {
            let pid = require_arg(rest, 0, "proc.environ <pid>")?;
            run_ssh_and_print(ssh, state, &format!("cat /proc/{}/environ | tr '\\0' '\\n'", pid)).await?;
        }
        "proc.maps" | "pmaps" => {
            let pid = require_arg(rest, 0, "proc.maps <pid>")?;
            run_ssh_and_print(ssh, state, &format!("cat /proc/{}/maps", pid)).await?;
        }
        "proc.search-unix-socket" | "psearch" => {
            let pat = require_arg(rest, 0, "proc.search-unix-socket <pattern>")?;
            run_ssh_and_print(ssh, state, &format!("grep -i \"{}\" /proc/net/unix", pat)).await?;
        }
        "proc.ss" | "pss" => {
            run_ssh_and_print(ssh, state, "ss -anp 2>/dev/null || echo 'ss command not available'").await?;
        }
        "proc.ss-unix" | "pssunix" => {
            run_ssh_and_print(ssh, state, "ss -xp 2>/dev/null || echo 'ss command not available'").await?;
        }
        "proc.socket-refcount" | "pref" => {
            let sock = require_arg(rest, 0, "proc.socket-refcount <socket_path>")?;
            println!("{}", "=== Socket Reference Count Analysis ===".cyan());
            println!("{}", "\n1. Socket info from /proc/net/unix:".cyan());
            run_ssh_and_print(ssh, state, &format!("grep \"{}\" /proc/net/unix", sock)).await?;
            println!("{}", "\n2. Processes using this socket:".cyan());
            let c = format!(
                "for pid in /proc/[0-9]*; do for fd in $pid/fd/*; do if readlink $fd 2>/dev/null | grep -q \"{}\"; then echo \"  PID: $(basename $pid), FD: $(basename $fd), CMD: $(cat $pid/cmdline 2>/dev/null | tr '\\0' ' ')\"; fi; done; done",
                sock
            );
            run_ssh_and_print(ssh, state, &c).await?;
        }
        "proc.inspect-process" | "pinspect" => {
            let pid = require_arg(rest, 0, "proc.inspect-process <pid>")?;
            println!("{}", "=== Process Socket Inspection ===".cyan());
            println!("{}", "\n1. Command Line:".cyan());
            run_ssh_and_print(ssh, state, &format!("cat /proc/{}/cmdline 2>/dev/null | tr '\\0' ' ' && echo || echo 'Process not found'", pid)).await?;
            println!("{}", "\n2. All File Descriptors:".cyan());
            run_ssh_and_print(ssh, state, &format!("ls -l /proc/{}/fd/ 2>/dev/null || echo 'Cannot access file descriptors'", pid)).await?;
            println!("{}", "\n3. Socket File Descriptors:".cyan());
            run_ssh_and_print(ssh, state, &format!("ls -l /proc/{}/fd/ 2>/dev/null | grep socket || echo 'No sockets found'", pid)).await?;
            println!("{}", "\n4. Network Connections:".cyan());
            run_ssh_and_print(ssh, state, &format!("ss -anp 2>/dev/null | grep 'pid={}' || echo 'ss not available or no connections'", pid)).await?;
        }
        "proc.help" | "phelp" => print_proc_help(),

        // ── Local System & Certificate Commands ─────────────────────────────
        "sys.ls" => {
            let parsed = parse_opts(rest, &["--dir", "-d"], &[]);
            let dir = parsed.get("--dir").or(parsed.pos(0)).unwrap_or("./");
            run_local(&format!("ls {}", dir)).await?;
        }
        "sys.cat" => {
            let parsed = parse_opts(rest, &["-f"], &[]);
            let f = parsed.get("-f").or(parsed.pos(0)).unwrap_or("./");
            run_local(&format!("cat {}", f)).await?;
        }
        "sys.pwd" => run_local("pwd").await?,
        "sys.ping" => {
            let m = require_arg(rest, 0, "sys.ping <host>")?;
            run_local(&format!("ping -c 3 {}", m)).await?;
        }
        "sys.wget" => {
            let url = require_arg(rest, 0, "sys.wget <url>")?;
            run_local(&format!("wget {}", url)).await?;
        }
        "sys.vi" | "sc.vi" => {
            let parsed = parse_opts(rest, &["--file", "-f"], &[]);
            let f = parsed.get("--file").or(parsed.pos(0)).unwrap_or("");
            let mut c = tokio::process::Command::new("vi");
            if !f.is_empty() {
                c.arg(f);
            }
            c.stdin(std::process::Stdio::inherit())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::inherit())
                .status()
                .await?;
        }
        "sys.cmd" | "sc" => {
            if rest.is_empty() {
                return Err(BmcError::InvalidArgs("Usage: sys.cmd <command...>".to_string()));
            }
            run_local(&rest.join(" ")).await?;
        }
        "sys.cert-details" => {
            let parsed = parse_opts(rest, &["--cert", "-c", "--format", "-f"], &[]);
            let cert = parsed.get("--cert").or(parsed.pos(0)).ok_or_else(|| BmcError::InvalidArgs("Missing --cert".to_string()))?;
            let fmt = parsed.get("--format").unwrap_or("PEM");
            run_local(&format!("openssl x509 -in '{}' -inform {} -text -noout 2>/dev/null || openssl x509 -in '{}' -text -noout", cert, fmt, cert)).await?;
        }
        "sys.cert-subject" => run_cert_flag(rest, "-subject -noout").await?,
        "sys.cert-issuer" => run_cert_flag(rest, "-issuer -noout").await?,
        "sys.cert-dates" => run_cert_flag(rest, "-dates -noout").await?,
        "sys.cert-startdate" => run_cert_flag(rest, "-startdate -noout").await?,
        "sys.cert-enddate" => run_cert_flag(rest, "-enddate -noout").await?,
        "sys.cert-fingerprint" => run_cert_flag(rest, "-fingerprint -sha256 -noout").await?,
        "sys.cert-serial" => run_cert_flag(rest, "-serial -noout").await?,
        "sys.cert-pubkey" => run_cert_flag(rest, "-pubkey -noout").await?,
        "sys.cert-modulus" => run_cert_flag(rest, "-modulus -noout").await?,
        "sys.cert-email" => run_cert_flag(rest, "-email -noout").await?,
        "sys.cert-purpose" => run_cert_flag(rest, "-purpose -noout").await?,
        "sys.cert-pem" => run_cert_flag(rest, "-outform PEM").await?,
        "sys.cert-checkend" => {
            let parsed = parse_opts(rest, &["--cert", "-c", "--seconds", "-s"], &[]);
            let cert = parsed.get("--cert").or(parsed.pos(0)).ok_or_else(|| BmcError::InvalidArgs("Missing --cert".to_string()))?;
            let secs = parsed.get("--seconds").or(parsed.pos(1)).unwrap_or("0");
            run_local(&format!("openssl x509 -in '{}' -checkend {} -noout", cert, secs)).await?;
        }
        "sys.cert-summary" => {
            let parsed = parse_opts(rest, &["--cert", "-c"], &[]);
            let cert = parsed.get("--cert").or(parsed.pos(0)).ok_or_else(|| BmcError::InvalidArgs("Missing --cert".to_string()))?;
            println!("=== Certificate Summary ===\n");
            run_local(&format!("openssl x509 -in '{}' -subject -issuer -dates -serial -fingerprint -sha256 -noout", cert)).await?;
        }
        "sys.cert-create" => {
            let parsed = parse_opts(rest, &["--out", "-o", "--days", "-d", "--subject", "-s", "--format", "-f", "--keysize", "-k"], &[]);
            let out_base = parsed.get("--out").ok_or_else(|| BmcError::InvalidArgs("Missing --out".to_string()))?;
            let days = parsed.get("--days").unwrap_or("365");
            let subj = parsed.get("--subject").ok_or_else(|| BmcError::InvalidArgs("Missing --subject".to_string()))?;
            let subj = if subj.starts_with('/') { subj.to_string() } else { format!("/{}", subj) };
            let keysize = parsed.get("--keysize").unwrap_or("2048");
            run_local(&format!("openssl genrsa -out '{}.key' {} && openssl req -new -x509 -key '{}.key' -out '{}.crt' -days {} -subj '{}'", out_base, keysize, out_base, out_base, days, subj)).await?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

async fn cmd_service_list(state: &SharedState, ssh: &SshManager, display: bool) -> Result<()> {
    let out1 = ssh.exec_command("systemctl list-units --type=service").await?.stdout;
    let mut names = extract_service_names(&out1);
    for dir in ["/etc/systemd/system", "/usr/lib/systemd/system"] {
        if let Ok(ls) = ssh.exec_command(&format!("ls -alhS {}", dir)).await {
            for f in parse_ls_filenames(&ls.stdout) {
                if !names.contains(&f) {
                    names.push(f);
                }
            }
        }
    }
    state.write().await.sys.service_names = names;
    if display {
        println!("{}", out1);
    }
    Ok(())
}

async fn cmd_service(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(rest, &["--service", "-s"], &[]);
    let filter = parsed.get("--service").or(parsed.pos(0)).unwrap_or("").to_lowercase();
    if state.read().await.sys.service_names.is_empty() {
        cmd_service_list(state, ssh, false).await?;
    }
    let matches: Vec<String> = state
        .read()
        .await
        .sys
        .service_names
        .iter()
        .filter(|n| filter.is_empty() || n.to_lowercase().contains(&filter))
        .cloned()
        .collect();
    if matches.is_empty() {
        println!("No matching services found.");
        return Ok(());
    }
    state.write().await.sys.current_service = Some(matches[0].clone());
    if matches.len() == 1 {
        run_ssh_and_print(ssh, state, &format!("systemctl status {}", matches[0])).await?;
    } else {
        let mut rows = Vec::with_capacity(matches.len());
        for chunk in matches.chunks(50) {
            let quoted: Vec<String> = chunk.iter().map(|m| shell_quote(m)).collect();
            let cmd = format!(
                "systemctl show --property=LoadState,ActiveState,SubState {}",
                quoted.join(" ")
            );
            let out = ssh.exec_command(&cmd).await.map(|o| o.stdout).unwrap_or_default();
            let statuses = parse_service_statuses(&out);
            for (i, name) in chunk.iter().enumerate() {
                let (load, active, sub) = statuses.get(i).cloned().unwrap_or_else(|| {
                    ("unknown".to_string(), "unknown".to_string(), "unknown".to_string())
                });
                rows.push((name.clone(), load, active, sub));
            }
        }
        println!("{}", format_service_table(&rows));
        println!("Total matching: {}", matches.len());
    }
    Ok(())
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Parses `systemctl show --property=LoadState,ActiveState,SubState a b ...` output: one block of
/// `Key=Value` lines per unit, in the order the units were given, as (load, active, sub).
fn parse_service_statuses(out: &str) -> Vec<(String, String, String)> {
    out.replace("\r\n", "\n")
        .split("\n\n")
        .filter(|b| !b.trim().is_empty())
        .map(|block| {
            let get = |key: &str| {
                block
                    .lines()
                    .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
                    .map(|v| v.trim().to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            };
            (get("LoadState"), get("ActiveState"), get("SubState"))
        })
        .collect()
}

fn format_service_table(rows: &[(String, String, String, String)]) -> String {
    let name_w = rows.iter().map(|r| r.0.len()).max().unwrap_or(0).max(30);
    let (load_w, active_w, sub_w) = (10, 10, 12);
    let mut out = format!(
        "{:<name_w$}  {:<load_w$}  {:<active_w$}  {:<sub_w$}\n",
        "SERVICE", "LOAD", "ACTIVE", "SUB"
    );
    out.push_str(&"-".repeat(name_w + load_w + active_w + sub_w + 6));
    for (name, load, active, sub) in rows {
        out.push_str(&format!(
            "\n{name:<name_w$}  {load:<load_w$}  {active:<active_w$}  {sub:<sub_w$}"
        ));
    }
    out
}

async fn resolve_service(state: &SharedState, arg: Option<&str>) -> Result<String> {
    if let Some(s) = arg.filter(|s| !s.is_empty()) {
        state.write().await.sys.current_service = Some(s.to_string());
        return Ok(s.to_string());
    }
    state
        .read()
        .await
        .sys
        .current_service
        .clone()
        .ok_or_else(|| BmcError::InvalidArgs("No service specified and no current service set".to_string()))
}

async fn run_svc_cmd(rest: &[String], state: &SharedState, ssh: &SshManager, prefix: &str) -> Result<()> {
    let parsed = parse_opts(rest, &["--ser", "-s"], &[]);
    let svc = resolve_service(state, parsed.get("--ser").or(parsed.pos(0))).await?;
    let cmd = format!("{} {}", prefix, svc);
    if prefix.starts_with("journalctl") {
        run_privileged(ssh, state, &cmd).await
    } else {
        run_ssh_and_print(ssh, state, &cmd).await
    }
}

/// Runs a command that needs root (the system journal, the kernel log): through `sudo -i` unless
/// the shell is already logged in as root.
pub(crate) async fn run_privileged(ssh: &SshManager, state: &SharedState, cmd: &str) -> Result<()> {
    let cmd = privileged(state, cmd).await;
    run_ssh_and_print(ssh, state, &cmd).await
}

async fn privileged(state: &SharedState, cmd: &str) -> String {
    if state.read().await.username == "root" {
        cmd.to_string()
    } else {
        with_sudo(cmd)
    }
}

/// `sudo -i <cmd>`; commands with pipes, redirects or chains run as `sudo -i sh -c '<cmd>'` so
/// that the whole line is privileged.
fn with_sudo(cmd: &str) -> String {
    let cmd = cmd.trim();
    if cmd.starts_with("sudo") {
        cmd.to_string()
    } else if cmd.contains(['|', '&', ';', '>', '<']) {
        format!("sudo -i sh -c '{}'", cmd.replace('\'', "'\\''"))
    } else {
        format!("sudo -i {}", cmd)
    }
}

async fn cmd_service_graph(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(rest, &["--ser", "-s", "--depth", "-d"], &["--reverse", "-r", "--nocache"]);
    let svc = resolve_service(state, parsed.get("--ser").or(parsed.pos(0))).await?;
    let depth: usize = parsed.get("--depth").unwrap_or("2").parse().unwrap_or(2);
    let reverse = parsed.flag("--reverse");
    let no_cache = parsed.flag("--nocache");
    let key = format!("{}:{}:{}", svc, depth, reverse);

    let cached = if !no_cache {
        state.read().await.sys.service_graph_cache.get(&key).cloned()
    } else {
        None
    };

    let graph = if let Some(g) = cached {
        println!("{}", "Using cached data...".cyan());
        g
    } else {
        let mut g: HashMap<String, Vec<String>> = HashMap::new();
        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(String, usize)> = VecDeque::from([(svc.clone(), 0)]);
        while let Some((cur, d)) = queue.pop_front() {
            if d >= depth || !visited.insert(cur.clone()) {
                continue;
            }
            let flag = if reverse { "--reverse " } else { "" };
            let out = ssh
                .exec_command(&format!("systemctl list-dependencies {}{} --plain --no-pager", flag, cur))
                .await?
                .stdout;
            let deps: Vec<String> = out
                .lines()
                .skip(1)
                .map(|l| l.trim().trim_start_matches('●').trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            for dep in &deps {
                queue.push_back((dep.clone(), d + 1));
            }
            g.insert(cur, deps);
        }
        state.write().await.sys.service_graph_cache.insert(key, g.clone());
        g
    };

    println!("\n{} ({}):", svc.yellow(), if reverse { "reverse" } else { "forward" });
    if let Some(deps) = graph.get(&svc) {
        for d in deps {
            println!("  ├─ {}", d);
        }
    }
    Ok(())
}

async fn cmd_journal_start(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    stop_journal_monitor(state).await;
    if state.read().await.sys.service_names.is_empty() && !rest.is_empty() {
        let _ = cmd_service_list(state, ssh, false).await;
    }
    let mut cmd = "journalctl -f".to_string();
    if !rest.is_empty() && rest[0] != "*" {
        let names = state.read().await.sys.service_names.clone();
        for f in rest {
            for svc in names.iter().filter(|s| s.contains(f.as_str())) {
                cmd.push_str(&format!(" -u {}", svc));
            }
        }
    }
    let lines_buf = {
        let s = state.read().await;
        if let Ok(mut g) = s.sys.journal_lines.lock() {
            g.clear();
        }
        Arc::clone(&s.sys.journal_lines)
    };
    let cmd = privileged(state, &cmd).await;
    let cancel = Arc::new(Notify::new());
    let cancel_bg = Arc::clone(&cancel);
    let ssh_bg = ssh.clone();
    let task = tokio::spawn(async move {
        let _ = ssh_bg
            .stream_command(&cmd, cancel_bg, |line| {
                // The journal viewer shows the lines when a client is connected.
                if crate::sse_server::client_count() == 0 {
                    println!("{}", line);
                }
                crate::sse_server::broadcast_line(line);
                if let Ok(mut g) = lines_buf.lock() {
                    if g.len() >= JOURNAL_MAX_LINES {
                        g.pop_front();
                    }
                    g.push_back(line.to_string());
                }
            })
            .await;
    });
    state.write().await.sys.journal_monitor = Some(BusMonitor { cancel, task });
    Ok(())
}

async fn stop_journal_monitor(state: &SharedState) {
    if let Some(mon) = state.write().await.sys.journal_monitor.take() {
        mon.cancel.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), mon.task).await;
        println!("JournalCtl stopped.");
    }
}

async fn cmd_journal_search(rest: &[String], state: &SharedState, ssh: &SshManager, n: usize) -> Result<()> {
    stop_journal_monitor(state).await;
    let cmd = if rest.is_empty() || rest[0] == "*" {
        format!("journalctl | tail -n {}", n)
    } else {
        format!("journalctl | grep -E '{}' | tail -n {}", rest.join("|"), n)
    };
    run_privileged(ssh, state, &cmd).await
}

async fn start_kernel_monitor(cmd: &str, label: &str, state: &SharedState, ssh: &SshManager) -> Result<()> {
    stop_kernel_monitor(state).await;
    let cancel = Arc::new(Notify::new());
    let cancel_bg = Arc::clone(&cancel);
    let ssh_bg = ssh.clone();
    let cmd_owned = privileged(state, cmd).await;
    let task = tokio::spawn(async move {
        let _ = ssh_bg
            .stream_command(&cmd_owned, cancel_bg, |line| println!("{}", line))
            .await;
    });
    state.write().await.sys.kernel_monitor = Some(BusMonitor { cancel, task });
    println!("{} monitoring started. Use 'kernel.stop' to stop.", label);
    Ok(())
}

async fn stop_kernel_monitor(state: &SharedState) {
    if let Some(mon) = state.write().await.sys.kernel_monitor.take() {
        mon.cancel.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), mon.task).await;
        println!("Kernel log monitoring stopped.");
    }
}

async fn cmd_kernel_search(rest: &[String], state: &SharedState, ssh: &SshManager, n: usize) -> Result<()> {
    let cmd = if rest.is_empty() || rest[0] == "*" {
        format!("journalctl -k | tail -n {}", n)
    } else {
        format!("journalctl -k | grep -E '{}' | tail -n {}", rest.join("|"), n)
    };
    run_privileged(ssh, state, &cmd).await
}

async fn run_cert_flag(rest: &[String], flags: &str) -> Result<()> {
    let parsed = parse_opts(rest, &["--cert", "-c"], &[]);
    let cert = parsed
        .get("--cert")
        .or(parsed.pos(0))
        .ok_or_else(|| BmcError::InvalidArgs("Missing --cert <file>".to_string()))?;
    run_local(&format!("openssl x509 -in '{}' {}", cert, flags)).await
}

async fn run_local(cmd: &str) -> Result<()> {
    let status = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .await?;
    if !status.success() {
        println!(
            "{}",
            format!("Local command exited with status {:?}", status.code()).yellow()
        );
    }
    Ok(())
}

fn extract_service_names(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let t = l.trim().trim_start_matches('●').trim();
            let first = t.split_whitespace().next()?;
            if first.ends_with(".service") {
                Some(first.to_string())
            } else {
                None
            }
        })
        .collect()
}

fn parse_ls_filenames(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let last = l.split_whitespace().last()?;
            if Path::new(last).extension().and_then(|e| e.to_str()) == Some("service") {
                Some(last.to_string())
            } else {
                None
            }
        })
        .collect()
}

fn parse_n_opt(rest: &[String], default: usize) -> Result<usize> {
    let parsed = parse_opts(rest, &["-n"], &[]);
    parsed
        .get("-n")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|_| BmcError::InvalidArgs("Invalid -n value".to_string()))
        .map(|o| o.unwrap_or(default))
}

fn parse_terms_and_n(rest: &[String], default: usize) -> Result<(Vec<String>, usize)> {
    let parsed = parse_opts(rest, &["-n"], &[]);
    let n = parsed
        .get("-n")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|_| BmcError::InvalidArgs("Invalid -n value".to_string()))?
        .unwrap_or(default);
    Ok((parsed.positional, n))
}

fn require_arg<'a>(args: &'a [String], idx: usize, usage: &str) -> Result<&'a str> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| BmcError::InvalidArgs(format!("Usage: {}", usage)))
}

struct Parsed {
    values: Vec<(String, String)>,
    flags: Vec<String>,
    positional: Vec<String>,
}

impl Parsed {
    fn get(&self, key: &str) -> Option<&str> {
        self.values.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
    fn flag(&self, key: &str) -> bool {
        self.flags.iter().any(|k| k == key)
    }
    fn pos(&self, idx: usize) -> Option<&str> {
        self.positional.get(idx).map(String::as_str)
    }
}

fn parse_opts(args: &[String], val_pairs: &[&str], flag_keys: &[&str]) -> Parsed {
    let mut values = Vec::new();
    let mut flags = Vec::new();
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if flag_keys.contains(&tok) {
            let canon = match tok {
                "-r" => "--reverse",
                _ => tok,
            };
            flags.push(canon.to_string());
            i += 1;
        } else if let Some(canon) = val_pairs.chunks(2).find(|p| p.contains(&tok)).map(|p| p[0]) {
            if i + 1 < args.len() {
                values.push((canon.to_string(), args[i + 1].clone()));
                i += 2;
            } else {
                i += 1;
            }
        } else {
            positional.push(args[i].clone());
            i += 1;
        }
    }
    Parsed {
        values,
        flags,
        positional,
    }
}

fn print_service_help() {
    println!("service.list / service [filter] / service.status / service.start / service.stop / service.restart / service.show / service.log / service.cat / service.enable / service.dependencies / service.graph / service.graph.clear / service.graph.cache");
}

fn print_journal_help() {
    println!("journal.start (js) [filter] / journal.stop / journal.show / journal.clear / journal.search <terms> / journal.searchN <terms> -n <N> / journal.prevboot [offset] [-n N]");
}

fn print_kernel_help() {
    println!("kernel.start / kernel.dmesg / kernel.stop / kernel.search / kernel.searchN / kernel.boot / kernel.bootN / kernel.errors / kernel.errorsN / kernel.warnings / kernel.warningsN / kernel.since / kernel.sinceN / kernel.level / kernel.setLevel / kernel.ring / kernel.ringN / kernel.ringClear");
}

fn print_proc_help() {
    println!("proc.fd (pfd) / proc.fd-sockets (pfds) / proc.unix-sockets (punix) / proc.tcp-sockets (ptcp) / proc.udp-sockets (pudp) / proc.find-socket-users (psu) / proc.find-all-sockets (psall) / proc.find-by-inode (pinode) / proc.status (pstat) / proc.cmdline (pcmd) / proc.environ (penv) / proc.maps (pmaps) / proc.search-unix-socket (psearch) / proc.ss (pss) / proc.ss-unix (pssunix) / proc.socket-refcount (pref) / proc.inspect-process (pinspect)");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privileged_commands_use_sudo() {
        assert_eq!(with_sudo("journalctl -f"), "sudo -i journalctl -f");
        assert_eq!(with_sudo("sudo dmesg"), "sudo dmesg");
        assert_eq!(
            with_sudo("journalctl | grep -E 'a|b' | tail -n 5"),
            "sudo -i sh -c 'journalctl | grep -E '\\''a|b'\\'' | tail -n 5'"
        );
    }

    #[test]
    fn service_status_table() {
        let out = "ActiveState=active\nLoadState=loaded\nSubState=exited\n\nActiveState=inactive\nLoadState=not-found\nSubState=dead\n";
        let st = parse_service_statuses(out);
        assert_eq!(st.len(), 2);
        assert_eq!(st[0], ("loaded".into(), "active".into(), "exited".into()));
        assert_eq!(st[1], ("not-found".into(), "inactive".into(), "dead".into()));

        let rows = vec![("a.service".to_string(), st[0].0.clone(), st[0].1.clone(), st[0].2.clone())];
        let table = format_service_table(&rows);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].starts_with("SERVICE"));
        assert!(lines[0].contains("LOAD") && lines[0].contains("ACTIVE") && lines[0].contains("SUB"));
        assert!(lines[1].chars().all(|c| c == '-'));
        assert!(lines[2].starts_with("a.service") && lines[2].contains("loaded") && lines[2].contains("exited"));
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
    }
}

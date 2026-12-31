use std::collections::{BTreeSet, HashMap, HashSet};

use colored::Colorize;

use crate::cli::run_ssh_and_print;
use crate::error::{BmcError, Result};
use crate::ssh::SshManager;
use crate::state::SharedState;

pub const DT_SYSCTL_COMMANDS: &[&str] = &[
    // Device Tree (11)
    "dt.list",
    "dt.node",
    "dt.show",
    "dt.search",
    "dt.compatible",
    "dt.tree",
    "dt.prop",
    "dt.grep",
    "dt.detail",
    "dt.compare",
    "dt.cache.clear",
    // SysCtl (53)
    "sysctl.rp-filter",
    "sysctl.rp-filter-interface",
    "sysctl.ip-forward",
    "sysctl.ipv6-forward",
    "sysctl.tcp-keepalive-time",
    "sysctl.tcp-keepalive-interval",
    "sysctl.tcp-keepalive-probes",
    "sysctl.tcp-syn-retries",
    "sysctl.tcp-synack-retries",
    "sysctl.tcp-timestamps",
    "sysctl.tcp-window-scaling",
    "sysctl.tcp-sack",
    "sysctl.tcp-fin-timeout",
    "sysctl.tcp-max-syn-backlog",
    "sysctl.tcp-syncookies",
    "sysctl.tcp-rmem",
    "sysctl.tcp-wmem",
    "sysctl.core-rmem-default",
    "sysctl.core-rmem-max",
    "sysctl.core-wmem-default",
    "sysctl.core-wmem-max",
    "sysctl.core-netdev-max-backlog",
    "sysctl.icmp-echo-ignore",
    "sysctl.icmp-echo-ignore-broadcasts",
    "sysctl.accept-redirects",
    "sysctl.send-redirects",
    "sysctl.accept-source-route",
    "sysctl.ipv6-disable",
    "sysctl.arp-gc-thresh",
    "sysctl.swappiness",
    "sysctl.file-max",
    "sysctl.panic",
    "sysctl.pid-max",
    "sysctl.ip-local-port-range",
    "sysctl.tcp-congestion-control",
    "sysctl.show-all",
    "sysctl.show",
    "sysctl.set",
    "sysctl.load",
    "sysctl.show-network",
    "sysctl.show-tcp",
    "sysctl.show-ipv4",
    "sysctl.show-ipv6",
    "sysctl.show-vm",
    "sysctl.show-kernel",
    "sysctl.list-sockets",
    "sysctl.list-sockets-filter",
    "sysctl.socket-status",
    "sysctl.socket-cat",
    "sysctl.socket-show",
    "sysctl.daemon-reload",
    "sysctl.custom",
    "sysctl.help",
];

pub async fn dispatch(
    cmd: &str,
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
) -> Result<bool> {
    match cmd {
        // ── Device Tree ─────────────────────────────────────────────────────
        "dt.list" => cmd_dt_list(rest, state, ssh).await?,
        "dt.node" => cmd_dt_node(rest, state, ssh).await?,
        "dt.show" => cmd_dt_show(rest, state, ssh).await?,
        "dt.search" => cmd_dt_search(rest, state, ssh).await?,
        "dt.compatible" => cmd_dt_compatible(rest, state, ssh).await?,
        "dt.tree" => cmd_dt_tree(rest, state, ssh).await?,
        "dt.prop" => cmd_dt_prop(rest, state, ssh).await?,
        "dt.grep" => cmd_dt_grep(rest, state, ssh).await?,
        "dt.detail" => cmd_dt_detail(rest, state, ssh).await?,
        "dt.compare" => cmd_dt_compare(rest, state, ssh).await?,
        "dt.cache.clear" => {
            let mut s = state.write().await;
            let count = s.sys.dt_nodes.len();
            s.sys.dt_nodes.clear();
            s.sys.dt_current_node = None;
            println!("{}", format!("Cache cleared. Removed {} cached node(s).", count).green());
        }

        // ── SysCtl ──────────────────────────────────────────────────────────
        "sysctl.rp-filter" => {
            let p = parse_opts(rest, &["--value", "-v"]);
            let val = p.get("--value").or(p.pos(0)).ok_or_else(|| {
                BmcError::InvalidArgs("Usage: sysctl.rp-filter --value <0|1|2>".into())
            })?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.conf.all.rp_filter={}", val),
            )
            .await?;
        }
        "sysctl.rp-filter-interface" => {
            let p = parse_opts(rest, &["--interface", "-i", "--value", "-v"]);
            let iface = p.get("--interface").or(p.pos(0)).ok_or_else(|| {
                BmcError::InvalidArgs(
                    "Usage: sysctl.rp-filter-interface --interface <name> --value <0|1|2>".into(),
                )
            })?;
            let val = p.get("--value").or(p.pos(1)).ok_or_else(|| {
                BmcError::InvalidArgs(
                    "Usage: sysctl.rp-filter-interface --interface <name> --value <0|1|2>".into(),
                )
            })?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.conf.{}.rp_filter={}", iface, val),
            )
            .await?;
        }
        "sysctl.ip-forward" => {
            let v = bool_opt(rest, &["--enable", "-e"], true)?;
            run_ssh_and_print(ssh, state, &format!("sysctl -w net.ipv4.ip_forward={}", v)).await?;
        }
        "sysctl.ipv6-forward" => {
            let v = bool_opt(rest, &["--enable", "-e"], true)?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv6.conf.all.forwarding={}", v),
            )
            .await?;
        }
        "sysctl.tcp-keepalive-time" => {
            let v = str_opt(rest, &["--seconds", "-s"], "7200");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_keepalive_time={}", v),
            )
            .await?;
        }
        "sysctl.tcp-keepalive-interval" => {
            let v = str_opt(rest, &["--seconds", "-s"], "75");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_keepalive_intvl={}", v),
            )
            .await?;
        }
        "sysctl.tcp-keepalive-probes" => {
            let v = str_opt(rest, &["--count", "-c"], "9");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_keepalive_probes={}", v),
            )
            .await?;
        }
        "sysctl.tcp-syn-retries" => {
            let v = str_opt(rest, &["--count", "-c"], "5");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_syn_retries={}", v),
            )
            .await?;
        }
        "sysctl.tcp-synack-retries" => {
            let v = str_opt(rest, &["--count", "-c"], "5");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_synack_retries={}", v),
            )
            .await?;
        }
        "sysctl.tcp-timestamps" => {
            let v = bool_opt(rest, &["--enable", "-e"], true)?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_timestamps={}", v),
            )
            .await?;
        }
        "sysctl.tcp-window-scaling" => {
            let v = bool_opt(rest, &["--enable", "-e"], true)?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_window_scaling={}", v),
            )
            .await?;
        }
        "sysctl.tcp-sack" => {
            let v = bool_opt(rest, &["--enable", "-e"], true)?;
            run_ssh_and_print(ssh, state, &format!("sysctl -w net.ipv4.tcp_sack={}", v)).await?;
        }
        "sysctl.tcp-fin-timeout" => {
            let v = str_opt(rest, &["--seconds", "-s"], "60");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_fin_timeout={}", v),
            )
            .await?;
        }
        "sysctl.tcp-max-syn-backlog" => {
            let v = str_opt(rest, &["--size", "-s"], "2048");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_max_syn_backlog={}", v),
            )
            .await?;
        }
        "sysctl.tcp-syncookies" => {
            let v = bool_opt(rest, &["--enable", "-e"], true)?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_syncookies={}", v),
            )
            .await?;
        }
        "sysctl.tcp-rmem" => {
            let p = parse_opts(rest, &["--min", "--default", "--max"]);
            let min = p.get("--min").or(p.pos(0)).unwrap_or("4096");
            let def = p.get("--default").or(p.pos(1)).unwrap_or("87380");
            let max = p.get("--max").or(p.pos(2)).unwrap_or("6291456");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_rmem='{} {} {}'", min, def, max),
            )
            .await?;
        }
        "sysctl.tcp-wmem" => {
            let p = parse_opts(rest, &["--min", "--default", "--max"]);
            let min = p.get("--min").or(p.pos(0)).unwrap_or("4096");
            let def = p.get("--default").or(p.pos(1)).unwrap_or("16384");
            let max = p.get("--max").or(p.pos(2)).unwrap_or("4194304");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_wmem='{} {} {}'", min, def, max),
            )
            .await?;
        }
        "sysctl.core-rmem-default" => {
            let v = str_opt(rest, &["--size", "-s"], "212992");
            run_ssh_and_print(ssh, state, &format!("sysctl -w net.core.rmem_default={}", v)).await?;
        }
        "sysctl.core-rmem-max" => {
            let v = str_opt(rest, &["--size", "-s"], "212992");
            run_ssh_and_print(ssh, state, &format!("sysctl -w net.core.rmem_max={}", v)).await?;
        }
        "sysctl.core-wmem-default" => {
            let v = str_opt(rest, &["--size", "-s"], "212992");
            run_ssh_and_print(ssh, state, &format!("sysctl -w net.core.wmem_default={}", v)).await?;
        }
        "sysctl.core-wmem-max" => {
            let v = str_opt(rest, &["--size", "-s"], "212992");
            run_ssh_and_print(ssh, state, &format!("sysctl -w net.core.wmem_max={}", v)).await?;
        }
        "sysctl.core-netdev-max-backlog" => {
            let v = str_opt(rest, &["--size", "-s"], "1000");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.core.netdev_max_backlog={}", v),
            )
            .await?;
        }
        "sysctl.icmp-echo-ignore" => {
            let v = bool_opt(rest, &["--enable", "-e"], false)?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.icmp_echo_ignore_all={}", v),
            )
            .await?;
        }
        "sysctl.icmp-echo-ignore-broadcasts" => {
            let v = bool_opt(rest, &["--enable", "-e"], true)?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.icmp_echo_ignore_broadcasts={}", v),
            )
            .await?;
        }
        "sysctl.accept-redirects" => {
            let v = bool_opt(rest, &["--enable", "-e"], false)?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.conf.all.accept_redirects={}", v),
            )
            .await?;
        }
        "sysctl.send-redirects" => {
            let v = bool_opt(rest, &["--enable", "-e"], false)?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.conf.all.send_redirects={}", v),
            )
            .await?;
        }
        "sysctl.accept-source-route" => {
            let v = bool_opt(rest, &["--enable", "-e"], false)?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.conf.all.accept_source_route={}", v),
            )
            .await?;
        }
        "sysctl.ipv6-disable" => {
            let v = bool_opt(rest, &["--disable", "-d"], false)?;
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv6.conf.all.disable_ipv6={}", v),
            )
            .await?;
        }
        "sysctl.arp-gc-thresh" => {
            let p = parse_opts(rest, &["--thresh1", "--thresh2", "--thresh3"]);
            let t1 = p.get("--thresh1").or(p.pos(0)).unwrap_or("128");
            let t2 = p.get("--thresh2").or(p.pos(1)).unwrap_or("512");
            let t3 = p.get("--thresh3").or(p.pos(2)).unwrap_or("1024");
            run_ssh(
                state,
                ssh,
                &format!(
                    "sysctl -w net.ipv4.neigh.default.gc_thresh1={} && sysctl -w net.ipv4.neigh.default.gc_thresh2={} && sysctl -w net.ipv4.neigh.default.gc_thresh3={}",
                    t1, t2, t3
                ),
            )
            .await?;
        }
        "sysctl.swappiness" => {
            let v = str_opt(rest, &["--value", "-v"], "60");
            run_ssh_and_print(ssh, state, &format!("sysctl -w vm.swappiness={}", v)).await?;
        }
        "sysctl.file-max" => {
            let v = str_opt(rest, &["--size", "-s"], "65536");
            run_ssh_and_print(ssh, state, &format!("sysctl -w fs.file-max={}", v)).await?;
        }
        "sysctl.panic" => {
            let v = str_opt(rest, &["--seconds", "-s"], "0");
            run_ssh_and_print(ssh, state, &format!("sysctl -w kernel.panic={}", v)).await?;
        }
        "sysctl.pid-max" => {
            let v = str_opt(rest, &["--size", "-s"], "32768");
            run_ssh_and_print(ssh, state, &format!("sysctl -w kernel.pid_max={}", v)).await?;
        }
        "sysctl.ip-local-port-range" => {
            let p = parse_opts(rest, &["--min", "--max"]);
            let min = p.get("--min").or(p.pos(0)).unwrap_or("32768");
            let max = p.get("--max").or(p.pos(1)).unwrap_or("60999");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.ip_local_port_range='{} {}'", min, max),
            )
            .await?;
        }
        "sysctl.tcp-congestion-control" => {
            let v = str_opt(rest, &["--algorithm", "-a"], "cubic");
            run_ssh(
                state,
                ssh,
                &format!("sysctl -w net.ipv4.tcp_congestion_control={}", v),
            )
            .await?;
        }
        "sysctl.show-all" => {
            run_ssh_and_print(ssh, state, "sysctl -a").await?;
        }
        "sysctl.show" => {
            let p = parse_opts(rest, &["--parameter", "-p"]);
            let param = p.get("--parameter").or(p.pos(0)).ok_or_else(|| {
                BmcError::InvalidArgs("Usage: sysctl.show --parameter <name>".into())
            })?;
            run_ssh_and_print(ssh, state, &format!("sysctl {}", param)).await?;
        }
        "sysctl.set" => {
            let p = parse_opts(rest, &["--parameter", "-p", "--value", "-v"]);
            let param = p.get("--parameter").or(p.pos(0)).ok_or_else(|| {
                BmcError::InvalidArgs("Usage: sysctl.set --parameter <name> --value <val>".into())
            })?;
            let val = p.get("--value").or(p.pos(1)).ok_or_else(|| {
                BmcError::InvalidArgs("Usage: sysctl.set --parameter <name> --value <val>".into())
            })?;
            run_ssh_and_print(ssh, state, &format!("sysctl -w {}={}", param, val)).await?;
        }
        "sysctl.load" => {
            let file = str_opt(rest, &["--file", "-f"], "/etc/sysctl.conf");
            run_ssh_and_print(ssh, state, &format!("sysctl -p {}", file)).await?;
        }
        "sysctl.show-network" => {
            run_ssh_and_print(ssh, state, "sysctl -a | grep net").await?;
        }
        "sysctl.show-tcp" => {
            run_ssh_and_print(ssh, state, "sysctl -a | grep tcp").await?;
        }
        "sysctl.show-ipv4" => {
            run_ssh_and_print(ssh, state, "sysctl -a | grep ipv4").await?;
        }
        "sysctl.show-ipv6" => {
            run_ssh_and_print(ssh, state, "sysctl -a | grep ipv6").await?;
        }
        "sysctl.show-vm" => {
            run_ssh_and_print(ssh, state, "sysctl -a | grep vm").await?;
        }
        "sysctl.show-kernel" => {
            run_ssh_and_print(ssh, state, "sysctl -a | grep kernel").await?;
        }
        "sysctl.list-sockets" => {
            run_ssh_and_print(ssh, state, "systemctl list-sockets").await?;
        }
        "sysctl.list-sockets-filter" => {
            let p = parse_opts(rest, &["--pattern", "-p"]);
            let pat = p.get("--pattern").or(p.pos(0)).ok_or_else(|| {
                BmcError::InvalidArgs("Usage: sysctl.list-sockets-filter --pattern <pat>".into())
            })?;
            run_ssh_and_print(ssh, state, &format!("systemctl list-sockets | grep {}", pat)).await?;
        }
        "sysctl.socket-status" => {
            let p = parse_opts(rest, &["--name", "-n"]);
            let name = p.get("--name").or(p.pos(0)).ok_or_else(|| {
                BmcError::InvalidArgs("Usage: sysctl.socket-status --name <unit>".into())
            })?;
            run_ssh_and_print(ssh, state, &format!("systemctl status {}", name)).await?;
        }
        "sysctl.socket-cat" => {
            let p = parse_opts(rest, &["--name", "-n"]);
            let name = p.get("--name").or(p.pos(0)).ok_or_else(|| {
                BmcError::InvalidArgs("Usage: sysctl.socket-cat --name <unit>".into())
            })?;
            run_ssh_and_print(ssh, state, &format!("systemctl cat {}", name)).await?;
        }
        "sysctl.socket-show" => {
            let p = parse_opts(rest, &["--name", "-n"]);
            let name = p.get("--name").or(p.pos(0)).ok_or_else(|| {
                BmcError::InvalidArgs("Usage: sysctl.socket-show --name <unit>".into())
            })?;
            run_ssh_and_print(ssh, state, &format!("systemctl show {}", name)).await?;
        }
        "sysctl.daemon-reload" => {
            run_ssh_and_print(ssh, state, "systemctl daemon-reload").await?;
        }
        "sysctl.custom" => {
            if rest.is_empty() {
                return Err(BmcError::InvalidArgs(
                    "Usage: sysctl.custom <command...>".into(),
                ));
            }
            let command = rest.join(" ");
            run_ssh_and_print(ssh, state, &command).await?;
        }
        "sysctl.help" => {
            print_sysctl_help();
        }
        _ => return Ok(false),
    }
    Ok(true)
}

// ── Device Tree Helpers ─────────────────────────────────────────────────────
async fn run_ssh(state: &SharedState, ssh: &SshManager, cmd: &str) -> Result<()> {
    run_ssh_and_print(ssh, state, cmd).await
}

async fn ssh_stdout(ssh: &SshManager, cmd: &str) -> Result<String> {
    Ok(ssh.exec_command(cmd).await?.stdout)
}

trait SshExecExt {
    fn exec(&self, cmd: &str) -> impl std::future::Future<Output = Result<String>> + Send;
}

impl SshExecExt for SshManager {
    async fn exec(&self, cmd: &str) -> Result<String> {
        Ok(self.exec_command(cmd).await?.stdout)
    }
}



async fn cmd_dt_list(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let p = parse_opts(
        rest,
        &["--path", "-p", "--depth", "-d", "--limit", "-l", "--type", "-t"],
    );
    let path = p.get("--path").unwrap_or("/proc/device-tree/");
    let depth: i32 = p
        .get("--depth")
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let limit: i32 = p
        .get("--limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let type_filter = p.get("--type").unwrap_or("");

    let command = match (depth <= 0, limit <= 0) {
        (true, true) => format!("find {} -type d 2>/dev/null", path),
        (true, false) => format!("find {} -type d 2>/dev/null | head -n {}", path, limit),
        (false, true) => format!("find {} -maxdepth {} -type d 2>/dev/null", path, depth),
        (false, false) => format!(
            "find {} -maxdepth {} -type d 2>/dev/null | head -n {}",
            path, depth, limit
        ),
    };

    let output = ssh_stdout(ssh,&command).await?;
    let extracted = extract_node_paths(&output, path);
    state.write().await.sys.dt_nodes = extracted;

    display_device_tree(&output, path, type_filter);
    Ok(())
}

async fn resolve_dt_node(
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
) -> Result<String> {
    if state.read().await.sys.dt_nodes.is_empty() {
        let output = ssh
            .exec("find /proc/device-tree/ -maxdepth 3 -type d 2>/dev/null | head -n 100")
            .await
            .unwrap_or_default();
        let extracted = extract_node_paths(&output, "/proc/device-tree/");
        state.write().await.sys.dt_nodes = extracted;
    }

    let p = parse_opts(rest, &["--node", "-n"]);
    let node = p
        .get("--node")
        .or(p.pos(0))
        .map(str::to_string)
        .or_else(|| {
            // Checked below under lock
            None
        });

    let resolved = match node {
        Some(n) if !n.is_empty() => n,
        _ => state
            .read()
            .await
            .sys
            .dt_current_node
            .clone()
            .ok_or_else(|| BmcError::InvalidArgs("Please specify a device tree node path".into()))?,
    };

    state.write().await.sys.dt_current_node = Some(resolved.clone());
    Ok(resolved)
}

fn dt_full_path(node: &str) -> String {
    if node.starts_with("/proc/device-tree") {
        node.to_string()
    } else {
        format!("/proc/device-tree/{}", node.trim_start_matches('/'))
    }
}

async fn cmd_dt_node(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let node = resolve_dt_node(rest, state, ssh).await?;
    let full_path = dt_full_path(&node);

    let ls_out = ssh
        .exec(&format!("ls -la {} 2>/dev/null", full_path))
        .await?;
    println!(
        "\n{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{} {}", "  Device Tree Node:".cyan(), node.yellow());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    if ls_out.trim().is_empty() || ls_out.contains("No such file") {
        println!("{}", format!("Node not found: {}", full_path).red());
        return Ok(());
    }
    println!("{}", ls_out);

    let props_out = ssh
        .exec(&format!("find {} -maxdepth 1 -type f 2>/dev/null", full_path))
        .await?;
    if !props_out.trim().is_empty() {
        println!("\n{}", "Properties:".yellow());
        println!("{}", "-".repeat(80));
        for prop_file in props_out.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let prop_name = prop_file.rsplit('/').next().unwrap_or(prop_file);
            if let Ok(val) = ssh
                .exec(&format!(
                    "cat {} 2>/dev/null | tr '\\0' ' ' | dd bs=1 count=200 2>/dev/null",
                    prop_file
                ))
                .await
            {
                let mut v = val.trim().to_string();
                if !v.is_empty() {
                    if v.len() > 60 {
                        v.truncate(57);
                        v.push_str("...");
                    }
                    println!("  {:<30}: {}", prop_name, v);
                }
            }
        }
    }
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    Ok(())
}

async fn cmd_dt_show(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let p = parse_opts(rest, &["--node", "-n", "--property", "-p"]);
    let node = if let Some(n) = p.get("--node").or(p.pos(0)) {
        state.write().await.sys.dt_current_node = Some(n.to_string());
        n.to_string()
    } else {
        state
            .read()
            .await
            .sys
            .dt_current_node
            .clone()
            .ok_or_else(|| BmcError::InvalidArgs("Please specify a device tree node path".into()))?
    };
    let full_path = dt_full_path(&node);
    if let Some(prop) = p.get("--property") {
        run_ssh(
            state,
            ssh,
            &format!("cat {}/{} 2>/dev/null | hexdump -C | head -n 50", full_path, prop),
        )
        .await
    } else {
        run_ssh(
            state,
            ssh,
            &format!(
                "find {} -type f -exec sh -c 'echo \"File: {{}}\"; cat {{}} | tr \"\\0\" \" \" | dd bs=1 count=100 2>/dev/null; echo' \\; 2>/dev/null | head -n 100",
                full_path
            ),
        )
        .await
    }
}

async fn cmd_dt_search(rest: &[String], _state: &SharedState, ssh: &SshManager) -> Result<()> {
    let p = parse_opts(rest, &["--pattern", "-p", "--path"]);
    let pattern = p
        .get("--pattern")
        .or(p.pos(0))
        .ok_or_else(|| BmcError::InvalidArgs("Usage: dt.search --pattern <pattern>".into()))?;
    let base_path = p.get("--path").unwrap_or("/proc/device-tree/");

    let out = ssh
        .exec(&format!(
            "find {} -type d -iname '*{}*' 2>/dev/null | head -n 50",
            base_path, pattern
        ))
        .await?;
    if out.trim().is_empty() {
        println!("No matching nodes found for pattern: {}", pattern);
        return Ok(());
    }
    println!(
        "\n{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{} {}", "  Search Results for:".cyan(), pattern.yellow());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    let mut count = 0usize;
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let rel = line.replace(base_path, "");
        let rel = rel.trim_start_matches('/');
        println!("  {} {}", "→".green(), rel);
        count += 1;
    }
    println!(
        "\n{}",
        format!("Found {} matching node(s)", count).yellow()
    );
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    Ok(())
}

async fn cmd_dt_compatible(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let node = resolve_dt_node(rest, state, ssh).await?;
    let full_path = dt_full_path(&node);
    run_ssh(
        state,
        ssh,
        &format!("cat {}/compatible 2>/dev/null | tr '\\0' '\\n'", full_path),
    )
    .await
}

async fn cmd_dt_tree(rest: &[String], _state: &SharedState, ssh: &SshManager) -> Result<()> {
    let p = parse_opts(rest, &["--path", "-p", "--depth", "-d"]);
    let path = p.get("--path").unwrap_or("/proc/device-tree/");
    let depth: i32 = p
        .get("--depth")
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let cmd = if depth <= 0 {
        format!("find {} -type d 2>/dev/null", path)
    } else {
        format!("find {} -maxdepth {} -type d 2>/dev/null", path, depth)
    };
    let out = ssh_stdout(ssh,&cmd).await?;
    if out.trim().is_empty() {
        println!("No device tree structure found");
        return Ok(());
    }
    display_device_tree(&out, path, "");
    Ok(())
}

async fn cmd_dt_prop(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let p = parse_opts(rest, &["--node", "-n", "--property", "-p", "--format", "-f"]);
    let node = if let Some(n) = p.get("--node") {
        state.write().await.sys.dt_current_node = Some(n.to_string());
        n.to_string()
    } else {
        state
            .read()
            .await
            .sys
            .dt_current_node
            .clone()
            .ok_or_else(|| BmcError::InvalidArgs("Usage: dt.prop --node <node> --property <prop>".into()))?
    };
    let property = p
        .get("--property")
        .or(p.pos(0))
        .ok_or_else(|| BmcError::InvalidArgs("Usage: dt.prop --node <node> --property <prop>".into()))?;
    let format = p.get("--format").unwrap_or("hex");
    let prop_path = format!("{}/{}", dt_full_path(&node), property);

    let cmd = match format.to_lowercase().as_str() {
        "string" => format!("cat {} 2>/dev/null | tr '\\0' '\\n'", prop_path),
        "raw" => format!("cat {} 2>/dev/null", prop_path),
        _ => format!("hexdump -C {} 2>/dev/null", prop_path),
    };
    let out = ssh_stdout(ssh,&cmd).await?;
    if out.trim().is_empty() {
        println!("{}", format!("Property not found: {}", property).red());
        return Ok(());
    }
    println!(
        "\n{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{} {}", "  Property:".cyan(), property.yellow());
    println!("{} {}", "  Node:".cyan(), node.yellow());
    println!("{} {}", "  Format:".cyan(), format.yellow());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{}", out);
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    Ok(())
}

async fn cmd_dt_grep(rest: &[String], _state: &SharedState, ssh: &SshManager) -> Result<()> {
    let p = parse_opts(rest, &["--pattern", "-p", "--property", "--path"]);
    let pattern = p
        .get("--pattern")
        .or(p.pos(0))
        .ok_or_else(|| BmcError::InvalidArgs("Usage: dt.grep --pattern <pat> [--property <prop>]".into()))?;
    let property = p.get("--property").unwrap_or("");
    let base_path = p.get("--path").unwrap_or("/proc/device-tree/");

    let cmd = if !property.is_empty() {
        format!(
            "find {} -type f -name '{}' -exec sh -c 'echo \"Node: $(dirname {{}})\"; cat {{}} | tr \"\\0\" \" \" | grep -i \"{}\" && echo' \\; 2>/dev/null | head -n 100",
            base_path, property, pattern
        )
    } else {
        format!(
            "find {} -type d -iname '*{}*' 2>/dev/null | head -n 50",
            base_path, pattern
        )
    };
    let out = ssh_stdout(ssh,&cmd).await?;
    if out.trim().is_empty() {
        println!("No matches found for pattern: {}", pattern);
        return Ok(());
    }
    println!(
        "\n{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{} {}", "  Grep Results for:".cyan(), pattern.yellow());
    if !property.is_empty() {
        println!("{} {}", "  Property:".cyan(), property.yellow());
    }
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.starts_with("Node:") {
            println!("\n{}", line.green());
        } else {
            let rel = line.replace(base_path, "");
            println!("  {} {}", "→".yellow(), rel.trim_start_matches('/'));
        }
    }
    println!(
        "\n{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    Ok(())
}

async fn cmd_dt_detail(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let node = resolve_dt_node(rest, state, ssh).await?;
    let full_path = dt_full_path(&node);

    println!(
        "\n{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{} {}", "  Detailed View:".cyan(), node.yellow());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );

    let props_out = ssh
        .exec(&format!("find {} -maxdepth 1 -type f 2>/dev/null", full_path))
        .await?;
    if props_out.trim().is_empty() {
        println!("{}", "Node not found or has no properties".red());
        return Ok(());
    }

    let mut props: Vec<(String, String)> = Vec::new();
    for prop_file in props_out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let prop_name = prop_file.rsplit('/').next().unwrap_or(prop_file).to_string();
        if let Ok(val) = ssh
            .exec(&format!(
                "cat {} 2>/dev/null | tr '\\0' ' ' | dd bs=1 count=500 2>/dev/null",
                prop_file
            ))
            .await
        {
            let v = val.trim().to_string();
            if !v.is_empty() {
                props.push((prop_name, v));
            }
        }
    }

    let basic = ["compatible", "device_type", "model", "name", "status"];
    println!("\n{}", "Basic Information:".yellow());
    println!("{}", "-".repeat(80));
    for (k, v) in &props {
        if basic.contains(&k.as_str()) {
            println!("  {:<30}: {}", k, v);
        }
    }
    println!("\n{}", "Other Properties:".yellow());
    println!("{}", "-".repeat(80));
    for (k, v) in &props {
        if !basic.contains(&k.as_str()) {
            println!("  {:<30}: {}", k, v);
        }
    }
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    Ok(())
}

async fn cmd_dt_compare(rest: &[String], _state: &SharedState, ssh: &SshManager) -> Result<()> {
    let p = parse_opts(rest, &["--nodes", "-n"]);
    let nodes_str = p
        .get("--nodes")
        .or(p.pos(0))
        .ok_or_else(|| BmcError::InvalidArgs("Usage: dt.compare --nodes node1,node2".into()))?;
    let nodes: Vec<&str> = nodes_str
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if nodes.len() < 2 {
        return Err(BmcError::InvalidArgs(
            "Please specify at least 2 nodes separated by comma".into(),
        ));
    }

    let mut all_props: BTreeSet<String> = BTreeSet::new();
    let mut node_maps: Vec<HashMap<String, String>> = Vec::with_capacity(nodes.len());

    for node in &nodes {
        let full_path = dt_full_path(node);
        let mut map = HashMap::new();
        if let Ok(props_out) = ssh
            .exec(&format!("find {} -maxdepth 1 -type f 2>/dev/null", full_path))
            .await
        {
            for prop_file in props_out.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let prop_name = prop_file.rsplit('/').next().unwrap_or(prop_file).to_string();
                all_props.insert(prop_name.clone());
                if let Ok(val) = ssh
                    .exec(&format!(
                        "cat {} 2>/dev/null | tr '\\0' ' ' | dd bs=1 count=200 2>/dev/null",
                        prop_file
                    ))
                    .await
                {
                    let v = val.trim().to_string();
                    if !v.is_empty() {
                        map.insert(prop_name, v);
                    }
                }
            }
        }
        node_maps.push(map);
    }

    println!("\n{}", "Property Comparison:".yellow());
    println!("{}", "-".repeat(120));
    print!("{:<30}", "Property");
    for node in &nodes {
        let tail = if node.len() > 35 {
            &node[node.len() - 35..]
        } else {
            node
        };
        print!("  {:<35}", tail);
    }
    println!("\n{}", "=".repeat(120));

    for prop in &all_props {
        print!("{:<30}", prop);
        for map in &node_maps {
            let mut val = map.get(prop).map(String::as_str).unwrap_or("-").to_string();
            if val.len() > 35 {
                val.truncate(32);
                val.push_str("...");
            }
            print!("  {:<35}", val);
        }
        println!();
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct DtNodeInfo {
    name: String,
    path: String,
    node_type: String,
    depth: usize,
}

fn extract_node_paths(output: &str, base_path: &str) -> Vec<String> {
    let base = base_path.trim_end_matches('/');
    output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != base_path && *l != base)
        .map(|line| {
            let rel = line.strip_prefix(base).unwrap_or(line);
            rel.trim_start_matches('/').to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn infer_node_type(name: &str) -> &'static str {
    let lower = name.to_lowercase();
    if lower.contains("cpu") || lower.contains("core") {
        "CPU"
    } else if lower.contains("memory") || lower.contains("ram") {
        "MEMORY"
    } else if lower.contains("spi") || lower.contains("flash") {
        "SPI"
    } else if lower.contains("i2c") {
        "I2C"
    } else if lower.contains("usb") {
        "USB"
    } else if lower.contains("gpio") {
        "GPIO"
    } else if lower.contains("uart") || lower.contains("serial") {
        "UART"
    } else if lower.contains("eth") || lower.contains("mac") {
        "NETWORK"
    } else if lower.contains("crypto") {
        "CRYPTO"
    } else if lower.contains("clock") || lower.contains("clk") {
        "CLOCK"
    } else if lower.contains("interrupt") || lower.contains("intc") {
        "INTERRUPT"
    } else if lower.contains("display") || lower.contains("video") {
        "DISPLAY"
    } else if lower.contains("timer") {
        "TIMER"
    } else if lower.contains("dma") {
        "DMA"
    } else if lower.contains("watchdog") || lower.contains("wdt") {
        "WATCHDOG"
    } else if lower.contains("thermal") || lower.contains("temp") {
        "THERMAL"
    } else if lower.contains("regulator") {
        "REGULATOR"
    } else if lower.contains("syscon") {
        "SYSCON"
    } else {
        "NODE"
    }
}

fn display_device_tree(output: &str, base_path: &str, type_filter: &str) {
    let mut nodes: Vec<DtNodeInfo> = Vec::new();
    for rel in extract_node_paths(output, base_path) {
        let name = rel.rsplit('/').next().unwrap_or(&rel).to_string();
        let depth = rel.matches('/').count();
        let node_type = infer_node_type(&name).to_string();
        nodes.push(DtNodeInfo {
            name,
            path: rel,
            node_type,
            depth,
        });
    }

    if !type_filter.is_empty() {
        let keep: HashSet<String> = nodes
            .iter()
            .filter(|n| n.node_type.eq_ignore_ascii_case(type_filter))
            .flat_map(|n| {
                let mut paths = vec![n.path.clone()];
                let mut cur = n.path.as_str();
                while let Some(idx) = cur.rfind('/') {
                    cur = &cur[..idx];
                    paths.push(cur.to_string());
                }
                paths
            })
            .collect();
        nodes.retain(|n| keep.contains(&n.path));
    }

    if nodes.is_empty() {
        println!("No device tree nodes found.");
        return;
    }

    println!(
        "\n{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    let title = if type_filter.is_empty() {
        "  Device Tree Structure".to_string()
    } else {
        format!("  Device Tree Structure (Type: {})", type_filter)
    };
    println!("{}", title.cyan());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    for n in &nodes {
        let indent = "  ".repeat(n.depth);
        println!(
            "{}├─ {} [{}]",
            indent,
            n.name.green(),
            n.node_type.yellow()
        );
    }
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
}

fn print_sysctl_help() {
    println!("{}", "SYSCTL COMMANDS HELP".bold().cyan());
    println!("  Network filtering & routing:");
    println!("    sysctl.rp-filter --value <0|1|2>");
    println!("    sysctl.rp-filter-interface --interface <name> --value <0|1|2>");
    println!("    sysctl.ip-forward --enable <true|false>");
    println!("    sysctl.ipv6-forward --enable <true|false>");
    println!("  TCP keepalive & connection:");
    println!("    sysctl.tcp-keepalive-time --seconds <7200>");
    println!("    sysctl.tcp-keepalive-interval --seconds <75>");
    println!("    sysctl.tcp-keepalive-probes --count <9>");
    println!("    sysctl.tcp-syn-retries / sysctl.tcp-synack-retries --count <5>");
    println!("    sysctl.tcp-fin-timeout --seconds <60> / sysctl.tcp-max-syn-backlog --size <2048>");
    println!("    sysctl.tcp-timestamps / sysctl.tcp-window-scaling / sysctl.tcp-sack / sysctl.tcp-syncookies --enable <bool>");
    println!("    sysctl.tcp-rmem / sysctl.tcp-wmem --min <n> --default <n> --max <n>");
    println!("    sysctl.tcp-congestion-control --algorithm <cubic>");
    println!("  Core, ICMP, IPv6, ARP & VM/Kernel:");
    println!("    sysctl.core-rmem-default / sysctl.core-rmem-max / sysctl.core-wmem-default / sysctl.core-wmem-max --size <n>");
    println!("    sysctl.core-netdev-max-backlog --size <n> / sysctl.arp-gc-thresh --thresh1 <n> --thresh2 <n> --thresh3 <n>");
    println!("    sysctl.icmp-echo-ignore / sysctl.icmp-echo-ignore-broadcasts / sysctl.accept-redirects / sysctl.send-redirects / sysctl.accept-source-route --enable <bool>");
    println!("    sysctl.ipv6-disable --disable <bool>");
    println!("    sysctl.swappiness --value <60> / sysctl.file-max --size <65536> / sysctl.panic --seconds <0> / sysctl.pid-max --size <32768>");
    println!("    sysctl.ip-local-port-range --min <32768> --max <60999>");
    println!("  Inspect & Systemd sockets:");
    println!("    sysctl.show-all / sysctl.show --parameter <p> / sysctl.set --parameter <p> --value <v> / sysctl.load [--file <f>]");
    println!("    sysctl.show-network / sysctl.show-tcp / sysctl.show-ipv4 / sysctl.show-ipv6 / sysctl.show-vm / sysctl.show-kernel");
    println!("    sysctl.list-sockets / sysctl.list-sockets-filter --pattern <p> / sysctl.socket-status|cat|show --name <u >");
    println!("    sysctl.daemon-reload / sysctl.custom <cmd>");
}

// ── Option Parsing Helpers ──────────────────────────────────────────────────

struct Parsed {
    vals: HashMap<String, String>,
    pos: Vec<String>,
}

impl Parsed {
    fn get(&self, key: &str) -> Option<&str> {
        self.vals.get(key).map(String::as_str)
    }

    fn pos(&self, idx: usize) -> Option<&str> {
        self.pos.get(idx).map(String::as_str)
    }
}

fn parse_opts(args: &[String], val_pairs: &[&str]) -> Parsed {
    let mut vals = HashMap::new();
    let mut pos = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(canonical) = match_pair(a, val_pairs) {
            if i + 1 < args.len() {
                vals.insert(canonical.to_string(), args[i + 1].clone());
                i += 2;
                continue;
            }
        }
        pos.push(a.clone());
        i += 1;
    }
    Parsed { vals, pos }
}

fn match_pair<'a>(arg: &str, pairs: &'a [&'a str]) -> Option<&'a str> {
    let mut current_long: Option<&str> = None;
    for &item in pairs {
        if item.starts_with("--") {
            current_long = Some(item);
        }
        if item == arg {
            return current_long.or(Some(item));
        }
    }
    None
}

fn bool_opt(args: &[String], keys: &[&str], default: bool) -> Result<u8> {
    let p = parse_opts(args, keys);
    let raw = p.get(keys[0]).or(p.pos(0));
    let val = match raw {
        None => default,
        Some("true") | Some("1") | Some("yes") => true,
        Some("false") | Some("0") | Some("no") => false,
        Some(other) => {
            return Err(BmcError::InvalidArgs(format!(
                "Invalid boolean value '{}'",
                other
            )));
        }
    };
    Ok(if val { 1 } else { 0 })
}

fn str_opt<'a>(args: &'a [String], keys: &[&'a str], default: &'a str) -> String {
    let p = parse_opts(args, keys);
    p.get(keys[0])
        .or(p.pos(0))
        .unwrap_or(default)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_relative_dt_paths_and_infers_types() {
        let out = "/proc/device-tree/\n/proc/device-tree/cpus\n/proc/device-tree/cpus/cpu@0\n/proc/device-tree/ahb/apb/i2c@1e78a000\n";
        let paths = extract_node_paths(out, "/proc/device-tree/");
        assert_eq!(
            paths,
            vec!["cpus", "cpus/cpu@0", "ahb/apb/i2c@1e78a000"]
        );
        assert_eq!(infer_node_type("cpu@0"), "CPU");
        assert_eq!(infer_node_type("i2c@1e78a000"), "I2C");
        assert_eq!(infer_node_type("crypto@12c1e000"), "CRYPTO");
    }

    #[test]
    fn parses_dt_and_sysctl_options() {
        let args: Vec<String> = vec!["-i".into(), "eth0".into(), "-v".into(), "2".into()];
        let p = parse_opts(&args, &["--interface", "-i", "--value", "-v"]);
        assert_eq!(p.get("--interface"), Some("eth0"));
        assert_eq!(p.get("--value"), Some("2"));
    }
}

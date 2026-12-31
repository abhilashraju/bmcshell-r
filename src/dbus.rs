use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use colored::Colorize;
use serde_json::Value;
use tokio::sync::Notify;

use crate::cli::run_ssh_and_print;
use crate::error::{BmcError, Result};
use crate::ssh::SshManager;
use crate::state::{
    BusMessage, BusMonitor, DbusInterface, DbusMember, FindInterfaceScan, SharedState,
};

const MAX_CAPTURED_MESSAGES: usize = 1000;

pub const DBUS_COMMANDS: &[&str] = &[
    "bs.list",
    "bs.search",
    "bs.tree",
    "bs.introspect",
    "bs.managed_objects",
    "bs.subtree",
    "bs.subtreepaths",
    "bs.associatedsubtreepaths",
    "bs.object",
    "bs.find-interface",
    "bs.find-interface.cancel",
    "bs.call",
    "bs.setproperty",
    "bs.property",
    "bs.monitor.start",
    "bs.monitor.stop",
    "bs.monitor.diagram",
    "bs.monitor.stats",
    "bs.monitor.clear",
    "bs.monitor.export",
    "bs.serial_number",
    "bs.emit_signal",
];

pub async fn dispatch(
    cmd: &str,
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
) -> Result<bool> {
    match cmd {
        "bs.list" => {
            let display = rest
                .first()
                .map(|s| s != "false")
                .unwrap_or(true);
            cmd_list(state, ssh, display).await?;
        }
        "bs.search" => cmd_search(rest, state, ssh).await?,
        "bs.tree" => cmd_tree(rest, state, ssh).await?,
        "bs.introspect" => cmd_introspect(rest, state, ssh).await?,
        "bs.managed_objects" => cmd_managed_objects(rest, state, ssh).await?,
        "bs.subtree" => cmd_mapper(rest, state, ssh, "GetSubTree", "sias").await?,
        "bs.subtreepaths" => cmd_mapper(rest, state, ssh, "GetSubTreePaths", "sias").await?,
        "bs.associatedsubtreepaths" => {
            cmd_mapper(rest, state, ssh, "GetAssociatedSubTreePaths", "ooias").await?
        }
        "bs.object" => cmd_object(rest, state, ssh).await?,
        "bs.find-interface" => cmd_find_interface(rest, state, ssh).await?,
        "bs.find-interface.cancel" => cmd_find_interface_cancel(state).await,
        "bs.call" => cmd_call(rest, state, ssh).await?,
        "bs.setproperty" => cmd_set_property(rest, state, ssh).await?,
        "bs.property" => cmd_get_property(rest, state, ssh).await?,
        "bs.monitor.start" => cmd_monitor_start(rest, state, ssh).await?,
        "bs.monitor.stop" => cmd_monitor_stop(state).await,
        "bs.monitor.diagram" => cmd_monitor_diagram(state).await,
        "bs.monitor.stats" => cmd_monitor_stats(state).await,
        "bs.monitor.clear" => cmd_monitor_clear(state).await,
        "bs.monitor.export" => cmd_monitor_export(rest, state).await?,
        "bs.serial_number" => {
            run_ssh_and_print(
                ssh,
                state,
                "busctl get-property xyz.openbmc_project.Inventory.Manager /xyz/openbmc_project/inventory/system xyz.openbmc_project.Inventory.Decorator.Asset SerialNumber",
            )
            .await?;
        }
        "bs.emit_signal" => cmd_emit_signal(rest, state, ssh).await?,
        _ => return Ok(false),
    }
    Ok(true)
}

async fn cmd_list(state: &SharedState, ssh: &SshManager, display: bool) -> Result<Vec<String>> {
    let out = ssh.exec_command("busctl --json=short list").await?;
    let root: Value = serde_json::from_str(&out.stdout)?;

    let items = root
        .as_array()
        .ok_or_else(|| BmcError::Ssh("Expected JSON array from busctl list".to_string()))?;

    let mut names = Vec::new();
    for item in items {
        if let Some(n) = item.get("name").and_then(Value::as_str) {
            names.push(n.to_string());
        }
    }

    state.write().await.dbus.bus_names = names.clone();

    if display {
        println!("\n{}", "=".repeat(120));
        println!(
            "{:<50} {:<15} {:<15} {:<15} {:<20}",
            "NAME", "PID", "PROCESS", "USER", "CONNECTION"
        );
        println!("{}", "=".repeat(120));
        for item in items {
            let name = json_str(item, "name", "");
            let pid = json_str(item, "pid", "-");
            let process = json_str(item, "process", "-");
            let user = json_str(item, "user", "-");
            let conn = json_str(item, "connection", "-");
            println!(
                "{:<50} {:<15} {:<15} {:<15} {:<20}",
                name, pid, process, user, conn
            );
        }
        println!("{}", "=".repeat(120));
        println!("Total services: {}\n", items.len());
    }

    Ok(names)
}

async fn cmd_search(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(rest, &["--ser", "-s"], &[])?;
    let query = parsed
        .get("--ser")
        .or_else(|| parsed.positional.first().map(String::as_str))
        .ok_or_else(|| BmcError::InvalidArgs("Usage: bs.search <substring>".to_string()))?
        .to_lowercase();

    let mut names = state.read().await.dbus.bus_names.clone();
    if names.is_empty() {
        names = cmd_list(state, ssh, false).await?;
    }

    let matched: Vec<String> = names
        .into_iter()
        .filter(|n| n.to_lowercase().contains(&query))
        .collect();

    for n in matched {
        println!("{}", n);
        run_tree_for(state, ssh, &n).await?;
    }
    Ok(())
}

async fn cmd_tree(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(rest, &["--ser", "-s"], &[])?;
    let service = parsed
        .get("--ser")
        .or_else(|| parsed.positional.first().map(String::as_str))
        .ok_or_else(|| BmcError::InvalidArgs("Usage: bs.tree <service|*>".to_string()))?;
    run_tree_for(state, ssh, service).await
}

async fn run_tree_for(state: &SharedState, ssh: &SshManager, service: &str) -> Result<()> {
    if service != "*" {
        state.write().await.dbus.current_service = Some(service.to_string());
    }
    let cmd = if service == "*" {
        "busctl tree".to_string()
    } else {
        format!("busctl tree {}", service)
    };
    let out = ssh.exec_command(&cmd).await?;
    print!("{}", out.stdout);
    if !out.stderr.is_empty() {
        eprint!("{}", out.stderr.red());
    }

    let paths = convert_tree_to_paths(&out.stdout);
    {
        let mut s = state.write().await;
        s.dbus.path_names.insert(service.to_string(), paths.clone());
    }

    // Background-populate introspection cache just like Java's populateInterfaceList
    if service != "*" && !paths.is_empty() {
        let state_bg = Arc::clone(state);
        let ssh_bg = ssh.clone();
        let svc = service.to_string();
        tokio::spawn(async move {
            for p in paths {
                let key = format!("{}{}", svc, p);
                let already = state_bg.read().await.dbus.introspectables.contains_key(&key);
                if !already {
                    let _ = populate_introspectables(&state_bg, &ssh_bg, &svc, &p).await;
                }
            }
        });
    }
    Ok(())
}

async fn cmd_introspect(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(rest, &["--ser", "-s", "--path", "-p"], &[])?;
    let mut svc = parsed
        .get("--ser")
        .or_else(|| parsed.positional.first().map(String::as_str))
        .unwrap_or("")
        .to_string();
    let mut path = parsed
        .get("--path")
        .or_else(|| parsed.positional.get(1).map(String::as_str))
        .unwrap_or("")
        .to_string();

    if svc.is_empty() {
        svc = state
            .read()
            .await
            .dbus
            .current_service
            .clone()
            .ok_or_else(|| BmcError::InvalidArgs("Usage: bs.introspect <service> <path>".to_string()))?;
        println!("Service is null, using previous service {}", svc);
    }
    if path.is_empty() {
        path = state
            .read()
            .await
            .dbus
            .current_path
            .clone()
            .ok_or_else(|| BmcError::InvalidArgs("Usage: bs.introspect <service> <path>".to_string()))?;
        println!("Path is null, using previous path {}", path);
    }

    {
        let mut s = state.write().await;
        s.dbus.current_service = Some(svc.clone());
        s.dbus.current_path = Some(path.clone());
    }

    let raw = populate_introspectables(state, ssh, &svc, &path).await?;
    println!("{}", raw);
    Ok(())
}

pub(crate) async fn populate_introspectables(
    state: &SharedState,
    ssh: &SshManager,
    service: &str,
    path: &str,
) -> Result<String> {
    let out = ssh
        .exec_command(&format!(
            "busctl introspect --json=pretty '{}' '{}'",
            service.replace('\'', "'\\''"),
            path.replace('\'', "'\\''")
        ))
        .await?;
    let ifaces = parse_introspect_interfaces(&out.stdout);
    let key = format!("{}{}", service, path);
    state.write().await.dbus.introspectables.insert(key, ifaces);
    Ok(out.stdout)
}

async fn cmd_managed_objects(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(rest, &["--ser", "-s", "--path", "-p"], &[])?;
    let svc = parsed
        .get("--ser")
        .or_else(|| parsed.positional.first().map(String::as_str))
        .ok_or_else(|| BmcError::InvalidArgs("Usage: bs.managed_objects <service> <path>".to_string()))?;
    let path = parsed
        .get("--path")
        .or_else(|| parsed.positional.get(1).map(String::as_str))
        .ok_or_else(|| BmcError::InvalidArgs("Usage: bs.managed_objects <service> <path>".to_string()))?;

    let cmd = format!(
        "busctl --json=pretty call {} {} org.freedesktop.DBus.ObjectManager GetManagedObjects --verbose",
        svc, path
    );
    run_ssh_and_print(ssh, state, &cmd).await
}

async fn cmd_mapper(
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
    method: &str,
    arg_sig: &str,
) -> Result<()> {
    if rest.len() < 3 {
        return Err(BmcError::InvalidArgs(format!(
            "Usage: bs.<cmd> <obj_path> <depth> <iface1,iface2,...>"
        )));
    }
    let obj = &rest[0];
    let depth: i32 = rest[1]
        .parse()
        .map_err(|_| BmcError::InvalidArgs("Depth must be an integer".to_string()))?;
    let ifaces: Vec<&str> = rest[2].split(',').filter(|s| !s.is_empty()).collect();
    let pfx = priv_prefix(state).await;

    let cmd = format!(
        "{}busctl --json=pretty call xyz.openbmc_project.ObjectMapper /xyz/openbmc_project/object_mapper xyz.openbmc_project.ObjectMapper {} {} {} {} {} {} --verbose",
        pfx,
        method,
        arg_sig,
        obj,
        depth,
        ifaces.len(),
        ifaces.join(" ")
    );
    run_ssh_and_print(ssh, state, &cmd).await
}

async fn cmd_object(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    if rest.len() < 2 {
        return Err(BmcError::InvalidArgs(
            "Usage: bs.object <obj_path> <iface1,iface2,...>".to_string(),
        ));
    }
    let obj = &rest[0];
    let ifaces: Vec<&str> = rest[1].split(',').filter(|s| !s.is_empty()).collect();
    let cmd = format!(
        "busctl --json=pretty call xyz.openbmc_project.ObjectMapper /xyz/openbmc_project/object_mapper xyz.openbmc_project.ObjectMapper GetObject sas {} {} {}",
        obj,
        ifaces.len(),
        ifaces.join(" ")
    );
    run_ssh_and_print(ssh, state, &cmd).await
}

async fn cmd_find_interface(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    {
        let mut s = state.write().await;
        if let Some(ref scan) = s.dbus.find_interface_scan {
            if !scan.task.is_finished() {
                println!("A scan is already in progress. Use 'bs.find-interface.cancel' to stop it first.");
                return Ok(());
            }
            s.dbus.find_interface_scan = None;
        }
    }

    let iface = rest
        .first()
        .ok_or_else(|| BmcError::InvalidArgs("Usage: bs.find-interface <interface>".to_string()))?
        .clone();
    let search_term = iface.to_lowercase();
    let pfx = priv_prefix(state).await;

    let cmd = format!(
        "{}busctl --json=short call xyz.openbmc_project.ObjectMapper /xyz/openbmc_project/object_mapper xyz.openbmc_project.ObjectMapper GetSubTree sias / 0 0",
        pfx
    );
    let out = ssh.exec_command(&cmd).await?;
    let root: Value = serde_json::from_str(&out.stdout)?;
    let data = root.get("data").unwrap_or(&root);

    println!("\n{}", "=".repeat(130));
    println!("{:<55}  {:<50}  {}", "PATH", "SERVICE", "INTERFACE(S)");
    println!("{}", "=".repeat(130));

    let mut count = 0usize;
    if let Some(paths_map) = data.as_object() {
        for (path, svcs_val) in paths_map {
            if let Some(svcs_map) = svcs_val.as_object() {
                for (svc, ifaces_val) in svcs_map {
                    if let Some(arr) = ifaces_val.as_array() {
                        let matched: Vec<&str> = arr
                            .iter()
                            .filter_map(Value::as_str)
                            .filter(|n| n.to_lowercase().contains(&search_term))
                            .collect();
                        if !matched.is_empty() {
                            println!("{:<55}  {:<50}  {}", path, svc, matched.join(", "));
                            count += 1;
                        }
                    }
                }
            }
        }
    }

    if count == 0 {
        println!("ObjectMapper returned no results — scanning all services via busctl introspect...");
        println!("💡 Use 'bs.find-interface.cancel' to stop the scan at any time.");

        let cancel = Arc::new(Notify::new());
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let cancelled_bg = Arc::clone(&cancelled);
        let ssh_bg = ssh.clone();
        let iface_esc = iface.replace('.', "\\.");

        let scan_cmd = format!(
            "for svc in $(busctl list --no-legend 2>/dev/null | awk '{{print $1}}' | grep -v '^:'); do \
             while IFS= read -r path; do \
               matched=$(busctl introspect \"$svc\" \"$path\" 2>/dev/null \
                 | awk '$2==\"interface\" && $1~/{}/ {{print $1}}' \
                 | paste -sd,); \
               [ -n \"$matched\" ] && printf '%s\\t%s\\t%s\\n' \"$path\" \"$svc\" \"$matched\"; \
             done < <(busctl tree \"$svc\" 2>/dev/null | grep -oE '/[^ ]+'); \
             done",
            iface_esc
        );

        let task = tokio::spawn(async move {
            let mut found = 0usize;
            let _ = ssh_bg
                .stream_command(&scan_cmd, cancel_bg, |line| {
                    if line.trim().is_empty() {
                        return;
                    }
                    let parts: Vec<&str> = line.splitn(3, '\t').collect();
                    if parts.len() >= 2 {
                        let ifaces = parts.get(2).map(|s| s.trim()).unwrap_or("");
                        println!(
                            "{:<55}  {:<50}  {}",
                            parts[0].trim(),
                            parts[1].trim(),
                            ifaces
                        );
                        found += 1;
                    }
                })
                .await;

            println!("{}", "=".repeat(130));
            if cancelled_bg.load(Ordering::Relaxed) {
                println!(
                    "Scan cancelled. Found {} result(s) so far implementing [{}]\n",
                    found, iface
                );
            } else {
                println!("Total: {} result(s) implementing [{}]\n", found, iface);
            }
        });

        state.write().await.dbus.find_interface_scan = Some(FindInterfaceScan {
            cancel,
            cancelled,
            task,
        });
    } else {
        println!("{}", "=".repeat(130));
        println!("Total: {} result(s) implementing [{}]\n", count, iface);
    }

    Ok(())
}

async fn cmd_find_interface_cancel(state: &SharedState) {
    let scan = {
        let mut s = state.write().await;
        s.dbus.find_interface_scan.take()
    };
    let Some(scan) = scan else {
        println!("No active bs.find-interface scan to cancel.");
        return;
    };
    if scan.task.is_finished() {
        println!("No active bs.find-interface scan to cancel.");
        return;
    }
    scan.cancelled.store(true, Ordering::Relaxed);
    scan.cancel.notify_waiters();
    println!("Cancellation requested — scan will stop immediately.");
    let _ = tokio::time::timeout(Duration::from_secs(2), scan.task).await;
}

async fn cmd_call(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(
        rest,
        &[
            "--ser",
            "-s",
            "--path",
            "-p",
            "--iface",
            "-i",
            "--method",
            "-m",
            "--signature",
            "--sig",
            "--args",
            "-a",
        ],
        &[],
    )?;

    let (svc, path, iface) = resolve_triple(
        state,
        parsed.get("--ser").or_else(|| parsed.positional.first().map(String::as_str)),
        parsed.get("--path").or_else(|| parsed.positional.get(1).map(String::as_str)),
        parsed.get("--iface").or_else(|| parsed.positional.get(2).map(String::as_str)),
        "bs.call <service> <path> <iface> <method> [<signature> <args>]",
    )
    .await?;

    let method = parsed
        .get("--method")
        .or_else(|| parsed.positional.get(3).map(String::as_str))
        .ok_or_else(|| BmcError::InvalidArgs("Missing --method".to_string()))?;
    let sig = parsed
        .get("--signature")
        .or_else(|| parsed.positional.get(4).map(String::as_str))
        .unwrap_or("");
    let args = parsed
        .get("--args")
        .or_else(|| parsed.positional.get(5).map(String::as_str))
        .unwrap_or("");

    let cmd = if !args.is_empty() {
        let processed = format_call_args(args);
        format!(
            "busctl call {} {} {} {} {} {} --verbose",
            svc, path, iface, method, sig, processed
        )
    } else {
        format!(
            "busctl --json=pretty call {} {} {} {} --verbose",
            svc, path, iface, method
        )
    };
    eprintln!("{}", cmd);
    run_ssh_and_print(ssh, state, &cmd).await
}

async fn cmd_set_property(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(
        rest,
        &[
            "--ser",
            "-s",
            "--path",
            "-p",
            "--iface",
            "-i",
            "--prop",
            "--property",
            "--signature",
            "--sig",
            "--args",
            "-a",
        ],
        &[],
    )?;

    let (svc, path, iface) = resolve_triple(
        state,
        parsed.get("--ser").or_else(|| parsed.positional.first().map(String::as_str)),
        parsed.get("--path").or_else(|| parsed.positional.get(1).map(String::as_str)),
        parsed.get("--iface").or_else(|| parsed.positional.get(2).map(String::as_str)),
        "bs.setproperty <service> <path> <iface> <prop> <sig> <args>",
    )
    .await?;

    let prop = parsed
        .get("--prop")
        .or_else(|| parsed.positional.get(3).map(String::as_str))
        .ok_or_else(|| BmcError::InvalidArgs("Missing --prop".to_string()))?;
    let sig = parsed
        .get("--signature")
        .or_else(|| parsed.positional.get(4).map(String::as_str))
        .ok_or_else(|| BmcError::InvalidArgs("Missing --signature".to_string()))?;
    let args = parsed
        .get("--args")
        .or_else(|| parsed.positional.get(5).map(String::as_str))
        .ok_or_else(|| BmcError::InvalidArgs("Missing --args".to_string()))?;

    let cmd = format!(
        "busctl set-property {} {} {} {} {} {} --verbose",
        svc, path, iface, prop, sig, args
    );
    println!("Executing\n{}", cmd);
    run_ssh_and_print(ssh, state, &cmd).await
}

async fn cmd_get_property(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(
        rest,
        &["--ser", "-s", "--path", "-p", "--iface", "-i", "--prop", "--property"],
        &[],
    )?;

    let (svc, path, iface) = resolve_triple(
        state,
        parsed.get("--ser").or_else(|| parsed.positional.first().map(String::as_str)),
        parsed.get("--path").or_else(|| parsed.positional.get(1).map(String::as_str)),
        parsed.get("--iface").or_else(|| parsed.positional.get(2).map(String::as_str)),
        "bs.property <service> <path> <iface> <prop>",
    )
    .await?;

    let prop = parsed
        .get("--prop")
        .or_else(|| parsed.positional.get(3).map(String::as_str))
        .unwrap_or("");

    let cmd = format!(
        "busctl get-property {} {} {} {} --verbose",
        svc, path, iface, prop
    );
    run_ssh_and_print(ssh, state, &cmd).await
}

async fn cmd_monitor_start(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    cmd_monitor_stop(state).await;

    let parsed = parse_opts(
        rest,
        &[
            "--type", "-t", "--path", "-p", "--iface", "-i", "--sender", "-s", "--member", "-m",
            "--capture", "-c",
        ],
        &[],
    )?;

    let capture = parsed
        .get("--capture")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or_else(|| rest.iter().any(|r| r == "--capture" || r == "-c"));

    let mut rules = Vec::new();
    if let Some(t) = parsed.get("--type").filter(|s| !s.is_empty()) {
        rules.push(format!("type='{}'", t));
    }
    if let Some(p) = parsed.get("--path").filter(|s| !s.is_empty()) {
        rules.push(format!("path='{}'", p));
    }
    if let Some(i) = parsed.get("--iface").filter(|s| !s.is_empty()) {
        rules.push(format!("interface='{}'", i));
    }
    if let Some(m) = parsed.get("--member").filter(|s| !s.is_empty()) {
        rules.push(format!("member='{}'", m));
    }
    if let Some(s) = parsed.get("--sender").filter(|s| !s.is_empty()) {
        rules.push(format!("sender='{}'", s));
    }

    let pfx = priv_prefix(state).await;
    let monitor_cmd = if rules.is_empty() {
        format!("{}busctl monitor", pfx)
    } else {
        format!("{}busctl monitor --match=\"{}\"", pfx, rules.join(", "))
    };

    let cancel = Arc::new(Notify::new());
    let cancel_bg = Arc::clone(&cancel);
    let ssh_bg = ssh.clone();

    if capture {
        let captured = {
            let s = state.read().await;
            if let Ok(mut g) = s.dbus.captured_messages.lock() {
                g.clear();
            }
            Arc::clone(&s.dbus.captured_messages)
        };

        println!("📊 Bus monitoring started in background with message capture enabled");
        println!("💡 Capturing silently - no output will be displayed");
        println!("💡 Use 'bs.monitor.diagram' to view sequence diagram");
        println!("💡 Use 'bs.monitor.stats' to view statistics");
        println!("💡 Use 'bs.monitor.stop' to stop monitoring");

        let task = tokio::spawn(async move {
            let mut msg_lines: Vec<String> = Vec::new();
            let _ = ssh_bg
                .stream_command(&monitor_cmd, cancel_bg, |line| {
                    let trimmed = line.trim();
                    if trimmed.starts_with('‣') || trimmed.starts_with("Type=") {
                        if !msg_lines.is_empty() {
                            if let Some(msg) = parse_complete_bus_message(&msg_lines) {
                                push_captured(&captured, msg);
                            }
                            msg_lines.clear();
                        }
                    }
                    msg_lines.push(line.to_string());
                })
                .await;

            if !msg_lines.is_empty() {
                if let Some(msg) = parse_complete_bus_message(&msg_lines) {
                    push_captured(&captured, msg);
                }
            }
        });

        state.write().await.dbus.bus_monitor = Some(BusMonitor { cancel, task });
    } else {
        println!("📊 Bus monitoring started in background (streaming to console)");
        println!("💡 Use 'bs.monitor.stop' to stop monitoring");

        let task = tokio::spawn(async move {
            let _ = ssh_bg
                .stream_command(&monitor_cmd, cancel_bg, |line| {
                    println!("{}", line);
                })
                .await;
        });

        state.write().await.dbus.bus_monitor = Some(BusMonitor { cancel, task });
    }

    Ok(())
}

async fn cmd_monitor_stop(state: &SharedState) {
    let mon = {
        let mut s = state.write().await;
        s.dbus.bus_monitor.take()
    };
    let Some(mon) = mon else {
        return;
    };
    mon.cancel.notify_waiters();
    let _ = tokio::time::timeout(Duration::from_secs(2), mon.task).await;
    println!("🛑 Bus Monitor stopped.");

    let count = state
        .read()
        .await
        .dbus
        .captured_messages
        .lock()
        .map(|g| g.len())
        .unwrap_or(0);
    if count > 0 {
        println!("📊 Captured {} messages", count);
    }
}

async fn cmd_monitor_diagram(state: &SharedState) {
    if state.read().await.dbus.bus_monitor.is_some() {
        println!("⏸️  Stopping capture to display diagram...");
        cmd_monitor_stop(state).await;
    }
    let msgs = snapshot_captured(state).await;
    println!("{}", generate_sequence_diagram(&msgs));
}

async fn cmd_monitor_stats(state: &SharedState) {
    if state.read().await.dbus.bus_monitor.is_some() {
        println!("⏸️  Stopping capture to display statistics...");
        cmd_monitor_stop(state).await;
    }
    let msgs = snapshot_captured(state).await;
    println!("{}", generate_statistics(&msgs));
}

async fn cmd_monitor_clear(state: &SharedState) {
    let count = state
        .read()
        .await
        .dbus
        .captured_messages
        .lock()
        .map(|mut g| {
            let n = g.len();
            g.clear();
            n
        })
        .unwrap_or(0);
    println!("🗑️  Cleared {} captured messages", count);
}

async fn cmd_monitor_export(rest: &[String], state: &SharedState) -> Result<()> {
    let parsed = parse_opts(rest, &["--file", "-f"], &[])?;
    let filename = parsed
        .get("--file")
        .or_else(|| parsed.positional.first().map(String::as_str))
        .unwrap_or("dbus_capture.txt");

    let msgs = snapshot_captured(state).await;
    let mut content = String::new();
    content.push_str("D-Bus Message Capture Export\n");
    content.push_str(&format!("Total Messages: {}\n\n", msgs.len()));
    content.push_str(&generate_sequence_diagram(&msgs));
    content.push_str("\n\n");
    content.push_str(&generate_statistics(&msgs));
    content.push_str("\n\nDetailed Messages:\n");
    content.push_str(&"=".repeat(80));
    content.push('\n');
    for m in &msgs {
        content.push_str(&format!(
            "[{}] {}: {} -> {} | {}.{}({})\n",
            m.timestamp, m.msg_type, m.sender, m.destination, m.iface, m.member, m.signature
        ));
    }

    tokio::fs::write(filename, content.as_bytes()).await?;
    println!("✅ Exported {} messages to {}", msgs.len(), filename);
    Ok(())
}

async fn cmd_emit_signal(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(
        rest,
        &[
            "--path",
            "-p",
            "--iface",
            "-i",
            "--signal",
            "--signature",
            "--sig",
            "--args",
            "-a",
        ],
        &[],
    )?;

    let mut path = parsed
        .get("--path")
        .or_else(|| parsed.positional.first().map(String::as_str))
        .unwrap_or("")
        .to_string();
    let mut iface = parsed
        .get("--iface")
        .or_else(|| parsed.positional.get(1).map(String::as_str))
        .unwrap_or("")
        .to_string();

    if path.is_empty() {
        path = state
            .read()
            .await
            .dbus
            .current_path
            .clone()
            .ok_or_else(|| BmcError::InvalidArgs("Missing --path".to_string()))?;
        println!("Path is null, using previous path {}", path);
    }
    if iface.is_empty() {
        iface = state
            .read()
            .await
            .dbus
            .current_interface
            .clone()
            .ok_or_else(|| BmcError::InvalidArgs("Missing --iface".to_string()))?;
        println!("Interface is null, using default interface {}", iface);
    }

    {
        let mut s = state.write().await;
        s.dbus.current_path = Some(path.clone());
        s.dbus.current_interface = Some(iface.clone());
    }

    let signal = parsed
        .get("--signal")
        .or_else(|| parsed.positional.get(2).map(String::as_str))
        .ok_or_else(|| BmcError::InvalidArgs("Missing --signal".to_string()))?;
    let sig = parsed
        .get("--signature")
        .or_else(|| parsed.positional.get(3).map(String::as_str))
        .unwrap_or("");
    let args = parsed
        .get("--args")
        .or_else(|| parsed.positional.get(4).map(String::as_str))
        .unwrap_or("");

    let args_part: String = args
        .split('|')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");

    let mut cmd = if !sig.is_empty() {
        format!("busctl --system emit {} {} {} {} {}", path, iface, signal, sig, args_part)
    } else if !args_part.is_empty() {
        format!("busctl --system emit {} {} {} {}", path, iface, signal, args_part)
    } else {
        format!("busctl --system emit {} {} {}", path, iface, signal)
    };
    cmd.push_str(" --verbose");
    eprintln!("Executing: {}", cmd);
    run_ssh_and_print(ssh, state, &cmd).await
}

// ── Helpers ─────────────────────────────────────────────────────────────────

async fn resolve_triple(
    state: &SharedState,
    svc_arg: Option<&str>,
    path_arg: Option<&str>,
    iface_arg: Option<&str>,
    usage: &str,
) -> Result<(String, String, String)> {
    let mut svc = svc_arg.unwrap_or("").to_string();
    let mut path = path_arg.unwrap_or("").to_string();
    let mut iface = iface_arg.unwrap_or("").to_string();

    {
        let s = state.read().await;
        if svc.is_empty() {
            svc = s
                .dbus
                .current_service
                .clone()
                .ok_or_else(|| BmcError::InvalidArgs(format!("Usage: {}", usage)))?;
            println!("Service is null, using previous service {}", svc);
        }
        if path.is_empty() {
            path = s
                .dbus
                .current_path
                .clone()
                .ok_or_else(|| BmcError::InvalidArgs(format!("Usage: {}", usage)))?;
            println!("Path is null, using previous path {}", path);
        }
        if iface.is_empty() {
            iface = s
                .dbus
                .current_interface
                .clone()
                .ok_or_else(|| BmcError::InvalidArgs(format!("Usage: {}", usage)))?;
            println!("Interface is null, using default interface {}", iface);
        }
    }

    let mut s = state.write().await;
    s.dbus.current_service = Some(svc.clone());
    s.dbus.current_path = Some(path.clone());
    s.dbus.current_interface = Some(iface.clone());
    Ok((svc, path, iface))
}

async fn priv_prefix(state: &SharedState) -> &'static str {
    if state.read().await.username == "root" {
        ""
    } else {
        "sudo -i "
    }
}

fn json_str<'a>(v: &'a Value, key: &str, default: &'a str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => default.to_string(),
    }
}

fn push_captured(captured: &std::sync::Mutex<VecDeque<BusMessage>>, msg: BusMessage) {
    if let Ok(mut g) = captured.lock() {
        g.push_back(msg);
        while g.len() > MAX_CAPTURED_MESSAGES {
            g.pop_front();
        }
    }
}

async fn snapshot_captured(state: &SharedState) -> Vec<BusMessage> {
    state
        .read()
        .await
        .dbus
        .captured_messages
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default()
}

pub(crate) fn convert_tree_to_paths(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim_start_matches(|c: char| matches!(c, '`' | '|' | '-' | ' ' | '├' | '└' | '─' | '│'));
        if trimmed.starts_with('/') {
            if let Some(tok) = trimmed.split_whitespace().next() {
                out.push(tok.to_string());
            }
        }
    }
    out
}

pub(crate) fn parse_introspect_interfaces(input: &str) -> Vec<DbusInterface> {
    let mut interfaces: Vec<DbusInterface> = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() || trimmed.starts_with("NAME") {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 2 && parts[1] == "interface" {
            interfaces.push(DbusInterface {
                name: parts[0].to_string(),
                members: Vec::new(),
            });
        } else if let Some(member_name) = parts.first().and_then(|s| s.strip_prefix('.')) {
            if parts.len() >= 2
                && matches!(parts[1], "method" | "signal" | "property")
            {
                if let Some(cur) = interfaces.last_mut() {
                    let sig = parts
                        .get(2)
                        .filter(|&&s| s != "-")
                        .map(|s| (*s).to_string());
                    cur.members.push(DbusMember {
                        name: member_name.to_string(),
                        kind: parts[1].to_string(),
                        signature: sig,
                    });
                }
            }
        }
    }
    interfaces
}

fn format_call_args(args: &str) -> String {
    let tokens = shell_words::split(args).unwrap_or_else(|_| {
        args.split_whitespace().map(str::to_string).collect()
    });
    tokens
        .into_iter()
        .map(|tok| {
            let is_num = !tok.is_empty()
                && tok.strip_prefix('-').unwrap_or(&tok).chars().all(|c| c.is_ascii_digit() || c == '.')
                && tok != "-"
                && tok != ".";
            if is_num {
                tok
            } else {
                format!("\"{}\"", tok)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn extract_kv(line: &str, key: &str) -> Option<String> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let end = rest.find(' ').unwrap_or(rest.len());
    Some(rest[..end].trim().to_string())
}

fn parse_complete_bus_message(lines: &[String]) -> Option<BusMessage> {
    if lines.is_empty() {
        return None;
    }
    let mut msg = BusMessage {
        timestamp: format_hms_ms(),
        msg_type: String::new(),
        sender: String::new(),
        destination: String::new(),
        path: String::new(),
        iface: String::new(),
        member: String::new(),
        signature: String::new(),
    };
    for line in lines {
        if let Some(v) = extract_kv(line, "Type=") {
            msg.msg_type = v;
        }
        if let Some(v) = extract_kv(line, "Sender=") {
            msg.sender = v;
        }
        if let Some(v) = extract_kv(line, "Destination=") {
            msg.destination = v;
        }
        if let Some(v) = extract_kv(line, "Path=") {
            msg.path = v;
        }
        if let Some(v) = extract_kv(line, "Interface=") {
            msg.iface = v;
        }
        if let Some(v) = extract_kv(line, "Member=") {
            msg.member = v;
        }
        if let Some(v) = extract_kv(line, "Signature=") {
            msg.signature = v;
        }
    }
    Some(msg)
}

fn format_hms_ms() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() % 86400;
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    let ms = dur.subsec_millis();
    format!("{:02}:{:02}:{:02}.{:03}", h, m, s, ms)
}

fn generate_sequence_diagram(msgs: &[BusMessage]) -> String {
    if msgs.is_empty() {
        return "No messages captured yet.".to_string();
    }
    let mut out = String::new();
    out.push_str("\n╔════════════════════════════════════════════════════════════════════════════════╗\n");
    out.push_str("║                    D-Bus Communication Sequence Diagram                        ║\n");
    out.push_str("╚════════════════════════════════════════════════════════════════════════════════╝\n\n");

    let mut positions: HashMap<String, usize> = HashMap::new();
    let mut ordered: Vec<(usize, String)> = Vec::new();
    let mut pos = 0usize;
    for m in msgs {
        if !m.sender.is_empty() && !positions.contains_key(&m.sender) {
            positions.insert(m.sender.clone(), pos);
            ordered.push((pos, m.sender.clone()));
            pos += 1;
        }
        if !m.destination.is_empty() && m.destination != "n/a" && !positions.contains_key(&m.destination) {
            positions.insert(m.destination.clone(), pos);
            ordered.push((pos, m.destination.clone()));
            pos += 1;
        }
    }

    out.push_str("Services:\n");
    for (idx, svc) in &ordered {
        let disp = if svc.len() > 40 {
            format!("{}...", &svc[..37])
        } else {
            svc.clone()
        };
        out.push_str(&format!("  [{}] {}\n", idx, disp));
    }
    out.push_str("\nTimeline:\n");
    out.push_str(&"─".repeat(80));
    out.push('\n');

    for (i, m) in msgs.iter().enumerate() {
        if i >= 50 {
            out.push_str(&format!("... ({} more messages)\n", msgs.len() - 50));
            break;
        }
        let sender_lbl = positions
            .get(&m.sender)
            .map(|p| format!("[{}]", p))
            .unwrap_or_else(|| m.sender.clone());
        let dest_lbl = positions
            .get(&m.destination)
            .map(|p| format!("[{}]", p))
            .unwrap_or_else(|| m.destination.clone());
        let arrow = if m.msg_type == "signal" { "~~>" } else { "--->" };
        let method_info = if m.member.is_empty() {
            String::new()
        } else {
            format!(".{}()", m.member)
        };
        let iface_or_type = if m.iface.is_empty() {
            &m.msg_type
        } else {
            &m.iface
        };
        out.push_str(&format!(
            "[{}] {} {} {} : {}{}\n",
            m.timestamp, sender_lbl, arrow, dest_lbl, iface_or_type, method_info
        ));
    }

    out.push_str(&"─".repeat(80));
    out.push_str(&format!("\n\nTotal messages captured: {}\n", msgs.len()));
    out
}

fn generate_statistics(msgs: &[BusMessage]) -> String {
    if msgs.is_empty() {
        return "No messages captured yet.".to_string();
    }
    let mut type_count: HashMap<&str, usize> = HashMap::new();
    let mut iface_count: HashMap<&str, usize> = HashMap::new();
    let mut sender_count: HashMap<&str, usize> = HashMap::new();

    for m in msgs {
        *type_count.entry(&m.msg_type).or_insert(0) += 1;
        if !m.iface.is_empty() {
            *iface_count.entry(&m.iface).or_insert(0) += 1;
        }
        if !m.sender.is_empty() {
            *sender_count.entry(&m.sender).or_insert(0) += 1;
        }
    }

    let mut out = String::new();
    out.push_str("\n╔════════════════════════════════════════════════════════════════════════════════╗\n");
    out.push_str("║                         D-Bus Communication Statistics                         ║\n");
    out.push_str("╚════════════════════════════════════════════════════════════════════════════════╝\n\n");

    fn sort_desc<'a>(map: HashMap<&'a str, usize>) -> Vec<(&'a str, usize)> {
        let mut v: Vec<(&'a str, usize)> = map.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1));
        v
    }

    out.push_str("Message Types:\n");
    for (k, v) in sort_desc(type_count) {
        out.push_str(&format!("  {:<20} : {}\n", k, v));
    }

    out.push_str("\nTop Interfaces:\n");
    for (k, v) in sort_desc(iface_count).into_iter().take(10) {
        let disp = if k.len() > 50 {
            format!("{}...", &k[..47])
        } else {
            k.to_string()
        };
        out.push_str(&format!("  {:<50} : {}\n", disp, v));
    }

    out.push_str("\nTop Senders:\n");
    for (k, v) in sort_desc(sender_count).into_iter().take(10) {
        let disp = if k.len() > 50 {
            format!("{}...", &k[..47])
        } else {
            k.to_string()
        };
        out.push_str(&format!("  {:<50} : {}\n", disp, v));
    }

    out.push_str(&format!("\nTotal messages: {}\n", msgs.len()));
    out
}

struct ParsedOpts {
    values: Vec<(String, String)>,
    positional: Vec<String>,
}

impl ParsedOpts {
    fn get(&self, canonical: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(k, _)| k == canonical)
            .map(|(_, v)| v.as_str())
    }
}

fn parse_opts(args: &[String], value_pairs: &[&str], flag_pairs: &[&str]) -> Result<ParsedOpts> {
    let canonical_for = |tok: &str, pairs: &[&str]| -> Option<String> {
        for pair in pairs.chunks(2) {
            if pair.contains(&tok) {
                return Some(pair[0].to_string());
            }
        }
        None
    };

    let mut values = Vec::new();
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if let Some(canon) = canonical_for(tok, flag_pairs) {
            values.push((canon, "true".to_string()));
            i += 1;
        } else if let Some(canon) = canonical_for(tok, value_pairs) {
            if i + 1 < args.len() {
                values.push((canon, args[i + 1].clone()));
                i += 2;
            } else {
                i += 1;
            }
        } else {
            positional.push(args[i].clone());
            i += 1;
        }
    }
    Ok(ParsedOpts { values, positional })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_parsing_extracts_paths() {
        let tree = "└─/xyz\n  └─/xyz/openbmc_project\n    ├─/xyz/openbmc_project/sensors\n    └─/xyz/openbmc_project/state\n";
        let paths = convert_tree_to_paths(tree);
        assert_eq!(
            paths,
            vec![
                "/xyz",
                "/xyz/openbmc_project",
                "/xyz/openbmc_project/sensors",
                "/xyz/openbmc_project/state"
            ]
        );
    }

    #[test]
    fn introspect_parser_extracts_interfaces_and_members() {
        let sample = "\
NAME                                TYPE      SIGNATURE RESULT/VALUE FLAGS
org.freedesktop.DBus.Peer           interface -         -            -
.Ping                               method    -         -            -
xyz.openbmc_project.Sensor.Value    interface -         -            -
.Value                              property  d         42.5         emits-change
";
        let ifaces = parse_introspect_interfaces(sample);
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].name, "org.freedesktop.DBus.Peer");
        assert_eq!(ifaces[0].members[0].name, "Ping");
        assert_eq!(ifaces[1].members[0].signature.as_deref(), Some("d"));
    }

    #[test]
    fn call_args_quotes_non_numbers() {
        assert_eq!(
            format_call_args("3 1 2 3 test123 0"),
            "3 1 2 3 \"test123\" 0"
        );
    }

    #[test]
    fn bus_message_parsing_and_diagram() {
        let lines = vec![
            "‣ Type=signal  Endian=l  Flags=1  Version=1  Priority=0 Cookie=1".to_string(),
            "  Sender=:1.23  Destination=n/a  Path=/xyz/test".to_string(),
            "  Interface=org.freedesktop.DBus.Properties  Member=PropertiesChanged".to_string(),
        ];
        let msg = parse_complete_bus_message(&lines).unwrap();
        assert_eq!(msg.msg_type, "signal");
        assert_eq!(msg.sender, ":1.23");
        assert_eq!(msg.member, "PropertiesChanged");

        let diag = generate_sequence_diagram(&[msg.clone()]);
        assert!(diag.contains("PropertiesChanged()"));
        let stats = generate_statistics(&[msg]);
        assert!(stats.contains("signal"));
    }
}

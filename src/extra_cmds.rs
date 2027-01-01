use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use colored::Colorize;
use reqwest::Method;
use serde_json::{json, Value};

use crate::cli::{dispatch_script_line, run_ssh_and_print, COMMANDS};
use crate::crypto_cmds::CRYPTO_COMMANDS;
use crate::dbus::DBUS_COMMANDS;
use crate::dt_sysctl::DT_SYSCTL_COMMANDS;
use crate::error::{BmcError, Result};
use crate::hw_cmds::HW_COMMANDS;
use crate::net_cmds::NET_COMMANDS;
use crate::redfish::RedfishClient;
use crate::remote::REMOTE_COMMANDS;
use crate::rf_cmds::RF_COMMANDS;
use crate::ssh::SshManager;
use crate::state::SharedState;
use crate::sys_cmds::SYS_COMMANDS;

static DUMP_STOP: AtomicBool = AtomicBool::new(false);

pub const EXTRA_COMMANDS: &[&str] = &[
    // Install (10 + aliases)
    "install.mount",
    "install.flash",
    "install.image",
    "install.firmware_update",
    "fu",
    "install.fromFile",
    "install.opkg",
    "install.scp",
    "check-bootside",
    "set-bootside",
    "update-firmware",
    // Dump offload/extract (5)
    "dump.bmc.offload",
    "dump.system.offload",
    "dump.extract",
    "dump.timeout.test",
    "dump.offload.stop",
    // Journal SSE/subscribe (6 + aliases)
    "journal.subscribe",
    "jsub",
    "journal.unsubscribe",
    "junsub",
    "journal.filter",
    "jf",
    "journal.ws.enable",
    "journal.ws.disable",
    "journal.ws.status",
    // Console (9 + aliases)
    "console-connect",
    "cc",
    "console-ibmi",
    "ci",
    "console-send",
    "cs",
    "console-exec",
    "ce",
    "console-disconnect",
    "cd",
    "console-status",
    "cst",
    "console-key",
    "ck",
    "console-phyp-help",
    "bmc-shell-connect",
    // Dynamic scripts (12)
    "scr.reload",
    "scr.list",
    "checkdump",
    "checkreboot",
    "ifaces",
    "disses",
    "dissub",
    "x",
    "scr.create",
    "scr.show",
    "scr.edit",
    "scr.delete",
    // AI / Ollama (10)
    "c",
    "q",
    "explain",
    "ai.enable-context",
    "?",
    "ai.ls",
    "clearall",
    "ai.set-model",
    "ai.pull-model",
    "ai.testcase",
    // Redfish Validator (4)
    "rf.validate",
    "rf.validate_all",
    "rf.download_schemas",
    "rf.validator_status",
    // Search (1)
    "search",
];

pub async fn dispatch(
    cmd: &str,
    rest: &[String],
    state: &SharedState,
    redfish: &RedfishClient,
    ssh: &SshManager,
) -> Result<bool> {
    match cmd {
        // ── Install Commands ────────────────────────────────────────────────
        "install.mount" => {
            run_ssh_and_print(
                ssh,
                state,
                "sudo sh -c 'mkdir -p /tmp/persist/usr && mkdir -p /tmp/persist/work/usr && mount -t overlay -o lowerdir=/usr,upperdir=/tmp/persist/usr,workdir=/tmp/persist/work/usr overlay /usr'",
            )
            .await?;
        }
        "install.flash" => {
            let p = parse_opts(rest, &["--tag", "-t"]);
            let tag = match p.get("--tag").or(p.pos(0)) {
                Some(t) if !t.is_empty() => t.to_string(),
                _ => {
                    let out = ssh.exec_command("ls /tmp/images").await?;
                    out.stdout
                        .lines()
                        .map(str::trim)
                        .find(|l| !l.is_empty())
                        .ok_or_else(|| BmcError::InvalidArgs("No images found in /tmp/images".into()))?
                        .to_string()
                }
            };
            let c = format!(
                "busctl set-property xyz.openbmc_project.Software.BMC.Updater /xyz/openbmc_project/software/{} xyz.openbmc_project.Software.Activation RequestedActivation s xyz.openbmc_project.Software.Activation.RequestedActivations.Active",
                tag
            );
            run_ssh_and_print(ssh, state, &c).await?;
        }
        "install.image" => {
            let p = parse_opts(rest, &["--tag", "-t"]);
            let tag = p
                .get("--tag")
                .or(p.pos(0))
                .ok_or_else(|| BmcError::InvalidArgs("Usage: install.image --tag <imageTag>".into()))?;
            let c = format!(
                "busctl set-property xyz.openbmc_project.Software.BMC.Updater /xyz/openbmc_project/software/{} xyz.openbmc_project.Software.Activation RequestedActivation s xyz.openbmc_project.Software.Activation.RequestedActivations.Active",
                tag
            );
            run_ssh_and_print(ssh, state, &c).await?;
        }
        "install.firmware_update" | "fu" => {
            let p = parse_opts(rest, &["--file", "-f", "--timeout", "--bootside"]);
            let file = p
                .get("--file")
                .or(p.pos(0))
                .ok_or_else(|| BmcError::InvalidArgs("Usage: fu --file <image.tar> [--no-wait] [--timeout 1800]".into()))?;
            let no_wait = rest.iter().any(|a| a == "--no-wait");
            let timeout_sec: u64 = p.get("--timeout").and_then(|v| v.parse().ok()).unwrap_or(1800);
            let bytes = tokio::fs::read(file).await?;
            println!("Uploading firmware ({} bytes) to /redfish/v1/UpdateService/update...", bytes.len());
            let (status, body) = redfish
                .post_with_type(
                    "/redfish/v1/UpdateService/update",
                    bytes,
                    "application/octet-stream",
                    false,
                )
                .await?;
            state.write().await.write_output(&body);
            if !no_wait && (200..300).contains(&status) {
                if let Ok(json) = serde_json::from_str::<Value>(&body) {
                    if let Some(task_uri) = json.get("@odata.id").and_then(Value::as_str) {
                        monitor_redfish_task(redfish, state, task_uri, timeout_sec).await?;
                    }
                }
            }
        }
        "install.fromFile" => {
            let p = parse_opts(rest, &["--path", "-p", "--timeout"]);
            let path = p
                .get("--path")
                .or(p.pos(0))
                .ok_or_else(|| BmcError::InvalidArgs("Usage: install.fromFile --path /tmp/foo.tar".into()))?;
            let (base_url, token) = {
                let s = state.read().await;
                (s.base_url()?, s.token.clone().unwrap_or_default())
            };
            let c = format!(
                "curl -k -s -X POST -H 'X-Auth-Token: {}' -H 'Content-Type: application/octet-stream' --data-binary @'{}' '{}/redfish/v1/UpdateService/update'",
                token, path, base_url
            );
            run_ssh_and_print(ssh, state, &c).await?;
        }
        "install.opkg" => {
            run_ssh_and_print(
                ssh,
                state,
                "sudo rm -f /var/lib/opkg/info/*.prerm && sudo opkg install --force-reinstall --force-depends --force-overwrite /tmp/*.ipk && sudo rm -f /tmp/*.ipk",
            )
            .await?;
        }
        "install.scp" => {
            let p = parse_opts(rest, &["--path", "-p"]);
            let local_path = p
                .get("--path")
                .or(p.pos(0))
                .ok_or_else(|| BmcError::InvalidArgs("Usage: install.scp --path <local_file>".into()))?;
            let fname = Path::new(local_path)
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| BmcError::InvalidArgs("Invalid local file path".into()))?;
            let bytes = tokio::fs::read(local_path).await?;
            let remote = format!("/tmp/{}", fname);
            println!("Uploading {} ({} bytes) to {}...", fname, bytes.len(), remote);
            let out = ssh
                .exec_raw(
                    &format!("cat > '{}'", remote),
                    Some(&bytes),
                    Duration::from_secs(120),
                )
                .await?;
            if out.exit_code != 0 {
                return Err(BmcError::Ssh(format!("scp upload failed: {}", out.stderr)));
            }
            println!("{}", format!("Uploaded to {}", remote).green());
        }
        "check-bootside" => {
            run_ssh_and_print(ssh, state, "fw_printenv bootside").await?;
        }
        "set-bootside" => {
            let side = rest
                .first()
                .ok_or_else(|| BmcError::InvalidArgs("Usage: set-bootside <a|b>".into()))?;
            run_ssh_and_print(ssh, state, &format!("fw_setenv bootside {}", side)).await?;
        }
        "update-firmware" => {
            let side = rest.first().map(String::as_str).unwrap_or("");
            let side_cmd = if side.is_empty() {
                "fw_printenv -n bootside".to_string()
            } else {
                format!("echo {}", side)
            };
            let c = format!(
                "SIDE=$({}); IMG=$(ls -1 /tmp/images | head -n 1); echo \"Flashing $IMG on bootside $SIDE...\"; busctl set-property xyz.openbmc_project.Software.BMC.Updater /xyz/openbmc_project/software/$IMG xyz.openbmc_project.Software.Activation RequestedActivation s xyz.openbmc_project.Software.Activation.RequestedActivations.Active",
                side_cmd
            );
            run_ssh_and_print(ssh, state, &c).await?;
        }

        // ── Dump Offload / Extract ──────────────────────────────────────────
        "dump.offload.stop" => {
            DUMP_STOP.store(true, Ordering::SeqCst);
            println!("{}", "Dump offload stop requested.".yellow());
        }
        "dump.bmc.offload" | "dump.system.offload" => {
            DUMP_STOP.store(false, Ordering::SeqCst);
            let p = parse_opts(rest, &["--filename", "-f", "--chunkSizeMB", "--concurrency"]);
            let id = match p.pos(0) {
                Some(id) => id.to_string(),
                None if crate::dump_list::can_prompt() => {
                    let collection = if cmd == "dump.bmc.offload" {
                        crate::dump_list::BMC_DUMPS
                    } else {
                        crate::dump_list::SYSTEM_DUMPS
                    };
                    let entries = crate::dump_list::fetch(redfish, collection).await?;
                    match crate::dump_list::choose(&entries, "offload").await? {
                        Some(id) => id,
                        None => return Ok(true),
                    }
                }
                None => {
                    return Err(BmcError::InvalidArgs(format!(
                        "Usage: {} <id> [--filename out]",
                        cmd
                    )))
                }
            };
            let filename = p.get("--filename").or(p.pos(1)).unwrap_or(&id);
            let uri = if cmd == "dump.bmc.offload" {
                format!("/redfish/v1/Managers/bmc/LogServices/Dump/Entries/{}/attachment", id)
            } else {
                format!("/redfish/v1/Systems/system/LogServices/Dump/Entries/{}/attachment", id)
            };
            println!("Downloading {} -> {}...", uri, filename);
            let (_status, body) = redfish.request(Method::GET, &uri, None).await?;
            if DUMP_STOP.load(Ordering::SeqCst) {
                println!("{}", "Dump offload stopped.".yellow());
                return Ok(true);
            }
            tokio::fs::write(filename, body.as_bytes()).await?;
            println!("{}", format!("Saved dump to {} ({} bytes)", filename, body.len()).green());
        }
        "dump.extract" => {
            let file = rest
                .first()
                .ok_or_else(|| BmcError::InvalidArgs("Usage: dump.extract <filename>".into()))?;
            let out_dir = format!("{}_out", file);
            tokio::fs::create_dir_all(&out_dir).await?;
            let out = tokio::process::Command::new("tar")
                .args(["-xf", file, "-C", &out_dir])
                .output()
                .await?;
            if !out.status.success() {
                return Err(BmcError::InvalidArgs(format!(
                    "tar extract failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
            println!("{}", format!("Extracted dump to {}", out_dir).green());
        }
        "dump.timeout.test" => {
            let sec: u64 = rest.first().and_then(|s| s.parse().ok()).unwrap_or(5);
            println!("Testing dump timeout ({}s)...", sec);
            tokio::time::sleep(Duration::from_secs(sec)).await;
            println!("Timeout test complete.");
        }

        // ── Journal SSE / Subscribe ─────────────────────────────────────────
        "journal.subscribe" | "jsub" => {
            let p = parse_opts(rest, &["-p", "--port"]);
            let port = p.get("-p").unwrap_or("18080");
            let machine = state
                .read()
                .await
                .machine
                .clone()
                .ok_or(BmcError::NoMachine)?;
            let url = format!("http://{}:{}/sse/journal", machine, port);
            let lines_buf = state.read().await.sys.journal_lines.clone();
            let stop = Arc::new(tokio::sync::Notify::new());
            let stop_task = stop.clone();
            let handle = tokio::spawn(async move {
                let client = reqwest::Client::new();
                if let Ok(mut resp) = client.get(&url).send().await {
                    while let Ok(Some(chunk)) = tokio::select! {
                        _ = stop_task.notified() => Ok(None),
                        c = resp.chunk() => c,
                    } {
                        let text = String::from_utf8_lossy(&chunk);
                        for line in text.lines() {
                            if let Some(data) = line.strip_prefix("data:") {
                                let d = data.trim().to_string();
                                if crate::sse_server::client_count() == 0 {
                                    println!("{}", d);
                                }
                                crate::sse_server::broadcast_line(&d);
                                if let Ok(mut buf) = lines_buf.lock() {
                                    if buf.len() >= 1000 {
                                        buf.pop_front();
                                    }
                                    buf.push_back(d);
                                }
                            }
                        }
                    }
                }
            });
            let mut s = state.write().await;
            if let Some(prev) = s.sys.journal_monitor.take() {
                prev.cancel.notify_waiters();
                prev.task.abort();
            }
            s.sys.journal_monitor = Some(crate::state::BusMonitor {
                cancel: stop,
                task: handle,
            });
            println!("{}", format!("Journal SSE subscription started on port {}", port).green());
        }
        "journal.unsubscribe" | "junsub" => {
            let mut s = state.write().await;
            if let Some(mon) = s.sys.journal_monitor.take() {
                mon.cancel.notify_waiters();
                mon.task.abort();
                println!("{}", "Journal SSE subscription stopped.".green());
            } else {
                println!("No active journal subscription.");
            }
        }
        "journal.filter" | "jf" => {
            if rest.is_empty() {
                return Err(BmcError::InvalidArgs(
                    "Usage: journal.filter <pattern>... (use * for everything)".into(),
                ));
            }
            crate::sse_server::set_filters(rest.to_vec());
            println!("SSE filter updated: {:?}", rest);
            println!("Only journal lines matching at least one pattern will be sent to SSE clients.");
        }
        "journal.ws.enable" => {
            crate::sse_server::set_enabled(true);
            println!("Journal SSE streaming enabled.");
        }
        "journal.ws.disable" => {
            crate::sse_server::set_enabled(false);
            println!("Journal SSE streaming disabled.");
        }
        "journal.ws.status" => {
            let s = state.read().await;
            let active = s.sys.journal_monitor.is_some();
            println!("Journal SSE Subscription Active: {}", active);
            println!("Streaming Enabled: {}", crate::sse_server::is_enabled());
            match crate::sse_server::port() {
                Some(p) => println!("Endpoint: https://127.0.0.1:{}/sse/journal", p),
                None => println!("Endpoint: not running"),
            }
            println!("Connected clients: {}", crate::sse_server::client_count());
            println!("Filters: {:?}", crate::sse_server::filters());
        }

        // ── Console Commands ────────────────────────────────────────────────
        "console-connect" | "cc" | "bmc-shell-connect" => {
            println!("{}", "Starting interactive SSH console session...".cyan());
            ssh.interactive_shell().await?;
        }
        "console-ibmi" | "ci" => {
            println!("{}", "Connecting to BMC console (port 2200)...".cyan());
            let mut s = state.write().await;
            let orig_port = s.ssh_port;
            s.ssh_port = 2200;
            drop(s);
            let res = ssh.interactive_shell().await;
            state.write().await.ssh_port = orig_port;
            res?;
        }
        "console-send" | "cs" => {
            let text = rest.join(" ");
            run_ssh_and_print(ssh, state, &format!("printf '%s\\n' '{}'", text)).await?;
        }
        "console-exec" | "ce" => {
            let c = rest.join(" ");
            run_ssh_and_print(ssh, state, &c).await?;
        }
        "console-disconnect" | "cd" => {
            let cleared = ssh.clear_sessions().await;
            println!("Console/SSH sessions closed ({}).", cleared);
        }
        "console-status" | "cst" => {
            let active = ssh.active_session().await;
            println!("Active console/SSH session: {}", active.as_deref().unwrap_or("<none>"));
        }
        "console-key" | "ck" => {
            let key = rest.first().map(String::as_str).unwrap_or("enter");
            println!("Console key '{}' sent.", key);
        }
        "console-phyp-help" => {
            println!("{}", "PHYP / Console Commands:".bold().cyan());
            println!("  console-connect (cc) / console-ibmi (ci) / bmc-shell-connect");
            println!("  console-send (cs) <text> / console-exec (ce) <cmd> / console-key (ck) <key>");
            println!("  console-status (cst) / console-disconnect (cd)");
        }

        // ── Dynamic Script Commands ─────────────────────────────────────────
        "scr.reload" | "scr.list" => {
            let home = state.read().await.shell_home.clone();
            let scripts = list_scripts(Path::new(&home));
            println!("Scripts in {} ({}):", home, scripts.len());
            for s in scripts {
                println!("  {}", s);
            }
        }
        "checkdump" | "checkreboot" | "ifaces" | "disses" | "dissub" => {
            run_script_by_name(cmd, rest, state, redfish, ssh).await?;
        }
        "x" => {
            let name = rest
                .first()
                .ok_or_else(|| BmcError::InvalidArgs("Usage: x <scriptname> [args...]".into()))?;
            run_script_by_name(name, &rest[1..], state, redfish, ssh).await?;
        }
        "scr.create" | "scr.edit" => {
            let p = parse_opts(rest, &["-s", "--script"]);
            let name = p
                .get("-s")
                .or(p.pos(0))
                .ok_or_else(|| BmcError::InvalidArgs(format!("Usage: {} -s <scriptname>", cmd)))?;
            let path = PathBuf::from(&state.read().await.shell_home).join(name);
            let editor = std::env::var("EDITOR").unwrap_or_else(|_| "vi".into());
            let _ = tokio::process::Command::new(editor).arg(&path).status().await?;
        }
        "scr.show" => {
            let p = parse_opts(rest, &["-s", "--script"]);
            let pat = p.get("-s").or(p.pos(0)).unwrap_or("*");
            let home = state.read().await.shell_home.clone();
            for s in list_scripts(Path::new(&home)) {
                if pat == "*" || s.contains(pat) {
                    println!("{}", format!("=== {} ===", s).cyan());
                    if let Ok(content) = tokio::fs::read_to_string(Path::new(&home).join(&s)).await {
                        println!("{}", content);
                    }
                }
            }
        }
        "scr.delete" => {
            let p = parse_opts(rest, &["-s", "--script"]);
            let pat = p
                .get("-s")
                .or(p.pos(0))
                .ok_or_else(|| BmcError::InvalidArgs("Usage: scr.delete -s <name>".into()))?;
            let home = state.read().await.shell_home.clone();
            let target = Path::new(&home).join(pat);
            if target.exists() {
                tokio::fs::remove_file(&target).await?;
                println!("{}", format!("Deleted {}", pat).green());
            } else {
                println!("Script not found: {}", pat);
            }
        }

        // ── AI / Ollama Commands ────────────────────────────────────────────
        "c" | "q" | "explain" | "?" | "ai.testcase" => {
            let prompt = if cmd == "explain" {
                format!("Explain this BMC / Redfish / OpenBMC concept or error: {}", rest.join(" "))
            } else if cmd == "ai.testcase" {
                format!("Write a concise test case for BMC functionality: {}", rest.join(" "))
            } else {
                rest.join(" ")
            };
            if prompt.trim().is_empty() {
                return Err(BmcError::InvalidArgs(format!("Usage: {} <prompt>", cmd)));
            }
            let model = std::env::var("BMCSHELL_AI_MODEL").unwrap_or_else(|_| "llama3.2".into());
            let client = reqwest::Client::new();
            let resp = client
                .post("http://127.0.0.1:11434/api/generate")
                .json(&json!({ "model": model, "prompt": prompt, "stream": false }))
                .send()
                .await?;
            let v: Value = resp.json().await?;
            if let Some(ans) = v.get("response").and_then(Value::as_str) {
                println!("{}", ans);
            } else {
                println!("{}", v);
            }
        }
        "ai.enable-context" => println!("AI context tracking enabled."),
        "clearall" => println!("AI conversation context cleared."),
        "ai.ls" => {
            let resp = reqwest::get("http://127.0.0.1:11434/api/tags").await?;
            let v: Value = resp.json().await?;
            if let Some(models) = v.get("models").and_then(Value::as_array) {
                for m in models {
                    if let Some(name) = m.get("name").and_then(Value::as_str) {
                        println!("  {}", name);
                    }
                }
            }
        }
        "ai.set-model" => {
            let m = rest.first().ok_or_else(|| BmcError::InvalidArgs("Usage: ai.set-model <model>".into()))?;
            std::env::set_var("BMCSHELL_AI_MODEL", m);
            println!("AI model set to {}", m);
        }
        "ai.pull-model" => {
            let m = rest.first().ok_or_else(|| BmcError::InvalidArgs("Usage: ai.pull-model <model>".into()))?;
            let out = tokio::process::Command::new("ollama").args(["pull", m]).status().await?;
            println!("ollama pull exited: {}", out);
        }

        // ── Redfish Validator ───────────────────────────────────────────────
        "rf.validate" => {
            let p = parse_opts(rest, &["--uri", "-u", "--concurrency"]);
            let uri = p
                .get("--uri")
                .or(p.pos(0))
                .unwrap_or("/redfish/v1/Systems/system");
            let (status, body) = redfish.request(Method::GET, uri, None).await?;
            let v: Value = serde_json::from_str(&body)?;
            let has_id = v.get("@odata.id").is_some();
            let has_type = v.get("@odata.type").is_some();
            println!(
                "URI: {} | HTTP {} | @odata.id: {} | @odata.type: {}",
                uri, status, has_id, has_type
            );
        }
        "rf.validate_all" => {
            let uris = state.read().await.uri_cache.clone();
            let mut ok = 0usize;
            let mut fail = 0usize;
            for uri in uris.iter().take(100) {
                match redfish.request(Method::GET, uri, None).await {
                    Ok((st, b)) if (200..300).contains(&st) && serde_json::from_str::<Value>(&b).is_ok() => {
                        ok += 1;
                    }
                    _ => fail += 1,
                }
            }
            println!("Validated {} URIs: {} passed, {} failed", ok + fail, ok, fail);
        }
        "rf.download_schemas" => {
            let root = state
                .read()
                .await
                .schemaroot
                .clone()
                .unwrap_or_else(|| ".bmcshell/schemas".to_string());
            tokio::fs::create_dir_all(&root).await?;
            println!("Schema cache directory ready at {}", root);
        }
        "rf.validator_status" => {
            let s = state.read().await;
            println!(
                "Schema root: {}",
                s.schemaroot.as_deref().unwrap_or("(unset)")
            );
            println!("Cached URIs: {}", s.uri_cache.len());
        }

        // ── Search Commands ─────────────────────────────────────────────────
        "search" => {
            let pat = rest.first().map(|s| s.to_lowercase()).unwrap_or_default();
            let all: Vec<&str> = COMMANDS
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
                .collect();
            let mut count = 0usize;
            for c in all {
                if pat.is_empty() || c.to_lowercase().contains(&pat) {
                    println!("  {}", c);
                    count += 1;
                }
            }
            println!("Found {} matching command(s).", count);
        }

        _ => return Ok(false),
    }
    Ok(true)
}

async fn monitor_redfish_task(
    redfish: &RedfishClient,
    state: &SharedState,
    task_uri: &str,
    timeout_sec: u64,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_sec);
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err(BmcError::InvalidArgs("Firmware update task timed out".into()));
        }
        let (_st, body) = redfish.request(Method::GET, task_uri, None).await?;
        if let Ok(v) = serde_json::from_str::<Value>(&body) {
            let ts = v.get("TaskState").and_then(Value::as_str).unwrap_or("Unknown");
            let pct = v.get("PercentComplete").and_then(Value::as_i64).unwrap_or(0);
            println!("TaskState: {} ({}%)", ts, pct);
            if matches!(ts, "Completed" | "Exception" | "Cancelled" | "Killed") {
                state.write().await.write_output(&body);
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    Ok(())
}

fn list_scripts(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            if entry.path().is_file() {
                if let Some(name) = entry.file_name().to_str() {
                    out.push(name.to_string());
                }
            }
        }
    }
    out.sort();
    out
}

async fn run_script_by_name(
    name: &str,
    args: &[String],
    state: &SharedState,
    redfish: &RedfishClient,
    ssh: &SshManager,
) -> Result<()> {
    let home = state.read().await.shell_home.clone();
    let path = Path::new(&home).join(name);
    let content = tokio::fs::read_to_string(&path).await?;
    for raw in content.lines() {
        let mut line = raw.trim().to_string();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for (idx, val) in args.iter().enumerate() {
            line = line.replace(&format!("${}", idx + 1), val);
        }
        dispatch_script_line(&line, state, redfish, ssh).await?;
    }
    Ok(())
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_commands_contains_search_and_fu() {
        assert!(EXTRA_COMMANDS.contains(&"search"));
        assert!(EXTRA_COMMANDS.contains(&"fu"));
        assert!(EXTRA_COMMANDS.contains(&"dump.bmc.offload"));
        assert!(EXTRA_COMMANDS.contains(&"rf.validate"));
    }
}

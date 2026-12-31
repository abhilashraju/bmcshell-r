use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use colored::Colorize;

use crate::cli::run_ssh_and_print;
use crate::error::{BmcError, Result};
use crate::ssh::{connect_other, run_on, CommandOutput, SshManager};
use crate::state::{MemMonitor, MemSample, ServiceMonitor, SharedState};

const GET_PROCESS_NAME_SH: &str = include_str!("../resources/get_process_name.sh");
const SERVICE_MONITOR_SH: &str = include_str!("../resources/service_monitor.sh");

pub const REMOTE_COMMANDS: &[&str] = &[
    "ro.date.get",
    "date.get",
    "ro.date.set",
    "date.set",
    "ro.date.sync",
    "date.sync",
    "ro.cat",
    "cat",
    "ro.vi",
    "vi",
    "ro.download",
    "download",
    "ro.fetch",
    "fetch",
    "ro.find",
    "find",
    "ro.grep",
    "grep",
    "ro.running",
    "running",
    "ro.makefile",
    "ro.digest",
    "ro.ping",
    "reboot",
    "ro.upload.exec",
    "cert.exchange",
    "mem.start",
    "mem.stop",
    "mem.status",
    "ro.monitor.start",
    "ro.monitor.stop",
    "ro.monitor.cleanup",
    "ro.monitor.status",
    "ro.statistics",
    "remote.help",
];

pub async fn dispatch(
    cmd: &str,
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
) -> Result<bool> {
    match cmd {
        "ro.date.get" | "date.get" => {
            run_ssh_and_print(ssh, state, "date -u +%s && date -u").await?;
        }
        "ro.date.set" | "date.set" => {
            let ts = require_arg(rest, 0, "ro.date.set <timestamp>")?;
            let _: i64 = ts
                .parse()
                .map_err(|_| BmcError::InvalidArgs("Timestamp must be an integer".to_string()))?;
            run_ssh_and_print(ssh, state, &format!("date -s @{} && date", ts)).await?;
        }
        "ro.date.sync" | "date.sync" => {
            let ts = now_secs();
            run_ssh_and_print(ssh, state, &format!("date -s @{} && date", ts)).await?;
        }
        "ro.cat" | "cat" => {
            let p = require_arg(rest, 0, "ro.cat <filepath>")?;
            run_ssh_and_print(ssh, state, &format!("cat {}", p)).await?;
        }
        "ro.find" | "find" => {
            let parsed = parse_opts(rest, &["--path", "-p"], &[])?;
            let name = parsed
                .positional
                .first()
                .ok_or_else(|| BmcError::InvalidArgs("Usage: ro.find <name> [--path <dir>]".to_string()))?;
            let path = parsed
                .get("--path")
                .or_else(|| parsed.positional.get(1).map(String::as_str))
                .unwrap_or("/");
            run_ssh_and_print(ssh, state, &format!("find {} -iname *{}*", path, name)).await?;
        }
        "ro.grep" | "grep" => {
            let parsed = parse_opts(rest, &["--path", "-p"], &[])?;
            let pat = parsed
                .positional
                .first()
                .ok_or_else(|| BmcError::InvalidArgs("Usage: ro.grep <pattern> [--path <dir>]".to_string()))?;
            let path = parsed
                .get("--path")
                .or_else(|| parsed.positional.get(1).map(String::as_str))
                .unwrap_or("/");
            run_ssh_and_print(ssh, state, &format!("grep -nr {} {}", pat, path)).await?;
        }
        "ro.running" | "running" => {
            let pat = require_arg(rest, 0, "ro.running <pattern>")?;
            run_ssh_and_print(ssh, state, &format!("ps | grep {}", pat)).await?;
        }
        "ro.makefile" => {
            let path = require_arg(rest, 0, "ro.makefile <path> <content>")?;
            if rest.len() < 2 {
                return Err(BmcError::InvalidArgs(
                    "Usage: ro.makefile <path> <content>".to_string(),
                ));
            }
            let slash = path
                .rfind('/')
                .ok_or_else(|| BmcError::InvalidArgs("Path must contain '/'".to_string()))?;
            let dir = &path[..slash];
            let data = rest[1..].join(" ");
            if !dir.is_empty() {
                run_ssh_and_print(ssh, state, &format!("mkdir -p {}", dir)).await?;
            }
            run_ssh_and_print(ssh, state, &format!("chmod 777 {};echo {} > {}", path, data, path))
                .await?;
            run_ssh_and_print(ssh, state, &format!("ls -lh {}", path)).await?;
        }
        "ro.digest" => {
            let p = require_arg(rest, 0, "ro.digest <filepath>")?;
            run_ssh_and_print(ssh, state, &format!("openssl dgst -sha256 {}", p)).await?;
        }
        "ro.ping" => {
            let ip = require_arg(rest, 0, "ro.ping <ip>")?;
            run_ssh_and_print(ssh, state, &format!("ping -c 1 {}", ip)).await?;
        }
        "reboot" => {
            run_ssh_and_print(ssh, state, "reboot").await?;
        }
        "ro.vi" | "vi" => cmd_vi(rest, state, ssh).await?,
        "ro.download" | "download" => cmd_download(rest, state, ssh).await?,
        "ro.fetch" | "fetch" => cmd_fetch(rest, state, ssh).await?,
        "ro.upload.exec" => cmd_upload_exec(rest, state, ssh).await?,
        "cert.exchange" => cmd_cert_exchange(rest, state, ssh).await?,
        "mem.start" => cmd_mem_start(rest, state, ssh).await?,
        "mem.stop" => cmd_mem_stop(state).await?,
        "mem.status" => cmd_mem_status(state).await,
        "ro.monitor.start" => cmd_monitor_start(rest, ssh, state).await?,
        "ro.monitor.stop" => cmd_monitor_stop(ssh, state).await?,
        "ro.monitor.cleanup" => cmd_monitor_cleanup(ssh, state).await?,
        "ro.monitor.status" => cmd_monitor_status(ssh, state).await?,
        "ro.statistics" => cmd_statistics(rest, ssh).await?,
        "remote.help" => print_remote_help(),
        _ => return Ok(false),
    }
    Ok(true)
}

async fn is_root(state: &SharedState) -> bool {
    state.read().await.username == "root"
}

fn priv_prefix(root: bool) -> &'static str {
    if root {
        ""
    } else {
        "sudo -i "
    }
}

async fn read_remote_bytes(
    ssh: &SshManager,
    root: bool,
    remote_path: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let first = ssh
        .exec_raw(&format!("cat {}", remote_path), None, timeout)
        .await;
    match first {
        Ok(out) if out.exit_code == 0 && !out.stdout_bytes.is_empty() => return Ok(out.stdout_bytes),
        Ok(out) if root => return Ok(out.stdout_bytes),
        Err(e) if root => return Err(e),
        _ => {}
    }

    let retry = ssh
        .exec_raw(&format!("sudo -i cat {}", remote_path), None, timeout)
        .await?;
    Ok(retry.stdout_bytes)
}

async fn upload_via_stdin(
    ssh: &SshManager,
    remote_path: &str,
    bytes: &[u8],
    timeout: Duration,
) -> Result<CommandOutput> {
    ssh.exec_raw(&format!("cat > {}", remote_path), Some(bytes), timeout)
        .await
}

async fn cmd_vi(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let p = require_arg(rest, 0, "ro.vi <filepath>")?;
    let root = is_root(state).await;
    let pfx = priv_prefix(root);

    println!("{}", format!("Fetching file from remote: {}", p).cyan());
    let cat_cmd = format!("{}cat {}", pfx, p);
    let out = ssh
        .exec_raw(&cat_cmd, None, Duration::from_secs(30))
        .await?;
    let orig_bytes = out.stdout_bytes;

    if orig_bytes.is_empty() {
        println!(
            "{}",
            "File is empty or doesn't exist. Creating new file.".yellow()
        );
    }

    let temp_path = std::env::temp_dir().join(format!("bmcshell_edit_{}.tmp", now_millis()));
    tokio::fs::write(&temp_path, &orig_bytes).await?;

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _cleanup = TempCleanup(temp_path.clone());

    println!("{}", "Opening vi editor locally...".cyan());
    println!(
        "{}",
        "Save with :wq to upload changes, :q! to discard".yellow()
    );
    println!("{}", "----------------------------------------".cyan());

    let status = tokio::process::Command::new("vi")
        .arg(&temp_path)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .await?;

    if !status.success() {
        println!(
            "{}",
            format!(
                "Vi editor exited with error code: {}",
                status.code().unwrap_or(-1)
            )
            .red()
        );
        return Ok(());
    }

    let modified = tokio::fs::read(&temp_path).await?;
    if modified == orig_bytes {
        println!("{}", "No changes detected. File not uploaded.".yellow());
        return Ok(());
    }

    println!("{}", "Uploading modified file to remote...".cyan());
    let remote_tmp = format!("/tmp/bmcshell_upload_{}", now_millis());
    let up = upload_via_stdin(ssh, &remote_tmp, &modified, Duration::from_secs(60)).await?;
    if up.exit_code != 0 {
        return Err(BmcError::Ssh(format!(
            "Failed to upload temp file: {}",
            up.stderr.trim()
        )));
    }

    if let Some(idx) = p.rfind('/') {
        let dir = &p[..idx];
        if !dir.is_empty() {
            let _ = ssh.exec_command(&format!("{}mkdir -p {}", pfx, dir)).await?;
        }
    }

    let mv_out = ssh
        .exec_command(&format!("{}mv {} {}", pfx, remote_tmp, p))
        .await?;
    if !mv_out.stdout.is_empty() {
        println!("{} {}", "Move output:".yellow(), mv_out.stdout.trim());
    }
    if mv_out.exit_code != 0 && !mv_out.stderr.is_empty() {
        eprintln!("{}", mv_out.stderr.red());
    }
    println!("{}", "----------------------------------------".cyan());
    println!("{}", format!("File successfully uploaded to: {}", p).green());
    Ok(())
}

async fn cmd_download(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(rest, &["--local", "-l"], &[])?;
    let remote_path = parsed.positional.first().ok_or_else(|| {
        BmcError::InvalidArgs("Usage: ro.download <remote> [--local <path>]".to_string())
    })?;

    let local_path = match parsed.get("--local") {
        Some(l) if !l.is_empty() => PathBuf::from(l),
        _ => {
            let name = Path::new(remote_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("downloaded");
            std::env::current_dir()?.join(name)
        }
    };

    println!("{} {}", "Downloading:".cyan(), remote_path);
    println!("{} {}", "       →".yellow(), local_path.display());

    let root = is_root(state).await;
    let bytes = read_remote_bytes(ssh, root, remote_path, Duration::from_secs(600)).await?;
    if bytes.is_empty() {
        println!(
            "{}",
            "✗ File is empty or could not be read (check path and permissions)".red()
        );
        return Ok(());
    }
    tokio::fs::write(&local_path, &bytes).await?;
    println!(
        "{}",
        format!("✓ Downloaded to: {}", local_path.display()).green()
    );
    Ok(())
}

async fn cmd_fetch(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(rest, &["--dest", "-d"], &[])?;
    let remote_path = parsed.positional.first().ok_or_else(|| {
        BmcError::InvalidArgs("Usage: ro.fetch <remote> [--dest <path>]".to_string())
    })?;

    let remote_name = Path::new(remote_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("fetched");

    let local_path = match parsed.get("--dest") {
        Some(d) if !d.is_empty() => {
            let p = Path::new(d);
            if p.is_dir() {
                p.join(remote_name)
            } else {
                p.to_path_buf()
            }
        }
        _ => std::env::current_dir()?.join(remote_name),
    };

    println!("{} {}", "Fetching:".cyan(), remote_path);
    println!("{} {}", "     →".yellow(), local_path.display());

    let root = is_root(state).await;
    let bytes = read_remote_bytes(ssh, root, remote_path, Duration::from_secs(600)).await?;
    if bytes.is_empty() {
        println!(
            "{}",
            "✗ File is empty or could not be read (check path and permissions)".red()
        );
        return Ok(());
    }
    tokio::fs::write(&local_path, &bytes).await?;
    println!(
        "{}",
        format!(
            "✓ Fetched to: {} ({} bytes)",
            local_path.display(),
            bytes.len()
        )
        .green()
    );
    Ok(())
}

async fn cmd_upload_exec(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(
        rest,
        &["--local", "-l", "--remote", "-r", "--args", "-a"],
        &["--background", "-bg"],
    )?;
    let local_path = parsed.get("--local").ok_or_else(|| {
        BmcError::InvalidArgs(
            "Usage: ro.upload.exec -l <local> [-r <remote>] [-a <args>] [-bg]".to_string(),
        )
    })?;

    let local_name = Path::new(local_path)
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| BmcError::InvalidArgs("Invalid local path".to_string()))?;
    let remote_path = parsed
        .get("--remote")
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("/tmp/{}", local_name));
    let args = parsed.get("--args").unwrap_or("");
    let background = parsed.flag("--background");
    let root = is_root(state).await;
    let sudo = if root { "" } else { "sudo " };

    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{}", "  Upload and Execute Script".cyan());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{}", format!("Local:  {}", local_path).yellow());
    println!("{}", format!("Remote: {}", remote_path).yellow());
    if !args.is_empty() {
        println!("{}", format!("Args:   {}", args).yellow());
    }
    println!(
        "{}",
        format!(
            "Mode:   {}",
            if background { "Background" } else { "Foreground" }
        )
        .yellow()
    );
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );

    println!("{}", "\nStep 1: Uploading script to BMC...".cyan());
    let bytes = tokio::fs::read(expand_tilde(local_path)).await?;
    let up = upload_via_stdin(ssh, &remote_path, &bytes, Duration::from_secs(120)).await?;
    if up.exit_code != 0 {
        println!(
            "{}",
            format!("✗ Upload failed: {}", up.stderr.trim()).red()
        );
        return Ok(());
    }
    println!("{}", "✓ Script uploaded successfully".green());

    println!("{}", "\nStep 2: Making script executable...".cyan());
    run_ssh_and_print(ssh, state, &format!("{}chmod +x {}", sudo, remote_path)).await?;

    println!("{}", "\nStep 3: Executing script...".cyan());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );

    let exec_cmd = if background {
        let log_file = format!("{}.log", remote_path);
        println!(
            "{}",
            format!("Running in background, output logged to: {}", log_file).yellow()
        );
        format!(
            "{}nohup {} {} > {} 2>&1 &",
            sudo, remote_path, args, log_file
        )
    } else {
        format!("{}{} {}", sudo, remote_path, args)
    };

    run_ssh_and_print(ssh, state, &exec_cmd).await?;

    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    if background {
        println!("{}", "✓ Script started in background".green());
        println!(
            "{}",
            format!("  Check log file: {}.log", remote_path).yellow()
        );
    } else {
        println!("{}", "✓ Script execution completed".green());
    }
    Ok(())
}

async fn cmd_cert_exchange(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    let parsed = parse_opts(
        rest,
        &["--ip", "-i", "--port", "-p", "--user", "-u", "--password", "-pw"],
        &[],
    )?;
    let dest_ip = parsed.get("--ip").ok_or_else(|| {
        BmcError::InvalidArgs(
            "Usage: cert.exchange --ip <host> [--port 22] [--user root] [--password <pw>]"
                .to_string(),
        )
    })?;
    let dest_port: u16 = parsed
        .get("--port")
        .unwrap_or("22")
        .parse()
        .map_err(|_| BmcError::InvalidArgs("Invalid --port".to_string()))?;
    let dest_user = parsed.get("--user").unwrap_or("root");
    let dest_pw = parsed.get("--password").map(str::to_string);

    const SRC_CERT: &str = "/etc/ssl/certs/self_ca.pem";
    const DEST_DIR: &str = "/etc/ssl/certs/authority";
    const DEST_CERT: &str = "/etc/ssl/certs/authority/ca.pem";

    let src_host = state
        .read()
        .await
        .machine
        .clone()
        .unwrap_or_else(|| "<none>".to_string());

    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{}", "  Certificate Exchange".cyan());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!(
        "{}",
        format!("Source:      {}:{}", src_host, SRC_CERT).yellow()
    );
    println!(
        "{}",
        format!(
            "Destination: {}@{}:{}:{}",
            dest_user, dest_ip, dest_port, DEST_CERT
        )
        .yellow()
    );
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );

    println!(
        "{}",
        "\nStep 1: Downloading certificate from source BMC...".cyan()
    );
    let root = is_root(state).await;
    let cert_bytes = read_remote_bytes(ssh, root, SRC_CERT, Duration::from_secs(30)).await?;
    if cert_bytes.is_empty() {
        return Err(BmcError::Ssh(format!("Source cert {} is empty", SRC_CERT)));
    }
    println!(
        "{}",
        format!("✓ Downloaded {} bytes", cert_bytes.len()).green()
    );

    println!(
        "{}",
        "\nStep 2: Uploading certificate to destination BMC...".cyan()
    );
    let dst = connect_other(dest_ip, dest_port, dest_user, dest_pw).await?;

    let mk = run_on(
        &dst,
        &format!("mkdir -p {}", DEST_DIR),
        None,
        Duration::from_secs(15),
    )
    .await?;
    if mk.exit_code != 0 {
        return Err(BmcError::Ssh(format!(
            "mkdir {} failed: {}",
            DEST_DIR,
            mk.stderr.trim()
        )));
    }

    let up = run_on(
        &dst,
        &format!("cat > {}", DEST_CERT),
        Some(&cert_bytes),
        Duration::from_secs(30),
    )
    .await?;
    if up.exit_code != 0 {
        return Err(BmcError::Ssh(format!(
            "upload {} failed: {}",
            DEST_CERT,
            up.stderr.trim()
        )));
    }
    println!(
        "{}",
        format!("✓ Uploaded certificate to {}", DEST_CERT).green()
    );

    println!(
        "{}",
        "\nStep 3: Creating certificate hash symlink...".cyan()
    );
    let hash_out = run_on(
        &dst,
        &format!("openssl x509 -noout -subject_hash -in {}", DEST_CERT),
        None,
        Duration::from_secs(15),
    )
    .await?;
    let hash = hash_out.stdout.trim().to_string();
    if hash.is_empty() {
        return Err(BmcError::Ssh(format!(
            "Failed to compute subject_hash: {}",
            hash_out.stderr.trim()
        )));
    }
    println!("{}", format!("  Hash: {}", hash).yellow());

    let symlink_cmd = format!(
        "cd {dir} && IDX=0 && \
         while [ -e \"{h}.${{IDX}}\" ] && [ $IDX -lt 100 ]; do IDX=$((IDX+1)); done && \
         ln -sf ca.pem \"{h}.${{IDX}}\" && \
         echo \"Created: {h}.${{IDX}} -> ca.pem\"",
        dir = DEST_DIR,
        h = hash
    );
    let sym_out = run_on(&dst, &symlink_cmd, None, Duration::from_secs(15)).await?;
    for line in sym_out.stdout.lines() {
        println!("{}", format!("  {}", line).green());
    }
    for line in sym_out.stderr.lines() {
        println!("{}", format!("  {}", line).red());
    }

    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!(
        "{}",
        "✓ Certificate exchange completed successfully".green()
    );
    Ok(())
}

async fn cmd_mem_start(rest: &[String], state: &SharedState, ssh: &SshManager) -> Result<()> {
    {
        let s = state.read().await;
        if let Some(ref mon) = s.mem_monitor {
            if mon.running.load(Ordering::Relaxed) {
                println!(
                    "{}",
                    format!(
                        "Memory monitoring already running for service: {}",
                        mon.service
                    )
                    .yellow()
                );
                println!("Stop current monitoring with mem.stop before starting a new one");
                return Ok(());
            }
        }
    }

    let parsed = parse_opts(
        rest,
        &["--ser", "-s", "--exe", "-e", "--interval", "-i"],
        &[],
    )?;
    let servicename = parsed
        .get("--ser")
        .or_else(|| parsed.positional.first().map(String::as_str))
        .map(str::to_string);
    let exename = parsed.get("--exe").map(str::to_string);
    let interval: u64 = parsed
        .get("--interval")
        .unwrap_or("2")
        .parse()
        .map_err(|_| BmcError::InvalidArgs("Invalid --interval".to_string()))?;

    if servicename.is_none() && exename.is_none() {
        println!(
            "{}",
            "Error: Either --ser (service name) or --exe (executable name) must be provided".red()
        );
        println!("Usage: mem.start --ser servicename [--interval 2]");
        println!("   or: mem.start --exe exename [--interval 2]");
        return Ok(());
    }

    let (processname, display_name) = if let Some(ref exe) = exename {
        println!("{}", format!("Using executable name: {}", exe).cyan());
        (exe.clone(), exe.clone())
    } else {
        let svc = servicename.as_deref().unwrap();
        let remote_script = "/tmp/get_process_name.sh";
        if let Err(e) = upload_via_stdin(
            ssh,
            remote_script,
            GET_PROCESS_NAME_SH.as_bytes(),
            Duration::from_secs(30),
        )
        .await
        {
            println!(
                "{}",
                format!("Warning: Could not deploy get_process_name.sh: {}", e).yellow()
            );
        } else {
            let _ = ssh
                .exec_command(&format!("chmod +x {}", remote_script))
                .await;
        }
        let out = ssh
            .exec_command(&format!("{} '{}'", remote_script, svc))
            .await?;
        let proc_name = out.stdout.trim().to_string();
        if proc_name.is_empty() {
            println!(
                "{}",
                format!(
                    "Error: Could not determine process name for service '{}'",
                    svc
                )
                .red()
            );
            return Ok(());
        }
        (proc_name, svc.to_string())
    };

    let mut pid = ssh
        .exec_command(&format!("pgrep -x '{}' | head -n 1", processname))
        .await?
        .stdout
        .trim()
        .to_string();
    if pid.is_empty() {
        if let Some(ref svc) = servicename {
            pid = ssh
                .exec_command(&format!("systemctl show '{}' -p MainPID --value", svc))
                .await?
                .stdout
                .trim()
                .to_string();
        }
        if pid.is_empty() || pid == "0" {
            let suffix = servicename
                .as_deref()
                .map(|s| format!(" or service '{}' is not running", s))
                .unwrap_or_default();
            println!(
                "{}",
                format!("Error: Process '{}' not found{}", processname, suffix).red()
            );
            return Ok(());
        }
    }

    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{}", "  Live Memory Monitoring".cyan());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    if let Some(ref svc) = servicename {
        println!("{}{}", "Service: ".yellow(), svc);
    }
    println!("{}{}", "Process: ".yellow(), processname);
    println!("{}{}", "PID: ".yellow(), pid);
    println!("{}{} seconds", "Interval: ".yellow(), interval);
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );

    let running = Arc::new(AtomicBool::new(true));
    let samples = Arc::new(std::sync::Mutex::new(Vec::<MemSample>::new()));
    let running_bg = Arc::clone(&running);
    let samples_bg = Arc::clone(&samples);
    let ssh_bg = ssh.clone();
    let pid_bg = pid.clone();

    println!("{}", "\n✓ Monitoring started in background".green());
    println!(
        "{}",
        "Use 'mem.stop' to stop monitoring and view results\n".yellow()
    );

    let task = tokio::spawn(async move {
        let start = Instant::now();
        let mut count = 0usize;
        let cmd = format!("cat /proc/{}/statm 2>/dev/null || echo 'ERROR'", pid_bg);
        while running_bg.load(Ordering::Relaxed) {
            match ssh_bg.exec_command(&cmd).await {
                Ok(out) => {
                    let s = out.stdout.trim();
                    if s.is_empty() || s == "ERROR" {
                        println!("{}", "\n✗ Process terminated or not accessible".red());
                        running_bg.store(false, Ordering::Relaxed);
                        break;
                    }
                    let vals: Vec<&str> = s.split_whitespace().collect();
                    if vals.len() >= 2 {
                        if let (Ok(total_p), Ok(res_p)) =
                            (vals[0].parse::<u64>(), vals[1].parse::<u64>())
                        {
                            let shared_p = vals
                                .get(2)
                                .and_then(|v| v.parse::<u64>().ok())
                                .unwrap_or(0);
                            let sample = MemSample {
                                elapsed_ms: start.elapsed().as_millis() as u64,
                                total: total_p * 4096,
                                resident: res_p * 4096,
                                shared: shared_p * 4096,
                            };
                            if let Ok(mut guard) = samples_bg.lock() {
                                guard.push(sample);
                            }
                            count += 1;
                            if count % 10 == 0 {
                                use std::io::Write;
                                print!(
                                    "\r[{} samples] Total: {:>8} | Resident: {:>8} | Shared: {:>8}",
                                    count,
                                    format_bytes(sample.total),
                                    format_bytes(sample.resident),
                                    format_bytes(sample.shared)
                                );
                                let _ = std::io::stdout().flush();
                            }
                        }
                    }
                }
                Err(e) => {
                    println!(
                        "{}",
                        format!("\nError reading memory stats: {}", e).red()
                    );
                    running_bg.store(false, Ordering::Relaxed);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(interval)).await;
        }
    });

    state.write().await.mem_monitor = Some(MemMonitor {
        running,
        samples,
        task,
        service: display_name,
        pid,
    });
    Ok(())
}

async fn cmd_mem_stop(state: &SharedState) -> Result<()> {
    let mon = {
        let mut s = state.write().await;
        s.mem_monitor.take()
    };
    let Some(mon) = mon else {
        println!("{}", "No memory monitoring is currently running".yellow());
        return Ok(());
    };

    println!("{}", "\nStopping memory monitoring...".cyan());
    mon.running.store(false, Ordering::Relaxed);
    let _ = tokio::time::timeout(Duration::from_secs(5), mon.task).await;

    let data: Vec<MemSample> = mon
        .samples
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();

    if data.is_empty() {
        println!("{}", "\nNo data collected".red());
        return Ok(());
    }

    println!(
        "\n\n{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{}", "  Memory Statistics Summary".cyan());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );

    let len = data.len() as f64;
    let avg_total = data.iter().map(|d| d.total).sum::<u64>() as f64 / len;
    let max_total = data.iter().map(|d| d.total).max().unwrap_or(0);
    let min_total = data.iter().map(|d| d.total).min().unwrap_or(0);

    let avg_res = data.iter().map(|d| d.resident).sum::<u64>() as f64 / len;
    let max_res = data.iter().map(|d| d.resident).max().unwrap_or(0);
    let min_res = data.iter().map(|d| d.resident).min().unwrap_or(0);

    let avg_shared = data.iter().map(|d| d.shared).sum::<u64>() as f64 / len;
    let max_shared = data.iter().map(|d| d.shared).max().unwrap_or(0);

    let first = data.first().unwrap();
    let last = data.last().unwrap();
    let total_chg = last.total as i64 - first.total as i64;
    let res_chg = last.resident as i64 - first.resident as i64;
    let shared_chg = last.shared as i64 - first.shared as i64;

    println!("{}{}", "Service: ".yellow(), mon.service);
    println!("{}{}", "PID: ".yellow(), mon.pid);
    println!("{}{}", "Data Points Collected: ".yellow(), data.len());
    println!(
        "{}{:.1} seconds\n",
        "Monitoring Duration: ".yellow(),
        last.elapsed_ms as f64 / 1000.0
    );

    println!("{}", "Total Virtual Memory (VSZ):".green());
    println!("  Average: {}", format_bytes(avg_total as u64));
    println!("  Maximum: {}", format_bytes(max_total));
    println!("  Minimum: {}", format_bytes(min_total));
    println!(
        "  Change:  {} ({} bytes)\n",
        format_bytes_with_sign(total_chg),
        fmt_commas(total_chg)
    );

    println!("{}", "Resident Set Size (RSS):".green());
    println!("  Average: {}", format_bytes(avg_res as u64));
    println!("  Maximum: {}", format_bytes(max_res));
    println!("  Minimum: {}", format_bytes(min_res));
    println!(
        "  Change:  {} ({} bytes)\n",
        format_bytes_with_sign(res_chg),
        fmt_commas(res_chg)
    );

    println!("{}", "Shared Memory:".green());
    println!("  Average: {}", format_bytes(avg_shared as u64));
    println!("  Maximum: {}", format_bytes(max_shared));
    println!(
        "  Change:  {} ({} bytes)",
        format_bytes_with_sign(shared_chg),
        fmt_commas(shared_chg)
    );

    println!("\n{}", "Memory Usage Over Time:".cyan());
    let total_mb: Vec<f64> = data
        .iter()
        .map(|d| d.total as f64 / (1024.0 * 1024.0))
        .collect();
    let res_mb: Vec<f64> = data
        .iter()
        .map(|d| d.resident as f64 / (1024.0 * 1024.0))
        .collect();
    display_chart(&total_mb, "Total (VSZ) - MB", 20, 60);
    display_chart(&res_mb, "Resident (RSS) - MB", 20, 60);
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    Ok(())
}

async fn cmd_mem_status(state: &SharedState) {
    let s = state.read().await;
    let Some(ref mon) = s.mem_monitor else {
        println!("{}", "No memory monitoring is currently running".yellow());
        return;
    };
    if !mon.running.load(Ordering::Relaxed) {
        println!("{}", "No memory monitoring is currently running".yellow());
        return;
    }
    let count = mon.samples.lock().map(|g| g.len()).unwrap_or(0);
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{}", "  Memory Monitoring Status".cyan());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{}", "✓ Monitoring is active".green());
    println!("{}{}", "Service: ".yellow(), mon.service);
    println!("{}{}", "PID: ".yellow(), mon.pid);
    println!("{}{}", "Data points collected: ".yellow(), count);
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("\nUse 'mem.stop' to stop monitoring and view results");
}

async fn cmd_monitor_start(
    rest: &[String],
    ssh: &SshManager,
    state: &SharedState,
) -> Result<()> {
    let parsed = parse_opts(rest, &["--ser", "-s", "--interval", "-i"], &[])?;
    let svc = parsed
        .get("--ser")
        .or_else(|| parsed.positional.first().map(String::as_str))
        .unwrap_or("");
    if svc.is_empty() {
        println!("{}", "Please specify a service name".red());
        return Ok(());
    }
    let interval: u64 = parsed
        .get("--interval")
        .unwrap_or("5")
        .parse()
        .map_err(|_| BmcError::InvalidArgs("Invalid --interval".to_string()))?;

    if let Some(ref existing) = state.read().await.service_monitor {
        println!(
            "{}",
            format!("Already monitoring service: {}", existing.service).yellow()
        );
        println!("Stop current monitoring with ro.monitor.stop before starting a new one");
        return Ok(());
    }

    let sanitized: String = svc
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let pid_file = format!("/tmp/monitor_{}.pid", sanitized);
    let ts = now_millis();
    let log_file = format!("/tmp/monitor_{}_{}.csv", sanitized, ts);
    let remote_monitor_script = format!("/tmp/service_monitor_{}.sh", ts);
    let remote_gpn_script = "/tmp/get_process_name.sh";

    println!("{}", "Checking for existing monitoring processes...".cyan());
    let pre_cleanup = format!(
        "PIDS=$(ps | grep 'service_monitor.*{san}' | grep -v grep | awk '{{print $1}}');\n\
         if [ -n \"$PIDS\" ]; then\n\
           echo \"Stopping $(echo $PIDS | wc -w) old monitoring process(es)\";\n\
           for pid in $PIDS; do kill $pid 2>/dev/null; done;\n\
           sleep 1;\n\
         fi;\n\
         rm -f {pid} /tmp/service_monitor_*.sh /tmp/get_process_name.sh /tmp/monitor_{san}_*.csv /tmp/monitor_debug_*.log 2>/dev/null;\n\
         echo 'Cleanup complete'",
        san = sanitized,
        pid = pid_file
    );
    if let Ok(out) = ssh.exec_command(&pre_cleanup).await {
        let t = out.stdout.trim();
        if t.contains("Stopping") {
            println!("{}", format!("  {}", t).yellow());
        }
    }

    upload_via_stdin(
        ssh,
        remote_gpn_script,
        GET_PROCESS_NAME_SH.as_bytes(),
        Duration::from_secs(30),
    )
    .await?;
    upload_via_stdin(
        ssh,
        &remote_monitor_script,
        SERVICE_MONITOR_SH.as_bytes(),
        Duration::from_secs(30),
    )
    .await?;
    ssh.exec_command(&format!(
        "chmod +x {} {}",
        remote_gpn_script, remote_monitor_script
    ))
    .await?;

    let start_cmd = format!(
        "nohup {} '{}' '{}' {} '{}' '{}' > /dev/null 2>&1 < /dev/null &",
        remote_monitor_script, svc, log_file, interval, pid_file, remote_gpn_script
    );
    ssh.exec_command(&start_cmd).await?;

    println!("{}", "Starting monitoring process...".cyan());
    tokio::time::sleep(Duration::from_secs(3)).await;

    let verify_cmd = format!(
        "if [ -f {p} ]; then \
           MONITOR_PID=$(cat {p}); \
           if kill -0 $MONITOR_PID 2>/dev/null; then \
             echo 'RUNNING'; \
           else \
             echo 'PID_FILE_EXISTS_BUT_PROCESS_DEAD'; \
           fi; \
         else \
           echo 'PID_FILE_NOT_FOUND'; \
         fi",
        p = pid_file
    );
    let verify_res = ssh.exec_command(&verify_cmd).await?.stdout.trim().to_string();

    if verify_res.contains("RUNNING") {
        let log_check = ssh
            .exec_command(&format!(
                "test -f {l} && (wc -l {l}; tail -2 {l}) || echo '0'",
                l = log_file
            ))
            .await?
            .stdout;
        let mut line_count: usize = log_check
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);

        let not_running = log_check.contains(",N/A,0,0,0,0,0,stopped")
            || log_check.contains(",N/A,0,0,0,0,0,not_running");

        if line_count < 2 {
            println!(
                "{}",
                "⚠ Monitoring process started but log file not yet populated".yellow()
            );
            println!("{}", "  Waiting for first data entry...".yellow());
            tokio::time::sleep(Duration::from_secs(interval + 1)).await;
            let recheck = ssh
                .exec_command(&format!(
                    "test -f {l} && wc -l {l} || echo '0'",
                    l = log_file
                ))
                .await?
                .stdout;
            line_count = recheck
                .split_whitespace()
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
        }

        println!(
            "{}",
            format!("✓ Monitoring started successfully for service: {}", svc).green()
        );
        println!("{}", format!("  Interval: {} seconds", interval).cyan());
        println!("{}", format!("  Log file: {}", log_file).cyan());
        println!("{}", format!("  PID file: {}", pid_file).cyan());
        println!(
            "{}",
            format!("  Data entries: {}", line_count.saturating_sub(1)).cyan()
        );

        if not_running {
            println!(
                "{}",
                format!(
                    "  ⚠ Warning: Target service '{}' is not currently running",
                    svc
                )
                .yellow()
            );
            println!(
                "{}",
                "     Monitoring will show 'stopped' or 'not_running' until the service starts"
                    .yellow()
            );
        }

        println!(
            "{}",
            "\nUse 'ro.monitor.stop' to stop monitoring and view results".yellow()
        );

        state.write().await.service_monitor = Some(ServiceMonitor {
            service: svc.to_string(),
            log_file,
            pid_file,
        });
    } else {
        println!("{}", "✗ Failed to start monitoring".red());
        println!("{}", format!("  Verification result: {}", verify_res).red());

        if let Ok(dbg) = ssh
            .exec_command("ls -la /tmp/monitor_* 2>&1 | tail -10")
            .await
        {
            println!("{}", format!("  Files in /tmp:\n{}", dbg.stdout).yellow());
        }
        if let Ok(dlog) = ssh
            .exec_command("ls /tmp/monitor_debug_*.log 2>/dev/null | tail -1 | xargs cat 2>/dev/null || echo 'No debug log found'")
            .await
        {
            println!("{}", format!("  Debug log:\n{}", dlog.stdout).yellow());
        }

        println!("{}", "\nCleaning up failed monitoring attempt...".cyan());
        let fail_cleanup = format!(
            "if [ -f {p} ]; then DEAD_PID=$(cat {p}); kill $DEAD_PID 2>/dev/null; rm -f {p}; fi; \
             rm -f /tmp/service_monitor_*.sh /tmp/get_process_name.sh /tmp/monitor_debug_{s}.log 2>/dev/null; \
             echo 'Cleanup done'",
            p = pid_file,
            s = sanitized
        );
        if let Ok(out) = ssh.exec_command(&fail_cleanup).await {
            println!("{}", format!("  {}", out.stdout.trim()).green());
        }
    }

    Ok(())
}

async fn cmd_monitor_stop(ssh: &SshManager, state: &SharedState) -> Result<()> {
    let mon = {
        let mut s = state.write().await;
        s.service_monitor.take()
    };
    let Some(mon) = mon else {
        println!("{}", "No active monitoring session".yellow());
        return Ok(());
    };

    println!(
        "{}",
        format!("Stopping monitoring for: {}", mon.service).cyan()
    );
    let stop_cmd = format!(
        "test -f {p} && kill $(cat {p}) 2>/dev/null; rm -f {p}",
        p = mon.pid_file
    );
    let _ = ssh.exec_command(&stop_cmd).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let log_content = ssh
        .exec_raw(
            &format!("cat {}", mon.log_file),
            None,
            Duration::from_secs(60),
        )
        .await?
        .stdout;

    if log_content.is_empty() {
        println!("{}", "No monitoring data collected".red());
    } else {
        display_monitoring_results(&log_content, &mon.service);
        let local_file = format!(
            "monitor_{}_{}.csv",
            mon.service.replace(".service", ""),
            now_millis()
        );
        tokio::fs::write(&local_file, &log_content).await?;
        println!(
            "{}",
            format!("\n✓ Monitoring data saved to: {}", local_file).green()
        );
    }

    let _ = ssh
        .exec_command(&format!(
            "rm -f {} /tmp/service_monitor_*.sh",
            mon.log_file
        ))
        .await;
    cmd_monitor_cleanup(ssh, state).await?;
    Ok(())
}

async fn cmd_monitor_cleanup(ssh: &SshManager, state: &SharedState) -> Result<()> {
    println!("{}", "Cleaning up all monitoring processes...".cyan());
    let list = ssh
        .exec_command("ps | grep 'service_monitor' | grep -v grep")
        .await?
        .stdout;
    if list.trim().is_empty() {
        println!("{}", "✓ No monitoring processes found".green());
        state.write().await.service_monitor = None;
        return Ok(());
    }

    println!("{}", "Found monitoring processes:".yellow());
    println!("{}", list);

    let _ = ssh
        .exec_command(
            "ps | grep 'service_monitor' | grep -v grep | awk '{print $1}' | xargs kill 2>/dev/null; \
             sleep 1; \
             ps | grep 'service_monitor' | grep -v grep | awk '{print $1}' | xargs kill -9 2>/dev/null",
        )
        .await;

    let rm_out = ssh
        .exec_command(
            "rm -f /tmp/monitor_*.pid /tmp/service_monitor_*.sh /tmp/get_process_name.sh /tmp/monitor_debug_*.log /tmp/monitor_*.csv 2>/dev/null; \
             echo 'Removed PID files, scripts, debug logs, and CSV files'",
        )
        .await?;
    println!("{}", "\n✓ Cleanup complete".green());
    println!("{}", rm_out.stdout.cyan());

    let rem: usize = ssh
        .exec_command("ps | grep 'service_monitor' | grep -v grep | wc -l")
        .await?
        .stdout
        .trim()
        .parse()
        .unwrap_or(0);
    if rem > 0 {
        println!(
            "{}",
            format!(
                "⚠ Warning: {} process(es) still running (may require manual cleanup)",
                rem
            )
            .yellow()
        );
    } else {
        println!("{}", "✓ All monitoring processes stopped".green());
    }
    state.write().await.service_monitor = None;
    Ok(())
}

async fn cmd_monitor_status(ssh: &SshManager, state: &SharedState) -> Result<()> {
    let (service, log_file, pid_file) = {
        let s = state.read().await;
        let Some(ref mon) = s.service_monitor else {
            println!("{}", "No active monitoring session".yellow());
            return Ok(());
        };
        (
            mon.service.clone(),
            mon.log_file.clone(),
            mon.pid_file.clone(),
        )
    };

    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{}", "  Active Monitoring Session".cyan());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!("{}{}", "Service: ".yellow(), service);
    println!("{}{}", "Log file: ".yellow(), log_file);
    println!("{}{}", "PID file: ".yellow(), pid_file);

    let check = ssh
        .exec_command(&format!(
            "test -f {p} && ps -p $(cat {p}) > /dev/null && echo 'RUNNING' || echo 'STOPPED'",
            p = pid_file
        ))
        .await?
        .stdout;

    if check.contains("RUNNING") {
        println!("{}{}", "Status: ".green(), "● Running".green());
        let tail = ssh
            .exec_command(&format!("tail -n 5 {}", log_file))
            .await?
            .stdout;
        println!("{}", "\nRecent data (last 5 entries):".cyan());
        println!("{}", tail);
    } else {
        println!("{}{}", "Status: ".red(), "● Stopped".red());
    }
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    Ok(())
}

struct CsvPoint {
    timestamp: String,
    cpu: f64,
    mem: f64,
    rss: u64,
    vsz: u64,
}

fn display_monitoring_results(csv: &str, service_name: &str) {
    let lines: Vec<&str> = csv.lines().collect();
    if lines.len() < 2 {
        println!("{}", "Insufficient data collected".red());
        return;
    }

    let mut points = Vec::new();
    let mut process_name = "unknown".to_string();

    for (idx, line) in lines.iter().enumerate().skip(1) {
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() >= 9 {
            if idx == 1 {
                process_name = parts[1].to_string();
            }
            let mem_s = parts[5].trim_end_matches('%');
            let cpu_s = parts[8].trim_end_matches('%');
            if let (Ok(cpu), Ok(mem), Ok(vsz)) = (
                cpu_s.parse::<f64>(),
                mem_s.parse::<f64>(),
                parts[6].parse::<u64>(),
            ) {
                points.push(CsvPoint {
                    timestamp: parts[0].to_string(),
                    cpu,
                    mem,
                    rss: 0,
                    vsz,
                });
            }
        } else if parts.len() >= 8 {
            if let (Ok(cpu), Ok(mem), Ok(rss), Ok(vsz)) = (
                parts[2].parse::<f64>(),
                parts[3].parse::<f64>(),
                parts[4].parse::<u64>(),
                parts[5].parse::<u64>(),
            ) {
                points.push(CsvPoint {
                    timestamp: parts[0].to_string(),
                    cpu,
                    mem,
                    rss,
                    vsz,
                });
            }
        }
    }

    if points.is_empty() {
        println!("{}", "No valid data points collected".red());
        return;
    }

    println!(
        "\n{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
    println!(
        "{}",
        format!("  Monitoring Results for: {}", service_name).cyan()
    );
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );

    let n = points.len() as f64;
    let avg_cpu = points.iter().map(|d| d.cpu).sum::<f64>() / n;
    let max_cpu = points.iter().map(|d| d.cpu).fold(0.0_f64, f64::max);
    let avg_mem = points.iter().map(|d| d.mem).sum::<f64>() / n;
    let max_mem = points.iter().map(|d| d.mem).fold(0.0_f64, f64::max);
    let avg_rss = (points.iter().map(|d| d.rss).sum::<u64>() as f64 / n) as u64;
    let max_rss = points.iter().map(|d| d.rss).max().unwrap_or(0);

    println!("{}{}", "Process Name: ".yellow(), process_name);
    println!("{}{}", "Data Points: ".yellow(), points.len());
    println!(
        "{}{} to {}\n",
        "Duration: ".yellow(),
        points.first().unwrap().timestamp,
        points.last().unwrap().timestamp
    );

    println!("{}", "CPU Usage:".green());
    println!("  Average: {:.2}%", avg_cpu);
    println!("  Maximum: {:.2}%\n", max_cpu);

    println!("{}", "Memory Usage:".green());
    println!("  Average: {:.2}% ({} MB)", avg_mem, avg_rss / 1024);
    println!("  Maximum: {:.2}% ({} MB)", max_mem, max_rss / 1024);

    println!("\n{}", "Resource Usage Over Time:".cyan());
    let cpus: Vec<f64> = points.iter().map(|d| d.cpu).collect();
    let vszs: Vec<f64> = points.iter().map(|d| d.vsz as f64 / 1024.0).collect();
    display_chart(&cpus, "CPU Usage - %", 20, 30);
    display_chart(&vszs, "Memory Usage - MB", 20, 30);
    println!(
        "{}",
        "═══════════════════════════════════════════════════════".cyan()
    );
}

async fn cmd_statistics(rest: &[String], ssh: &SshManager) -> Result<()> {
    let max_items: usize = rest
        .first()
        .map(String::as_str)
        .unwrap_or("10")
        .parse()
        .map_err(|_| BmcError::InvalidArgs("Usage: ro.statistics [max_items]".to_string()))?;

    println!(
        "\n{}",
        "═══════════════════════════════════════════════════════════════".cyan()
    );
    println!("{}", "                    SYSTEM STATISTICS".cyan());
    println!(
        "{}",
        "═══════════════════════════════════════════════════════════════".cyan()
    );

    let top_cmd = format!(
        "top -bn1 | grep -v 'top -' | grep -v 'Mem:' | grep -v 'CPU:' | grep -v 'Load' | grep -E '^\\s*[0-9]+' | head -n {}",
        max_items
    );

    // 1. Memory
    println!(
        "\n{}",
        format!("1. Memory Usage by Process (Top {})", max_items).yellow()
    );
    println!(
        "{}",
        "───────────────────────────────────────────────────────────────".yellow()
    );
    let top_out = ssh.exec_command(&top_cmd).await?.stdout;
    let mut mem_procs: Vec<(String, String, f64)> = Vec::new();
    let mut cpu_procs: Vec<(String, f64)> = Vec::new();
    for line in top_out.lines() {
        let parts = split_ws_n(line.trim(), 9);
        if parts.len() >= 9 {
            if let Ok(vsz_kb) = parts[4].parse::<u64>() {
                mem_procs.push((
                    parts[0].to_string(),
                    parts[8].to_string(),
                    vsz_kb as f64 / 1024.0,
                ));
            }
            if let Ok(cpu) = parts[7].trim_end_matches('%').parse::<f64>() {
                cpu_procs.push((parts[8].to_string(), cpu));
            }
        }
    }

    if mem_procs.is_empty() {
        println!("{}", "No process data available".red());
    } else {
        mem_procs.sort_by(|a, b| b.2.total_cmp(&a.2));
        mem_procs.truncate(max_items);
        let max_mem = mem_procs.iter().map(|p| p.2).fold(1.0_f64, f64::max);
        let max_len = mem_procs.iter().map(|p| p.1.len()).max().unwrap_or(10).min(50);
        for (id, pname, mb) in &mem_procs {
            let label = trunc_name(&format!("{} {}", id, pname), max_len);
            let bar_len = ((mb / max_mem) * 50.0) as usize;
            let bar = "█".repeat(bar_len);
            println!("{:<50} │ {} {:.2} MB", label, bar, mb);
        }
        println!("                               └{}>", "─".repeat(50));
        println!("                                Memory Usage (MB)");
    }

    // 2. CPU
    println!(
        "\n{}",
        format!("2. CPU Usage by Process (Top {})", max_items).yellow()
    );
    println!(
        "{}",
        "───────────────────────────────────────────────────────────────".yellow()
    );
    if cpu_procs.is_empty() {
        println!("{}", "No process data available".red());
    } else {
        cpu_procs.sort_by(|a, b| b.1.total_cmp(&a.1));
        cpu_procs.truncate(max_items);
        let max_cpu = cpu_procs.iter().map(|p| p.1).fold(1.0_f64, f64::max);
        let max_len = cpu_procs.iter().map(|p| p.0.len()).max().unwrap_or(10).min(50);
        for (pname, cpu) in &cpu_procs {
            let label = trunc_name(pname, max_len);
            let bar_len = ((cpu / max_cpu) * 50.0) as usize;
            let bar = "█".repeat(bar_len);
            println!("{:<50} │ {} {:.1}%", label, bar, cpu);
        }
        println!("                               └{}>", "─".repeat(50));
        println!("                                CPU Usage (%)");
    }

    // 3. Disk
    println!(
        "\n{}",
        format!("3. Disk Usage by Binary in /usr/bin (Top {})", max_items).yellow()
    );
    println!(
        "{}",
        "───────────────────────────────────────────────────────────────".yellow()
    );
    let du_out = ssh
        .exec_command(&format!(
            "du -b /usr/bin/* 2>/dev/null | sort -rn | head -n {}",
            max_items
        ))
        .await?
        .stdout;
    let mut bins: Vec<(String, u64)> = Vec::new();
    for line in du_out.lines() {
        let parts = split_ws_n(line.trim(), 2);
        if parts.len() >= 2 {
            if let Ok(sz) = parts[0].parse::<u64>() {
                let bname = parts[1].rsplit('/').next().unwrap_or(parts[1]).to_string();
                bins.push((bname, sz));
            }
        }
    }
    if bins.is_empty() {
        println!("{}", "No binary data available".red());
    } else {
        let max_sz = bins.iter().map(|b| b.1).max().unwrap_or(1).max(1) as f64;
        let max_len = bins.iter().map(|b| b.0.len()).max().unwrap_or(10).min(50);
        for (bname, sz) in &bins {
            let label = trunc_name(bname, max_len);
            let bar_len = ((*sz as f64 / max_sz) * 50.0) as usize;
            let bar = "█".repeat(bar_len);
            println!("{:<50} │ {} {}", label, bar, format_bytes(*sz));
        }
        println!("                               └{}>", "─".repeat(50));
        println!("                                Disk Usage");
    }

    Ok(())
}

fn display_chart(values: &[f64], label: &str, height: usize, width: usize) {
    if values.is_empty() || height < 2 || width == 0 {
        return;
    }

    let max = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let min = values.iter().copied().fold(f64::INFINITY, f64::min);
    let mut range = max - min;
    if range == 0.0 {
        range = 1.0;
    }

    let normalized: Vec<usize> = values
        .iter()
        .map(|v| (((v - min) / range) * (height - 1) as f64) as usize)
        .collect();

    let step = (values.len() / width).max(1);
    let jump_threshold = range * 0.10;
    let mut jump_indices = Vec::new();
    let mut jump_labels = Vec::new();

    for i in 1..values.len() {
        let diff = values[i] - values[i - 1];
        if diff.abs() >= jump_threshold {
            let col_pos = i / step;
            if col_pos < width {
                jump_indices.push(col_pos);
                let diff_bytes = (diff * 1024.0 * 1024.0) as i64;
                let prefix = if diff >= 0.0 { "+" } else { "" };
                jump_labels.push(format!("{}{} bytes", prefix, fmt_commas(diff_bytes)));
            }
        }
    }

    println!();
    println!("{:<8}", label);
    println!("{}", "─".repeat(width + 20).cyan());

    let cols_limit = values.len().min(width);
    for row in (0..height).rev() {
        let val_at_row = min + (range * row as f64 / (height - 1) as f64);
        print!("{:6.1} │", val_at_row);
        let mut col = 0;
        while col < cols_limit {
            if normalized[col] == row {
                print!("{}", "●".green());
            } else if normalized[col] > row {
                print!("{}", "│".green());
            } else {
                print!(" ");
            }
            col += step;
        }
        println!();
    }

    let axis_len = width.min(values.len() / step);
    println!("       └{}>", "─".repeat(axis_len));

    if !jump_indices.is_empty() {
        print!("        ");
        let mut last_pos = 0usize;
        for (i, &pos) in jump_indices.iter().enumerate() {
            for _ in last_pos..pos {
                print!(" ");
            }
            print!("{}", (i + 1).to_string().yellow());
            last_pos = pos + 1;
        }
        println!();
    }

    println!("        {:<width$}", "Time →", width = width);

    if !jump_indices.is_empty() {
        println!();
        println!("{}", "Memory Jumps Detected:".yellow());
        for (i, lbl) in jump_labels.iter().enumerate() {
            println!("{}", format!("  [{}] {}", i + 1, lbl).yellow());
        }
    }
    println!();
}

fn print_remote_help() {
    println!("{}", "\n=== REMOTE COMMANDS HELP ===\n".cyan());
    println!("{}", "BASIC FILE OPERATIONS:".yellow());
    println!("  ro.ls <path>                          - List directory contents");
    println!("  ro.mv <source> <dest>                 - Move/rename file");
    println!("  ro.rm <filepath>                      - Remove file");
    println!("  ro.cat <filepath>                     - Display file contents");
    println!("  ro.vi <filepath>                      - Edit remote file locally with vi");
    println!("  ro.download <remote> [--local <p>]    - Download file from BMC");
    println!("  ro.fetch <remote> [--dest <p>]        - Fetch file from BMC");
    println!("  ro.makefile <path> <content>          - Create file with content");
    println!("  ro.digest <filepath>                  - Calculate file checksum");
    println!("  ro.upload.exec -l <local> [-r <rem>] [-a <args>] [-bg]\n");

    println!("{}", "SEARCH OPERATIONS:".yellow());
    println!("  ro.find <filename> [--path <dir>]     - Find files by name");
    println!("  ro.grep <pattern> [--path <dir>]      - Search for pattern in files");
    println!("  ro.running <pattern>                  - Find running processes\n");

    println!("{}", "SYSTEM & CERTS:".yellow());
    println!("  ro.cmd <command>                      - Execute remote command");
    println!("  ro.date.get / ro.date.set / ro.date.sync");
    println!("  ro.ping <ip>                          - Ping remote host");
    println!("  cert.exchange --ip <host> [--port 22] [--user root] [--password <pw>]");
    println!("  reboot                                - Reboot the system\n");

    println!("{}", "MEMORY MONITORING:".yellow());
    println!("  mem.start <service> [--exe <name>] [--interval <seconds>]");
    println!("  mem.stop                              - Stop monitoring and show results");
    println!("  mem.status                            - Check monitoring status\n");

    println!("{}", "SERVICE MONITORING:".yellow());
    println!("  ro.monitor.start <service> [--interval <seconds>]");
    println!("  ro.monitor.stop                       - Stop monitoring and display results");
    println!("  ro.monitor.status                     - Check monitoring status");
    println!("  ro.monitor.cleanup                    - Stop all monitoring processes\n");

    println!("{}", "STATISTICS & GRAPHS:".yellow());
    println!("  ro.statistics [max_items]             - Display system statistics graphs\n");
}

// ── Helpers ─────────────────────────────────────────────────────────────────

fn require_arg<'a>(args: &'a [String], idx: usize, usage: &str) -> Result<&'a str> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| BmcError::InvalidArgs(format!("Usage: {}", usage)))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(p)
}

fn trunc_name(s: &str, max_len: usize) -> String {
    if s.len() > max_len && max_len >= 3 {
        format!("{}...", &s[..max_len - 3])
    } else {
        s.to_string()
    }
}

/// Split `s` on whitespace into at most `n` parts (like Java `String.split("\\s+", n)`).
fn split_ws_n(s: &str, n: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s.trim_start();
    while !rest.is_empty() {
        if out.len() + 1 == n {
            out.push(rest);
            break;
        }
        match rest.find(char::is_whitespace) {
            Some(idx) => {
                out.push(&rest[..idx]);
                rest = rest[idx..].trim_start();
            }
            None => {
                out.push(rest);
                break;
            }
        }
    }
    out
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    const UNITS: &[&str] = &["KB", "MB", "GB", "TB", "PB", "EB"];
    let mut val = bytes as f64 / 1024.0;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    format!("{:.2} {}", val, UNITS[idx])
}

fn format_bytes_with_sign(bytes: i64) -> String {
    let sign = if bytes >= 0 { "+" } else { "-" };
    format!("{}{}", sign, format_bytes(bytes.unsigned_abs()))
}

fn fmt_commas(n: i64) -> String {
    let sign = if n < 0 { "-" } else { "" };
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    for (i, ch) in digits.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    format!("{}{}", sign, out.chars().rev().collect::<String>())
}

struct ParsedOpts {
    values: Vec<(String, String)>,
    flags: Vec<String>,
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

    fn flag(&self, canonical: &str) -> bool {
        self.flags.iter().any(|f| f == canonical)
    }
}

/// Option pairs are grouped as `[long, short, long, short, ...]`.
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
    let mut flags = Vec::new();
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if let Some(canon) = canonical_for(tok, flag_pairs) {
            flags.push(canon);
            i += 1;
        } else if let Some(canon) = canonical_for(tok, value_pairs) {
            let val = args
                .get(i + 1)
                .ok_or_else(|| BmcError::InvalidArgs(format!("{} requires a value", tok)))?;
            values.push((canon, val.clone()));
            i += 2;
        } else {
            positional.push(args[i].clone());
            i += 1;
        }
    }
    Ok(ParsedOpts {
        values,
        flags,
        positional,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_opts_handles_aliases_flags_and_positionals() {
        let args: Vec<String> = vec![
            "-l",
            "/tmp/a.sh",
            "-bg",
            "--args",
            "x y",
            "extra",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_opts(
            &args,
            &["--local", "-l", "--args", "-a"],
            &["--background", "-bg"],
        )
        .unwrap();
        assert_eq!(parsed.get("--local"), Some("/tmp/a.sh"));
        assert_eq!(parsed.get("--args"), Some("x y"));
        assert!(parsed.flag("--background"));
        assert_eq!(parsed.positional, vec!["extra"]);
    }

    #[test]
    fn split_ws_n_keeps_trailing_command_together() {
        let line = "  123 1 root S 4560 1% 0 0% /usr/bin/bmcweb --port 443";
        let parts = split_ws_n(line, 9);
        assert_eq!(parts.len(), 9);
        assert_eq!(parts[0], "123");
        assert_eq!(parts[4], "4560");
        assert_eq!(parts[7], "0%");
        assert_eq!(parts[8], "/usr/bin/bmcweb --port 443");
    }

    #[test]
    fn byte_formatting_and_commas() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.00 KB");
        assert_eq!(format_bytes_with_sign(-2048), "-2.00 KB");
        assert_eq!(fmt_commas(1_234_567), "1,234,567");
        assert_eq!(fmt_commas(-42_000), "-42,000");
    }
}

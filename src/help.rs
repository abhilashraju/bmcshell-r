//! The `help` command: the command overview and per-command details.

use colored::Colorize;

use crate::arg_specs::{self, ArgKind};
use crate::completer::is_known_command;

/// The overview shown by a bare `help`. Command lines are indented four spaces and may be
/// followed, after two or more spaces, by a description; other lines are section headings.
const HELP_LINES: &[&str] = &[
    "  Session & Config:",
    "    machine <host> (m)       Set target BMC hostname/IP",
    "    machines [filter] (ms)   List/select machines from `machines` file",
    "    username <user>          Set BMC username (default: service)",
    "    password <pw>            Set BMC password (or use BMC_PASSWORD env)",
    "    overrideport <port|none> Override Redfish port",
    "    scheme <https|http>      Set HTTP scheme",
    "    sshport <port>           Set SSH port (default: 22)",
    "    tls-insecure <bool>      Allow self-signed TLS certs (default: false)",
    "    display_session          Show current session settings",
    "    lastcurl                 Print equivalent curl command",
    "    display                  Show current endpoint/machine selection menu",
    "    redirect <file>          Redirect command output to a file",
    "    closeredirected          Close active output redirection",
    "    sleep <seconds>          Pause execution",
    "    shellhome/webroot/schemaroot/yamlroot/interfaceroot <path>",
    "    setdebuglevel <level>    Set debug level",
    "  Redfish & GraphQL:",
    "    token                    Authenticate and store X-Auth-Token",
    "    get <path> [-d json] [-o file]  Redfish GET",
    "    post <path> [json|@file] Redfish POST",
    "    postFile <path> <file> [ct]     Redfish POST binary file",
    "    post_with_type <p> <d> <ct>     Redfish POST with Content-Type",
    "    patch <path> <json>      Redfish PATCH",
    "    delete <path>            Redfish DELETE",
    "    apis                     Fetch /redfish/v1 and open link menu",
    "    s <idx> [-d json] [-f file] [-p] [-o out]  Select menu item",
    "    select_all / select_recur / seq <i1,i2,...>",
    "    graphql <q> [--var k=v] [--endpoint /graphql]",
    "    subscribe <ip> [-p port] [-t target] / delete_subscribe <id> / event_filters <f>",
    "    rf.index_uris [max] / rf.search <pattern>",
    "  SSH & Remote OS:",
    "    ssh / sshkeysetup        Interactive PTY shell / install local SSH pubkey",
    "    cmd <command...> (ro.cmd) Execute remote command via SSH",
    "    ro.ls (ls) / ro.mv (mv) / ro.rm (rm) / ro.cat (cat) / ro.vi (vi)",
    "    ro.download (download) / ro.fetch (fetch) / ro.makefile / ro.digest",
    "    ro.find (find) / ro.grep (grep) / ro.running (running) / ro.ping / reboot",
    "    ro.date.get / ro.date.set / ro.date.sync",
    "    ro.upload.exec / cert.exchange / ro.statistics [max] / remote.help",
    "    mem.start / mem.stop / mem.status",
    "    ro.monitor.start / ro.monitor.stop / ro.monitor.status / ro.monitor.cleanup",
    "    os / persistent_data     Show BMC OS release or bmcweb persistent data",
    "    list-ssh-sessions / select-ssh-session / active-ssh-session / ssh-clear-sessions",
    "  D-Bus (busctl):",
    "    bs.list / bs.search <q> / bs.tree <svc|*> / bs.introspect <svc> <path>",
    "    bs.managed_objects <svc> <path> / bs.object <obj> <ifaces>",
    "    bs.subtree / bs.subtreepaths / bs.associatedsubtreepaths <obj> <depth> <ifaces>",
    "    bs.find-interface <iface> / bs.find-interface.cancel / bs.serial_number",
    "    bs.call / bs.property / bs.setproperty / bs.emit_signal",
    "    bs.monitor.start [--capture] / bs.monitor.stop / bs.monitor.diagram / bs.monitor.stats / bs.monitor.clear / bs.monitor.export",
    "  System, Service, Journal, Kernel, Proc, DeviceTree & SysCtl:",
    "    service.list / service / service.show / service.start / service.stop / service.restart / service.enable / service.disable",
    "    journal.list / journal.start / journal.stop / journal.clear / journal.service / kernel.* / proc.* / sys.*",
    "    dt.list / dt.node / dt.show / dt.search / dt.compatible / dt.tree / dt.prop / dt.grep / dt.detail / dt.compare / dt.cache.clear",
    "    sysctl.* (53 kernel/network/socket parameters — run `sysctl.help`)",
    "  Hardware, VPD, PLDM, RBMC & DataSync:",
    "    i2c.* (46 bus/register/EEPROM/driver commands — run `i2c.help`)",
    "    vpd.* (20 inventory/location/PCIe/cable commands — run `vpd.help`)",
    "    pldmtool <subcmd> / rbmc.* (11) / datasync.* (11)",
    "  Network (130 commands):",
    "    arp.* / ip.* / nc.* / lldp.* / net.* / ethtool.* / tcpdump.* / ping / route / ifconfig / netstat",
    "  TPM2 & OpenSSL (118 commands):",
    "    tpm2.* (62 commands — run `tpm2.help`) / ssl.* (48 remote + 8 local)",
    "  Install, Dump Offload, Console, AI, Validator & Search:",
    "    install.* / fu / dump.*.offload / dump.extract / console-* (cc/ci/cs/ce)",
    "    scr.* / x <script> / c / q / explain / ai.* / rf.validate* / search <pat>",
    "  Redfish Suites (agg, acct, cert, dump, pel, obmc, vmi):",
    "    agg.* / acct.* / cert.* / dump.* / pel.* / obmc.* / vmi.*",
    "  Scripts & General:",
    "    r <file> [args...]       Run script from shellhome ($1, $2...)",
    "    repeat <file> <n> [args] / repeatpar <file> <n> [args]",
    "    save <file> <n>          Save last n commands to script in shellhome",
    "    list                     List files in shellhome",
    "    system <cmd...>          Run local OS shell command",
    "    whoami / help (?) / clear / exit / quit",
];

/// Usage lines for commands that spell one out in their argument errors.
const USAGE: &[(&str, &str)] = &[
    ("agg.source.add", "agg.source.add --hostname <url>"),
    ("agg.source.get", "agg.source.get --id <id>"),
    ("ai.pull-model", "ai.pull-model <model>"),
    ("ai.set-model", "ai.set-model <model>"),
    ("arping-custom", "arping-custom <args...>"),
    ("as.delete_session", "as.delete_session <id>"),
    ("as.password_expire", "as.password_expire <user>"),
    ("as.verify_secret_key", "as.verify_secret_key <totp>"),
    ("bs.call", "bs.call <service> <path> <iface> <method> [<signature> <args>]"),
    ("bs.find-interface", "bs.find-interface <interface>"),
    ("bs.introspect", "bs.introspect <service> <path>"),
    ("bs.managed_objects", "bs.managed_objects <service> <path>"),
    ("bs.object", "bs.object <obj_path> <iface1,iface2,...>"),
    ("bs.property", "bs.property <service> <path> <iface> <prop>"),
    ("bs.search", "bs.search <substring>"),
    ("bs.setproperty", "bs.setproperty <service> <path> <iface> <prop> <sig> <args>"),
    ("bs.tree", "bs.tree <service|*>"),
    ("cert.exchange", "cert.exchange --ip <host> [--port 22] [--user root] [--password <pw>]"),
    ("cmd", "cmd <command...>"),
    ("datasync.custom", "datasync.custom <args...>"),
    ("dt.compare", "dt.compare --nodes node1,node2"),
    ("dt.grep", "dt.grep --pattern <pat> [--property <prop>]"),
    ("dt.prop", "dt.prop --node <node> --property <prop>"),
    ("dt.search", "dt.search --pattern <pattern>"),
    ("dump.bmc.delete", "dump.bmc.delete <id>"),
    ("dump.bmc.list", "dump.bmc.list [--json]"),
    ("dump.bmc.offload", "dump.bmc.offload [<id>] [--filename <file>]  (no id: pick from a table)"),
    ("dump.bmc.info", "dump.bmc.info <id>"),
    ("dump.extract", "dump.extract <filename>"),
    ("dump.system.info", "dump.system.info <id>"),
    ("dump.system.list", "dump.system.list [--json]"),
    ("dump.system.offload", "dump.system.offload [<id>] [--filename <file>]  (no id: pick from a table)"),
    ("fu", "fu --file <image.tar> [--no-wait] [--timeout 1800]"),
    ("graphql", "graphql <query> [--var k=v ...] [--endpoint /graphql]"),
    ("i2c.setBlock", "i2c.setBlock <bus> <dev> <reg> <v1> [v2...]"),
    ("i2c.transferWrite", "i2c.transferWrite <bus> <slaveAddr> <bytes...>"),
    ("install.fromFile", "install.fromFile --path /tmp/foo.tar"),
    ("install.image", "install.image --tag <imageTag>"),
    ("install.scp", "install.scp --path <local_file>"),
    ("ip.custom", "ip.custom <args...>"),
    ("lldp.custom", "lldp.custom <cmd...>"),
    ("mem.start", "mem.start --ser servicename [--interval 2]"),
    ("nc.custom", "nc.custom <args...>"),
    ("pel.createdBy", "pel.createdBy <pattern>"),
    ("rbmc.custom", "rbmc.custom <command...>"),
    ("ro.download", "ro.download <remote> [--local <path>]"),
    ("ro.fetch", "ro.fetch <remote> [--dest <path>]"),
    ("ro.find", "ro.find <name> [--path <dir>]"),
    ("ro.grep", "ro.grep <pattern> [--path <dir>]"),
    ("ro.makefile", "ro.makefile <path> <content>"),
    ("ro.statistics", "ro.statistics [max_items]"),
    ("ro.upload.exec", "ro.upload.exec -l <local> [-r <remote>] [-a <args>] [-bg]"),
    ("scmd", "scmd <command...>"),
    ("scr.delete", "scr.delete -s <name>"),
    ("set-bootside", "set-bootside <a|b>"),
    ("sys.cmd", "sys.cmd <command...>"),
    ("sysctl.custom", "sysctl.custom <command...>"),
    ("sysctl.list-sockets-filter", "sysctl.list-sockets-filter --pattern <pat>"),
    ("sysctl.rp-filter", "sysctl.rp-filter --value <0|1|2>"),
    ("sysctl.rp-filter-interface", "sysctl.rp-filter-interface --interface <name> --value <0|1|2>"),
    ("sysctl.set", "sysctl.set --parameter <name> --value <val>"),
    ("sysctl.show", "sysctl.show --parameter <name>"),
    ("sysctl.socket-cat", "sysctl.socket-cat --name <unit>"),
    ("sysctl.socket-show", "sysctl.socket-show --name <unit>"),
    ("sysctl.socket-status", "sysctl.socket-status --name <unit>"),
    ("system", "system <command...>"),
    ("vmi_eth_interface", "vmi_eth_interface <iface> [-d json]"),
    ("x", "x <scriptname> [args...]"),
];

/// `help` lists everything; `help <command>` describes one command.
pub fn run(args: &[String]) {
    match args.first() {
        None => print_overview(),
        Some(cmd) => print_command_help(cmd),
    }
}

fn print_overview() {
    println!("{}", "bmcshell (Rust) - Common Commands:".bold());
    for line in HELP_LINES {
        println!("{}", line);
    }
}

fn print_command_help(cmd: &str) {
    let entries = help_entries(cmd);
    if entries.is_empty() && !is_known_command(cmd) {
        println!("No help for '{}'. Run `help` to see the command overview.", cmd);
        return;
    }

    println!("{}", cmd.bold());
    for (section, line) in &entries {
        println!("  {} {}", format!("[{}]", section.trim_end_matches(':')).dimmed(), line.trim());
    }

    if let Some((_, usage)) = USAGE.iter().find(|(c, _)| *c == cmd) {
        println!("  Usage: {}", usage);
    }

    let flags = arg_specs::flags_for(cmd);
    if !flags.is_empty() {
        println!("  Options:");
        for (long, short, is_boolean) in flags {
            let names = if short.is_empty() { long.to_string() } else { format!("{}, {}", long, short) };
            let value = if is_boolean {
                "(flag)".to_string()
            } else {
                match arg_specs::flag_value_kind(cmd, long) {
                    Some(kind) => format!("<{}>", describe(kind)),
                    None => "<value>".to_string(),
                }
            };
            println!("    {:<28} {}", names, value);
        }
    }

    let positional: Vec<String> = (0..8)
        .map_while(|i| arg_specs::positional_kind(cmd, i))
        .map(describe)
        .collect();
    if !positional.is_empty() {
        println!("  Arguments:");
        for (i, kind) in positional.iter().enumerate() {
            println!("    {}. {}", i + 1, kind);
        }
    }

    let group = cmd.split('.').next().unwrap_or(cmd);
    let group_help = format!("{}.help", group);
    if group_help != cmd && is_known_command(&group_help) {
        println!("  More: run `{}`", group_help);
    }
}

/// The overview lines that mention `cmd`, each with the heading of its section.
fn help_entries(cmd: &str) -> Vec<(&'static str, &'static str)> {
    let mut section = "";
    let mut out = Vec::new();
    for line in HELP_LINES {
        if !line.starts_with("    ") {
            section = line.trim();
            continue;
        }
        // Names sit before the description, which starts after two or more spaces.
        let names = line.trim_start().split("  ").next().unwrap_or("");
        let mentioned = names
            .split(|c: char| c.is_whitespace() || c == '/')
            .map(|t| t.trim_matches(|c| c == '(' || c == ')'))
            .filter(|t| !t.is_empty() && !t.starts_with('<') && !t.starts_with('['))
            .any(|t| glob_match(t, cmd));
        if mentioned {
            out.push((section, *line));
        }
    }
    out
}

/// Matches `name` against `pattern`, where `*` stands for any run of characters.
fn glob_match(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((head, tail)) => {
            name.starts_with(head)
                && (0..=name.len() - head.len())
                    .any(|skip| name.is_char_boundary(head.len() + skip) && glob_match(tail, &name[head.len() + skip..]))
        }
    }
}

fn describe(kind: ArgKind) -> String {
    match kind {
        ArgKind::LocalFile => "local file".to_string(),
        ArgKind::RemoteFile => "file on the BMC".to_string(),
        ArgKind::RemoteBinary => "program on the BMC".to_string(),
        ArgKind::RemoteCommand => "command on the BMC".to_string(),
        ArgKind::Service => "service".to_string(),
        ArgKind::Script => "script in shellhome".to_string(),
        ArgKind::Machine => "machine".to_string(),
        ArgKind::SshSession => "SSH session".to_string(),
        ArgKind::NetIface => "network interface".to_string(),
        ArgKind::I2cBus => "I2C bus".to_string(),
        ArgKind::UriCache => "Redfish URI".to_string(),
        ArgKind::Enum(values) => values.join("|"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_overview_lines_by_name_alias_and_wildcard() {
        let has = |cmd: &str, needle: &str| help_entries(cmd).iter().any(|(_, l)| l.contains(needle));
        assert!(has("machine", "Set target BMC hostname"));
        assert!(has("m", "Set target BMC hostname"));
        assert!(has("ro.cmd", "Execute remote command"));
        assert!(has("tpm2.create", "tpm2.*"));
        assert!(has("dump.bmc.offload", "dump.*.offload"));
        assert!(!has("mach", "Set target BMC hostname"));
    }

    #[test]
    fn usage_lines_start_with_their_command() {
        for (cmd, usage) in USAGE {
            assert!(usage.starts_with(cmd), "{cmd}: {usage}");
            assert!(is_known_command(cmd), "unknown command in USAGE: {cmd}");
        }
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match("a.*", "a.b.c"));
        assert!(glob_match("dump.*.offload", "dump.x.offload"));
        assert!(!glob_match("dump.*.offload", "dump.x.offloads"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "exact2"));
    }
}

//! Argument specifications used by the tab completer.
//!
//! This module answers three questions for every shell command:
//!   * which flags does it accept (`flag_names`, `find_flag`, `is_boolean_flag`)?
//!   * what kind of value does a given flag take (`flag_value_kind`)?
//!   * what kind of value does a given positional argument take (`positional_kind`)?
//!
//! The flag names live in `flag_table.rs`; the value kinds are derived here from the flag name
//! and the command family, mirroring the value providers used by the Java `bmcshell`
//! (remote file / binary / service / machine / script completers, ...).

use crate::flag_table::{FlagDef, FLAG_TABLE};

/// What kind of value an argument takes, and therefore how it is completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgKind {
    /// Path on the local machine.
    LocalFile,
    /// Path on the BMC (listed over SSH).
    RemoteFile,
    /// Executable in `/usr/bin` on the BMC, completed as a full path.
    RemoteBinary,
    /// Executable in `/usr/bin` on the BMC, completed as a bare command name.
    RemoteCommand,
    /// systemd service unit on the BMC.
    Service,
    /// Script stored in the shell home directory.
    Script,
    /// Entry of the `machines` file.
    Machine,
    /// Cached SSH session key.
    SshSession,
    /// Network interface on the BMC.
    NetIface,
    /// I2C bus number on the BMC.
    I2cBus,
    /// Redfish URI seen so far.
    UriCache,
    /// Fixed set of values.
    Enum(&'static [&'static str]),
}

const BOOLS: &[&str] = &["true", "false"];
const HIERARCHIES: &[&str] = &["o", "p", "e", "n"];
const HASH_ALGS: &[&str] = &["sha1", "sha256", "sha384", "sha512"];
const KEY_ALGS: &[&str] = &["rsa", "ecc", "aes", "keyedhash"];
const SIGN_SCHEMES: &[&str] = &["rsassa", "rsapss", "ecdsa"];
const TPM_FORMATS: &[&str] = &["pem", "der", "tss"];
const TPM_CAPABILITIES: &[&str] = &[
    "properties-fixed",
    "properties-variable",
    "algorithms",
    "commands",
    "pcrs",
    "handles-persistent",
    "handles-nv-index",
    "handles-transient",
    "ecc-curves",
];
const CERT_FORMATS: &[&str] = &["pem", "der"];
const CERT_TYPES: &[&str] = &["PEM"];
const CSR_KEY_ALGS: &[&str] = &["RSA", "EC"];
const MTLS_MODES: &[&str] = &["CommonName", "Whole", "UserPrincipalName", "Meta"];
const MFA_TYPES: &[&str] = &["GoogleAuthenticator"];
const ROLES: &[&str] = &["Administrator", "Operator", "ReadOnly"];
const TLS_VERSIONS: &[&str] = &["tls1_2", "tls1_3", "tls1_1", "tls1"];
const DHCP_VERSIONS: &[&str] = &["v4", "v6", "both"];
const NEIGH_STATES: &[&str] = &["permanent", "noarp", "reachable", "stale"];
const DUPLEX: &[&str] = &["half", "full"];
const VERBOSITY: &[&str] = &["1", "2", "3"];
const RP_FILTER: &[&str] = &["0", "1", "2"];
const PRINTK_LEVELS: &[&str] = &["0", "1", "2", "3", "4", "5", "6", "7"];
const BOOT_SIDES: &[&str] = &["a", "b"];
const DECODE_KINDS: &[&str] = &["dimms", "vaio"];
const OBMCUTIL_ARGS: &[&str] = &[
    "state",
    "bmcstate",
    "chassisstate",
    "hoststate",
    "chassison",
    "chassisoff",
    "poweron",
    "poweroff",
    "reboot",
];

/// Flags of the commands implemented directly in `cli.rs` (hand-rolled parsers).
const CLI_FLAGS: &[(&[&str], &[FlagDef])] = &[
    (
        &["get"],
        &[("--data", "-d", false), ("--output", "-o", false)],
    ),
    (
        &["s"],
        &[
            ("--data", "-d", false),
            ("--file", "-f", false),
            ("--patch", "-p", true),
            ("--output", "-o", false),
        ],
    ),
    (
        &["graphql"],
        &[
            ("--query", "-q", false),
            ("--var", "-v", false),
            ("--endpoint", "-e", false),
        ],
    ),
    (
        &["subscribe"],
        &[("--port", "-p", false), ("--target", "-t", false)],
    ),
];

/// Flags shared by every remote `ssl.*` command (they use a single option parser).
const SSL_FLAGS: &[FlagDef] = &[
    ("--cert", "-c", false),
    ("--ca", "", false),
    ("--ca-path", "", false),
    ("--capath", "", false),
    ("--intermediate", "-i", false),
    ("--seconds", "-s", false),
    ("--timestamp", "-t", false),
    ("--key", "-k", false),
    ("--subject", "", false),
    ("--days", "-d", false),
    ("--out", "-o", false),
    ("--csr", "", false),
    ("--handle", "", false),
    ("--host", "-h", false),
    ("--port", "-p", false),
    ("--servername", "", false),
    ("--version", "-v", false),
    ("--chain", "", false),
    ("--command", "", false),
    ("--files", "", false),
];

/// Flags shared by every local `ssl.java-*` command.
const SSL_JAVA_FLAGS: &[FlagDef] = &[
    ("--bits", "-b", false),
    ("--curve", "-c", false),
    ("--out", "-o", false),
    ("--key", "-k", false),
    ("--ca-key", "", false),
    ("--ca-cert", "", false),
    ("--subject", "-s", false),
    ("--days", "-d", false),
    ("--prefix", "", false),
];

fn merge(out: &mut Vec<FlagDef>, defs: &[FlagDef]) {
    for d in defs {
        if !out.iter().any(|o| o.0 == d.0) {
            out.push(*d);
        }
    }
}

/// All flags accepted by `cmd`.
pub fn flags_for(cmd: &str) -> Vec<FlagDef> {
    let mut out = Vec::new();
    for (cmds, defs) in CLI_FLAGS.iter().chain(FLAG_TABLE.iter()) {
        if cmds.contains(&cmd) {
            merge(&mut out, defs);
        }
    }
    if cmd.starts_with("ssl.java-") {
        merge(&mut out, SSL_JAVA_FLAGS);
    } else if cmd.starts_with("ssl.") {
        merge(&mut out, SSL_FLAGS);
    }
    out
}

/// Every spelling (long and short) of every flag accepted by `cmd`.
pub fn flag_names(cmd: &str) -> Vec<&'static str> {
    let mut names = Vec::new();
    for (long, short, _) in flags_for(cmd) {
        names.push(long);
        if !short.is_empty() {
            names.push(short);
        }
    }
    names
}

/// Finds the flag definition that `tok` (long or short spelling) refers to.
pub fn find_flag(cmd: &str, tok: &str) -> Option<FlagDef> {
    flags_for(cmd)
        .into_iter()
        .find(|(long, short, _)| *long == tok || (!short.is_empty() && *short == tok))
}

/// True when `tok` is a switch of `cmd` that takes no value.
pub fn is_boolean_flag(cmd: &str, tok: &str) -> bool {
    find_flag(cmd, tok).map(|f| f.2).unwrap_or(false)
}

/// Kind of value taken by the flag spelled `tok` of `cmd`, if it is worth completing.
pub fn flag_value_kind(cmd: &str, tok: &str) -> Option<ArgKind> {
    let (long, _, boolean) = find_flag(cmd, tok)?;
    if boolean {
        return None;
    }
    kind_for_long(cmd, long)
}

/// Local files for commands that read/write on the machine running bmcshell; BMC files otherwise.
fn file_kind(cmd: &str) -> ArgKind {
    let local_prefixes = [
        "sys.", "sc.", "crt.", "as.", "bs.", "dump.", "rf.", "ssl.java-",
    ];
    let local_cmds = ["get", "s", "install.firmware_update", "fu", "install.scp"];
    if local_prefixes.iter().any(|p| cmd.starts_with(p)) || local_cmds.contains(&cmd) {
        ArgKind::LocalFile
    } else {
        ArgKind::RemoteFile
    }
}

fn kind_for_long(cmd: &str, long: &str) -> Option<ArgKind> {
    let tpm = cmd.starts_with("tpm2.");
    let ssl = cmd.starts_with("ssl.");
    let is_as = cmd.starts_with("as.");

    let kind = match long {
        // ── Files ───────────────────────────────────────────────────────────
        "--local" | "--dest" => ArgKind::LocalFile,
        "--remote" => ArgKind::RemoteFile,
        "--file" | "--filename" | "--input" | "--out" | "--output" | "--cert" | "--csr"
        | "--ca" | "--ca-path" | "--capath" | "--ca-cert" | "--ca-key" | "--intermediate"
        | "--chain" | "--files" | "--export-path" => file_kind(cmd),
        "--key" if tpm || ssl => file_kind(cmd),
        "--context" | "--context-out" | "--name-out" | "--public" | "--private" | "--parent"
        | "--message" | "--signature"
            if tpm =>
        {
            ArgKind::RemoteFile
        }
        "--path" | "--dir" if cmd.starts_with("dt.") || cmd.starts_with("bs.") => return None,
        "--path" | "--dir" => file_kind(cmd),

        // ── Remote entities ────────────────────────────────────────────────
        "--ser" | "--service" if !cmd.starts_with("bs.") => ArgKind::Service,
        "--exe" => ArgKind::RemoteBinary,
        "--interface" => ArgKind::NetIface,
        "--script" | "-s" if cmd.starts_with("scr.") => ArgKind::Script,

        // ── Fixed value sets ───────────────────────────────────────────────
        "--hierarchy" if tpm => ArgKind::Enum(HIERARCHIES),
        "--algorithm" | "--alg" if tpm => ArgKind::Enum(HASH_ALGS),
        "--key-algorithm" if tpm => ArgKind::Enum(KEY_ALGS),
        "--key-algorithm" if cmd == "crt.generate-csr" => ArgKind::Enum(CSR_KEY_ALGS),
        "--scheme" if tpm => ArgKind::Enum(SIGN_SCHEMES),
        "--capability" if tpm => ArgKind::Enum(TPM_CAPABILITIES),
        "--format" if tpm => ArgKind::Enum(TPM_FORMATS),
        "--format" if cmd.starts_with("sys.cert-") => ArgKind::Enum(CERT_FORMATS),
        "--type" if cmd.starts_with("crt.") => ArgKind::Enum(CERT_TYPES),
        "--type" if cmd == "as.bypass_mfa" => ArgKind::Enum(MFA_TYPES),
        "--mode" if cmd == "as.set_mtls_parsing_mode" => ArgKind::Enum(MTLS_MODES),
        "--privilege" | "--role-id" if is_as => ArgKind::Enum(ROLES),
        "--enable" | "--enabled" | "--locked" | "--state" | "--basic" | "--cookie"
        | "--session" | "--tls" | "--xtoken"
            if is_as || cmd.starts_with("sysctl.") || cmd.starts_with("ethtool.") =>
        {
            ArgKind::Enum(BOOLS)
        }
        "--version" if cmd.starts_with("net.dhcp.") => ArgKind::Enum(DHCP_VERSIONS),
        "--version" if ssl => ArgKind::Enum(TLS_VERSIONS),
        "--state" if cmd == "ip.neigh-add" => ArgKind::Enum(NEIGH_STATES),
        "--duplex" => ArgKind::Enum(DUPLEX),
        "--verbosity" => ArgKind::Enum(VERBOSITY),
        "--value" if cmd.starts_with("sysctl.rp-filter") => ArgKind::Enum(RP_FILTER),
        _ => return None,
    };
    Some(kind)
}

/// Kind of the positional argument number `idx` (0-based, flags excluded) of `cmd`.
pub fn positional_kind(cmd: &str, idx: usize) -> Option<ArgKind> {
    let (kinds, repeat_last): (&[ArgKind], bool) = match cmd {
        // ── Remote files ───────────────────────────────────────────────────
        "ro.cat" | "cat" | "ro.vi" | "vi" | "ro.digest" | "ro.makefile" | "ro.download"
        | "download" | "ro.fetch" | "fetch" | "ro.ls" | "ls" | "ro.rm" | "rm" => {
            (&[ArgKind::RemoteFile], false)
        }
        "ro.mv" | "mv" => (&[ArgKind::RemoteFile, ArgKind::RemoteFile], false),
        "cmd" | "ro.cmd" => (&[ArgKind::RemoteCommand], false),

        // ── Session & shell configuration ──────────────────────────────────
        "machine" | "m" => (&[ArgKind::Machine], false),
        "select-ssh-session" => (&[ArgKind::SshSession], false),
        "shellhome" | "webroot" | "schemaroot" | "yamlroot" | "interfaceroot" => {
            (&[ArgKind::LocalFile], false)
        }

        // ── Services ───────────────────────────────────────────────────────
        "journal.start" | "js" => (&[ArgKind::Service], true),
        "service" | "service.show" | "service.status" | "service.start" | "service.stop"
        | "service.restart" | "service.log" | "service.cat" | "service.enable"
        | "service.dependencies" | "service.graph" => (&[ArgKind::Service], false),
        "kernel.setLevel" => (&[ArgKind::Enum(PRINTK_LEVELS)], false),

        // ── Local system ───────────────────────────────────────────────────
        "sys.ls" | "sys.cat" | "sys.vi" | "sc.vi" => (&[ArgKind::LocalFile], false),
        c if c.starts_with("sys.cert-") && c != "sys.cert-create" => {
            (&[ArgKind::LocalFile], false)
        }

        // ── Redfish ────────────────────────────────────────────────────────
        "rf.validate" => (&[ArgKind::UriCache], false),
        "obmcutil" => (&[ArgKind::Enum(OBMCUTIL_ARGS)], false),
        "as.enablemfa" | "as.enable_tls_auth" | "as.set_http_basic_auth" => {
            (&[ArgKind::Enum(BOOLS)], false)
        }
        "as.set_mtls_parsing_mode" => (&[ArgKind::Enum(MTLS_MODES)], false),

        // ── Firmware / dumps / scripts ─────────────────────────────────────
        "set-bootside" | "update-firmware" => (&[ArgKind::Enum(BOOT_SIDES)], false),
        "dump.extract" => (&[ArgKind::LocalFile], false),
        "x" | "scr.show" | "scr.create" | "scr.edit" | "scr.delete" => {
            (&[ArgKind::Script], false)
        }

        // ── Hardware ───────────────────────────────────────────────────────
        "i2c.decode" => (&[ArgKind::Enum(DECODE_KINDS)], false),
        "i2c.detect" | "i2c.get" | "i2c.getWord" | "i2c.getBlock" | "i2c.set" | "i2c.setWord"
        | "i2c.setBlock" | "i2c.dump" | "i2c.dumpWord" | "i2c.dumpBlock" | "i2c.dumpRange"
        | "i2c.eepromRead" | "i2c.eepromDump" | "i2c.eepromWrite" | "i2c.mapBus"
        | "i2c.addressToPath" | "i2c.transferWrite" | "i2c.transferRead" | "i2c.scan"
        | "i2c.probe" | "i2c.watch" | "i2c.stats" => (&[ArgKind::I2cBus], false),

        // ── Network: first positional argument is the interface ────────────
        "ifconfig" | "arp.minimal-cache" | "arp.show-settings" | "ip.addr-show-dev"
        | "ip.link-up" | "ip.link-down" | "ip.stats-dev" | "ip.neigh-show" | "ethtool.show"
        | "ethtool.link" | "ethtool.stats" | "ethtool.driver" | "ethtool.ring"
        | "ethtool.pause" | "ethtool.coalesce" | "ethtool.features" | "lldp.neighbors-dev"
        | "lldp.neighbors-json-dev" | "lldp.neighbors-details-port" | "lldp.tlv-show"
        | "lldp.tlv-local" | "lldp.admin-status" | "lldp.enable" | "lldp.disable" => {
            (&[ArgKind::NetIface], false)
        }
        c if c.starts_with("net.") && c != "net.interfaces" && c != "net.diagnostic.simple-fix" => {
            (&[ArgKind::NetIface], false)
        }
        _ => return None,
    };
    match kinds.get(idx) {
        Some(k) => Some(*k),
        None if repeat_last => kinds.last().copied(),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::COMMANDS;
    use crate::crypto_cmds::CRYPTO_COMMANDS;
    use crate::dbus::DBUS_COMMANDS;
    use crate::dt_sysctl::DT_SYSCTL_COMMANDS;
    use crate::extra_cmds::EXTRA_COMMANDS;
    use crate::hw_cmds::HW_COMMANDS;
    use crate::net_cmds::NET_COMMANDS;
    use crate::remote::REMOTE_COMMANDS;
    use crate::rf_cmds::RF_COMMANDS;
    use crate::sys_cmds::SYS_COMMANDS;

    fn all_commands() -> impl Iterator<Item = &'static str> {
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

    #[test]
    fn table_only_names_known_commands() {
        let known: Vec<&str> = all_commands().collect();
        for (cmds, _) in FLAG_TABLE.iter().chain(CLI_FLAGS.iter()) {
            for c in cmds.iter() {
                assert!(known.contains(c), "flag table references unknown command {c}");
            }
        }
    }

    #[test]
    fn flag_and_value_kinds_resolve() {
        assert_eq!(
            flag_value_kind("ro.download", "-l"),
            Some(ArgKind::LocalFile)
        );
        assert_eq!(
            flag_value_kind("ro.upload.exec", "--remote"),
            Some(ArgKind::RemoteFile)
        );
        assert_eq!(flag_value_kind("mem.start", "--exe"), Some(ArgKind::RemoteBinary));
        assert_eq!(flag_value_kind("mem.start", "-s"), Some(ArgKind::Service));
        assert_eq!(flag_value_kind("ip.link-set-mtu", "-i"), Some(ArgKind::NetIface));
        assert_eq!(flag_value_kind("tpm2.getcap", "-c"), Some(ArgKind::Enum(TPM_CAPABILITIES)));
        assert_eq!(flag_value_kind("ssl.verify", "--cert"), Some(ArgKind::RemoteFile));
        assert_eq!(flag_value_kind("ssl.java-key-info", "--key"), Some(ArgKind::LocalFile));
        assert_eq!(flag_value_kind("crt.https.replace", "-c"), Some(ArgKind::LocalFile));
        assert_eq!(flag_value_kind("scr.show", "-s"), Some(ArgKind::Script));
        // Boolean switches take no value.
        assert_eq!(flag_value_kind("ro.upload.exec", "--background"), None);
        assert!(is_boolean_flag("service.graph", "--reverse"));
        assert!(!is_boolean_flag("service.graph", "--depth"));
    }

    #[test]
    fn positional_kinds_resolve() {
        assert_eq!(positional_kind("ro.mv", 1), Some(ArgKind::RemoteFile));
        assert_eq!(positional_kind("ro.mv", 2), None);
        assert_eq!(positional_kind("journal.start", 3), Some(ArgKind::Service));
        assert_eq!(positional_kind("service.status", 0), Some(ArgKind::Service));
        assert_eq!(positional_kind("i2c.get", 0), Some(ArgKind::I2cBus));
        assert_eq!(positional_kind("net.mtu.set", 0), Some(ArgKind::NetIface));
        assert_eq!(positional_kind("net.mtu.set", 1), None);
    }

    #[test]
    fn every_flagged_command_lists_flag_names() {
        for cmd in ["get", "s", "ro.find", "bs.call", "dt.list", "ssl.verify", "tpm2.sign"] {
            assert!(!flag_names(cmd).is_empty(), "{cmd} should expose flags");
        }
    }
}

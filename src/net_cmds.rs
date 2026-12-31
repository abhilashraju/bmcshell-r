use std::collections::HashMap;
use std::path::Path;

use reqwest::Method;
use serde_json::{json, Value};

use crate::cli::run_ssh_and_print;
use crate::error::{BmcError, Result};
use crate::redfish::RedfishClient;
use crate::ssh::SshManager;
use crate::state::SharedState;

pub const NET_COMMANDS: &[&str] = &[
    // ARP & basic network tools
    "arp.announce",
    "arp.probe",
    "arp.update",
    "arp.detect-duplicate",
    "bmc-reconfig",
    "refresh-mac",
    "arp.show",
    "arp.show-proc",
    "arp.clear",
    "ifconfig",
    "arping-custom",
    "route",
    "ping",
    "arp.set-timeout",
    "arp.set-gc-stale",
    "arp.minimal-cache",
    "arp.set-default-timeout",
    "arp.set-default-gc-stale",
    "arp.minimal-cache-global",
    "arp.show-settings",
    "arp.show-default-settings",
    "arp.refresh",
    "ifconfig-stats",
    "netstat",
    "netstat-all",
    // iproute2
    "ip.addr-show",
    "ip.addr-show-dev",
    "ip.addr-add",
    "ip.addr-del",
    "ip.addr-flush",
    "ip.link-show",
    "ip.link-up",
    "ip.link-down",
    "ip.link-set-mac",
    "ip.link-set-mtu",
    "ip.route-show",
    "ip.route-add",
    "ip.route-add-dev",
    "ip.route-del",
    "ip.route-default",
    "ip.neigh-show",
    "ip.neigh-add",
    "ip.neigh-del",
    "ip.neigh-flush",
    "ip.stats",
    "ip.stats-dev",
    "ip.custom",
    // netcat
    "nc.port-check",
    "nc.connect",
    "nc.listen",
    "nc.send",
    "nc.send-udp",
    "nc.port-scan",
    "nc.http-test",
    "nc.custom",
    // LLDP
    "lldp.neighbors",
    "lldp.neighbors-dev",
    "lldp.neighbors-json",
    "lldp.neighbors-json-dev",
    "lldp.neighbors-xml",
    "lldp.neighbors-details",
    "lldp.neighbors-details-port",
    "lldp.chassis",
    "lldp.statistics",
    "lldp.statistics-summary",
    "lldp.interfaces",
    "lldp.config",
    "lldp.status",
    "lldp.tlv-show",
    "lldp.tlv-local",
    "lldp.tlv-get",
    "lldp.admin-status",
    "lldp.enable",
    "lldp.disable",
    "lldp.capture",
    "lldp.neighbor-summary",
    "lldp.neighbor-mgmt-ip",
    "lldp.custom",
    // Redfish EthernetInterfaces
    "net.interfaces",
    "net.interface.get",
    "net.hostname.set",
    "net.hostname.get",
    "net.mtu.set",
    "net.mtu.get",
    "net.fqdn.set",
    "net.fqdn.get",
    "net.mac.set",
    "net.mac.get",
    "net.dhcp.enable",
    "net.dhcp.disable",
    "net.dhcp.status",
    "net.dhcp.config",
    "net.ipv6.slaac.enable",
    "net.ipv6.slaac.disable",
    "net.ipv4.list",
    "net.ipv4.add",
    "net.ipv4.delete",
    "net.ipv6.list",
    "net.ipv6.add",
    "net.ipv6.delete",
    "net.ipv6.gateway.set",
    "net.ipv6.gateway.get",
    "net.nameservers.set",
    "net.nameservers.get",
    "net.link.status",
    "net.vlan.get",
    "net.diagnostic.simple-fix",
    // ethtool
    "ethtool.show",
    "ethtool.link",
    "ethtool.stats",
    "ethtool.driver",
    "ethtool.ring",
    "ethtool.pause",
    "ethtool.coalesce",
    "ethtool.features",
    "ethtool.speed",
    "ethtool.autoneg",
    "ethtool.custom",
    // tcpdump
    "tcpdump.arp",
    "tcpdump.icmp",
    "tcpdump.host",
    "tcpdump.port",
    "tcpdump.verbose",
    "tcpdump.save",
    "tcpdump.read",
    "tcpdump.filter",
    "tcpdump.between",
    "tcpdump.syn",
    "tcpdump.custom",
];

pub async fn dispatch(
    cmd: &str,
    rest: &[String],
    state: &SharedState,
    redfish: &RedfishClient,
    ssh: &SshManager,
) -> Result<bool> {
    match cmd {
        // ── ARP & Basic Tools ───────────────────────────────────────────────
        "arp.announce" | "bmc-reconfig" | "refresh-mac" => {
            let p = parse_opts(rest, &["--interface", "-i", "--ip", "--count", "-c"]);
            let iface = p.get("--interface").unwrap_or("eth0");
            let count = p.get("--count").unwrap_or("3");
            let ip = req_opt(&p, "--ip", 0, cmd)?;
            run_ssh_and_print(ssh, state, &format!("arping -U -I {} -c {} {}", iface, count, ip))
                .await?;
        }
        "arp.probe" => {
            let p = parse_opts(rest, &["--interface", "-i", "--ip", "--count", "-c"]);
            let iface = p.get("--interface").unwrap_or("eth0");
            let count = p.get("--count").unwrap_or("3");
            let ip = req_opt(&p, "--ip", 0, "arp.probe --ip <ip>")?;
            run_ssh_and_print(ssh, state, &format!("arping -I {} -c {} {}", iface, count, ip))
                .await?;
        }
        "arp.update" => {
            let p = parse_opts(rest, &["--interface", "-i", "--ip", "--count", "-c"]);
            let iface = p.get("--interface").unwrap_or("eth0");
            let count = p.get("--count").unwrap_or("3");
            let ip = req_opt(&p, "--ip", 0, "arp.update --ip <ip>")?;
            run_ssh_and_print(ssh, state, &format!("arping -A -I {} -c {} {}", iface, count, ip))
                .await?;
        }
        "arp.detect-duplicate" => {
            let p = parse_opts(rest, &["--interface", "-i", "--ip", "--count", "-c"]);
            let iface = p.get("--interface").unwrap_or("eth0");
            let count = p.get("--count").unwrap_or("3");
            let ip = req_opt(&p, "--ip", 0, "arp.detect-duplicate --ip <ip>")?;
            run_ssh_and_print(ssh, state, &format!("arping -D -I {} -c {} {}", iface, count, ip))
                .await?;
        }
        "arp.show" => run_ssh_and_print(ssh, state, "arp -a").await?,
        "arp.show-proc" => run_ssh_and_print(ssh, state, "cat /proc/net/arp").await?,
        "arp.clear" => {
            let p = parse_opts(rest, &["--ip", "--interface", "-i"]);
            let ip = req_opt(&p, "--ip", 0, "arp.clear --ip <ip>")?;
            let cmd_str = match p.get("--interface") {
                Some(iface) if !iface.is_empty() => format!("arp -d {} -i {}", ip, iface),
                _ => format!("arp -d {}", ip),
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "ifconfig" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let cmd_str = match p.get("--interface").or(p.pos(0)) {
                Some(iface) if !iface.is_empty() => format!("ifconfig {}", iface),
                _ => "ifconfig".to_string(),
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "arping-custom" => {
            if rest.is_empty() {
                return Err(BmcError::InvalidArgs("Usage: arping-custom <args...>".into()));
            }
            run_ssh_and_print(ssh, state, &rest.join(" ")).await?;
        }
        "route" => run_ssh_and_print(ssh, state, "route -n").await?,
        "ping" => {
            let p = parse_opts(rest, &["--host", "-h", "--count", "-c"]);
            let host = req_opt(&p, "--host", 0, "ping --host <host> [--count 4]")?;
            let count = p.get("--count").unwrap_or("4");
            run_ssh_and_print(ssh, state, &format!("ping -c {} {}", count, host)).await?;
        }
        "arp.set-timeout" => {
            let p = parse_opts(rest, &["--interface", "-i", "--seconds", "-s"]);
            let iface = p.get("--interface").unwrap_or("eth0");
            let sec = p.get("--seconds").or(p.pos(0)).unwrap_or("60");
            run_ssh_and_print(
                ssh,
                state,
                &format!("sysctl -w net.ipv4.neigh.{}.base_reachable_time_ms={}000", iface, sec),
            )
            .await?;
        }
        "arp.set-gc-stale" => {
            let p = parse_opts(rest, &["--interface", "-i", "--seconds", "-s"]);
            let iface = p.get("--interface").unwrap_or("eth0");
            let sec = p.get("--seconds").or(p.pos(0)).unwrap_or("60");
            run_ssh_and_print(
                ssh,
                state,
                &format!("sysctl -w net.ipv4.neigh.{}.gc_stale_time={}", iface, sec),
            )
            .await?;
        }
        "arp.minimal-cache" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth0");
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "sysctl -w net.ipv4.neigh.{}.base_reachable_time_ms=1000 && sysctl -w net.ipv4.neigh.{}.gc_stale_time=1",
                    iface, iface
                ),
            )
            .await?;
        }
        "arp.set-default-timeout" => {
            let p = parse_opts(rest, &["--seconds", "-s"]);
            let sec = p.get("--seconds").or(p.pos(0)).unwrap_or("60");
            run_ssh_and_print(
                ssh,
                state,
                &format!("sysctl -w net.ipv4.neigh.default.base_reachable_time_ms={}000", sec),
            )
            .await?;
        }
        "arp.set-default-gc-stale" => {
            let p = parse_opts(rest, &["--seconds", "-s"]);
            let sec = p.get("--seconds").or(p.pos(0)).unwrap_or("60");
            run_ssh_and_print(
                ssh,
                state,
                &format!("sysctl -w net.ipv4.neigh.default.gc_stale_time={}", sec),
            )
            .await?;
        }
        "arp.minimal-cache-global" => {
            run_ssh_and_print(
                ssh,
                state,
                "sysctl -w net.ipv4.neigh.default.base_reachable_time_ms=1000 && sysctl -w net.ipv4.neigh.default.gc_stale_time=1",
            )
            .await?;
        }
        "arp.show-settings" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth0");
            run_ssh_and_print(ssh, state, &format!("sysctl -a | grep neigh.{}", iface)).await?;
        }
        "arp.show-default-settings" => {
            run_ssh_and_print(ssh, state, "sysctl -a | grep neigh.default").await?;
        }
        "arp.refresh" => {
            let p = parse_opts(rest, &["--ip", "--interface", "-i"]);
            let ip = req_opt(&p, "--ip", 0, "arp.refresh --ip <ip> [--interface eth0]")?;
            let iface = p.get("--interface").unwrap_or("eth0");
            run_ssh_and_print(
                ssh,
                state,
                &format!("ip neigh del {} dev {} 2>/dev/null; arping -I {} -c 2 {}", ip, iface, iface, ip),
            )
            .await?;
        }
        "ifconfig-stats" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let cmd_str = match p.get("--interface").or(p.pos(0)) {
                Some(i) => format!("ifconfig {}", i),
                None => "ifconfig".into(),
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "netstat" => run_ssh_and_print(ssh, state, "netstat -tuln").await?,
        "netstat-all" => run_ssh_and_print(ssh, state, "netstat -tulna").await?,

        // ── iproute2 ────────────────────────────────────────────────────────
        "ip.addr-show" => run_ssh_and_print(ssh, state, "ip addr show").await?,
        "ip.addr-show-dev" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = req_opt(&p, "--interface", 0, "ip.addr-show-dev --interface <iface>")?;
            run_ssh_and_print(ssh, state, &format!("ip addr show dev {}", iface)).await?;
        }
        "ip.addr-add" => {
            let p = parse_opts(rest, &["--ip", "--interface", "-i"]);
            let ip = req_opt(&p, "--ip", 0, "ip.addr-add --ip <ip/prefix> --interface <iface>")?;
            let iface = req_opt(&p, "--interface", 1, "ip.addr-add --ip <ip/prefix> --interface <iface>")?;
            run_ssh_and_print(ssh, state, &format!("ip addr add {} dev {}", ip, iface)).await?;
        }
        "ip.addr-del" => {
            let p = parse_opts(rest, &["--ip", "--interface", "-i"]);
            let ip = req_opt(&p, "--ip", 0, "ip.addr-del --ip <ip/prefix> --interface <iface>")?;
            let iface = req_opt(&p, "--interface", 1, "ip.addr-del --ip <ip/prefix> --interface <iface>")?;
            run_ssh_and_print(ssh, state, &format!("ip addr del {} dev {}", ip, iface)).await?;
        }
        "ip.addr-flush" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = req_opt(&p, "--interface", 0, "ip.addr-flush --interface <iface>")?;
            run_ssh_and_print(ssh, state, &format!("ip addr flush dev {}", iface)).await?;
        }
        "ip.link-show" => run_ssh_and_print(ssh, state, "ip link show").await?,
        "ip.link-up" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = req_opt(&p, "--interface", 0, "ip.link-up --interface <iface>")?;
            run_ssh_and_print(ssh, state, &format!("ip link set {} up", iface)).await?;
        }
        "ip.link-down" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = req_opt(&p, "--interface", 0, "ip.link-down --interface <iface>")?;
            run_ssh_and_print(ssh, state, &format!("ip link set {} down", iface)).await?;
        }
        "ip.link-set-mac" => {
            let p = parse_opts(rest, &["--interface", "-i", "--mac", "-m"]);
            let iface = req_opt(&p, "--interface", 0, "ip.link-set-mac --interface <iface> --mac <mac>")?;
            let mac = req_opt(&p, "--mac", 1, "ip.link-set-mac --interface <iface> --mac <mac>")?;
            run_ssh_and_print(ssh, state, &format!("ip link set dev {} address {}", iface, mac)).await?;
        }
        "ip.link-set-mtu" => {
            let p = parse_opts(rest, &["--interface", "-i", "--mtu", "-m"]);
            let iface = req_opt(&p, "--interface", 0, "ip.link-set-mtu --interface <iface> --mtu <mtu>")?;
            let mtu = req_opt(&p, "--mtu", 1, "ip.link-set-mtu --interface <iface> --mtu <mtu>")?;
            run_ssh_and_print(ssh, state, &format!("ip link set dev {} mtu {}", iface, mtu)).await?;
        }
        "ip.route-show" => run_ssh_and_print(ssh, state, "ip route show").await?,
        "ip.route-add" => {
            let p = parse_opts(rest, &["--destination", "-d", "--gateway", "-g"]);
            let dest = req_opt(&p, "--destination", 0, "ip.route-add --destination <cidr> --gateway <gw>")?;
            let gw = req_opt(&p, "--gateway", 1, "ip.route-add --destination <cidr> --gateway <gw>")?;
            run_ssh_and_print(ssh, state, &format!("ip route add {} via {}", dest, gw)).await?;
        }
        "ip.route-add-dev" => {
            let p = parse_opts(rest, &["--destination", "-d", "--gateway", "-g", "--interface", "-i"]);
            let dest = req_opt(&p, "--destination", 0, "ip.route-add-dev")?;
            let gw = req_opt(&p, "--gateway", 1, "ip.route-add-dev")?;
            let iface = req_opt(&p, "--interface", 2, "ip.route-add-dev")?;
            run_ssh_and_print(ssh, state, &format!("ip route add {} via {} dev {}", dest, gw, iface)).await?;
        }
        "ip.route-del" => {
            let p = parse_opts(rest, &["--destination", "-d"]);
            let dest = req_opt(&p, "--destination", 0, "ip.route-del --destination <cidr>")?;
            run_ssh_and_print(ssh, state, &format!("ip route del {}", dest)).await?;
        }
        "ip.route-default" => {
            let p = parse_opts(rest, &["--gateway", "-g"]);
            let gw = req_opt(&p, "--gateway", 0, "ip.route-default --gateway <gw>")?;
            run_ssh_and_print(ssh, state, &format!("ip route add default via {}", gw)).await?;
        }
        "ip.neigh-show" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let cmd_str = match p.get("--interface").or(p.pos(0)) {
                Some(i) if !i.is_empty() => format!("ip neigh show dev {}", i),
                _ => "ip neigh show".into(),
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "ip.neigh-add" => {
            let p = parse_opts(rest, &["--ip", "--mac", "-m", "--interface", "-i", "--state", "-s"]);
            let ip = req_opt(&p, "--ip", 0, "ip.neigh-add")?;
            let mac = req_opt(&p, "--mac", 1, "ip.neigh-add")?;
            let iface = p.get("--interface").unwrap_or("eth0");
            let st = p.get("--state").unwrap_or("permanent");
            run_ssh_and_print(
                ssh,
                state,
                &format!("ip neigh add {} lladdr {} dev {} nud {}", ip, mac, iface, st),
            )
            .await?;
        }
        "ip.neigh-del" => {
            let p = parse_opts(rest, &["--ip", "--interface", "-i"]);
            let ip = req_opt(&p, "--ip", 0, "ip.neigh-del --ip <ip>")?;
            let iface = p.get("--interface").unwrap_or("eth0");
            run_ssh_and_print(ssh, state, &format!("ip neigh del {} dev {}", ip, iface)).await?;
        }
        "ip.neigh-flush" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let cmd_str = match p.get("--interface").or(p.pos(0)) {
                Some(i) if !i.is_empty() => format!("ip neigh flush dev {}", i),
                _ => "ip neigh flush all".into(),
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "ip.stats" => run_ssh_and_print(ssh, state, "ip -s link show").await?,
        "ip.stats-dev" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = req_opt(&p, "--interface", 0, "ip.stats-dev --interface <iface>")?;
            run_ssh_and_print(ssh, state, &format!("ip -s link show dev {}", iface)).await?;
        }
        "ip.custom" => {
            if rest.is_empty() {
                return Err(BmcError::InvalidArgs("Usage: ip.custom <args...>".into()));
            }
            run_ssh_and_print(ssh, state, &rest.join(" ")).await?;
        }

        // ── Netcat ──────────────────────────────────────────────────────────
        "nc.port-check" => {
            let p = parse_opts(rest, &["--host", "-h", "--port", "-p", "--timeout", "-t"]);
            let host = req_opt(&p, "--host", 0, "nc.port-check --host <h> --port <p>")?;
            let port = req_opt(&p, "--port", 1, "nc.port-check --host <h> --port <p>")?;
            let t = p.get("--timeout").unwrap_or("5");
            run_ssh_and_print(ssh, state, &format!("nc -zv -w {} {} {}", t, host, port)).await?;
        }
        "nc.connect" => {
            let p = parse_opts(rest, &["--host", "-h", "--port", "-p"]);
            let host = req_opt(&p, "--host", 0, "nc.connect --host <h> --port <p>")?;
            let port = req_opt(&p, "--port", 1, "nc.connect --host <h> --port <p>")?;
            run_ssh_and_print(ssh, state, &format!("nc -v {} {}", host, port)).await?;
        }
        "nc.listen" => {
            let p = parse_opts(rest, &["--port", "-p"]);
            let port = req_opt(&p, "--port", 0, "nc.listen --port <p>")?;
            run_ssh_and_print(ssh, state, &format!("nc -l -v -p {}", port)).await?;
        }
        "nc.send" => {
            let p = parse_opts(rest, &["--host", "-h", "--port", "-p", "--message", "-m", "--timeout", "-t"]);
            let host = req_opt(&p, "--host", 0, "nc.send")?;
            let port = req_opt(&p, "--port", 1, "nc.send")?;
            let msg = req_opt(&p, "--message", 2, "nc.send")?;
            let t = p.get("--timeout").unwrap_or("5");
            run_ssh_and_print(ssh, state, &format!("echo '{}' | nc -w {} {} {}", msg, t, host, port))
                .await?;
        }
        "nc.send-udp" => {
            let p = parse_opts(rest, &["--host", "-h", "--port", "-p", "--message", "-m", "--timeout", "-t"]);
            let host = req_opt(&p, "--host", 0, "nc.send-udp")?;
            let port = req_opt(&p, "--port", 1, "nc.send-udp")?;
            let msg = req_opt(&p, "--message", 2, "nc.send-udp")?;
            let t = p.get("--timeout").unwrap_or("5");
            run_ssh_and_print(ssh, state, &format!("echo '{}' | nc -u -w {} {} {}", msg, t, host, port))
                .await?;
        }
        "nc.port-scan" => {
            let p = parse_opts(rest, &["--host", "-h", "--start", "-s", "--end", "-e", "--timeout", "-t"]);
            let host = req_opt(&p, "--host", 0, "nc.port-scan")?;
            let start = req_opt(&p, "--start", 1, "nc.port-scan")?;
            let end = req_opt(&p, "--end", 2, "nc.port-scan")?;
            let t = p.get("--timeout").unwrap_or("2");
            run_ssh_and_print(ssh, state, &format!("nc -zv -w {} {} {}-{}", t, host, start, end))
                .await?;
        }
        "nc.http-test" => {
            let p = parse_opts(rest, &["--host", "-h", "--port", "-p", "--path"]);
            let host = req_opt(&p, "--host", 0, "nc.http-test")?;
            let port = p.get("--port").unwrap_or("80");
            let path = p.get("--path").unwrap_or("/");
            run_ssh_and_print(
                ssh,
                state,
                &format!("printf 'GET {} HTTP/1.0\\r\\nHost: {}\\r\\n\\r\\n' | nc -w 5 {} {}", path, host, host, port),
            )
            .await?;
        }
        "nc.custom" => {
            if rest.is_empty() {
                return Err(BmcError::InvalidArgs("Usage: nc.custom <args...>".into()));
            }
            run_ssh_and_print(ssh, state, &format!("nc {}", rest.join(" "))).await?;
        }

        // ── LLDP ────────────────────────────────────────────────────────────
        "lldp.neighbors" => run_ssh_and_print(ssh, state, "lldpctl").await?,
        "lldp.neighbors-dev" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth0");
            run_ssh_and_print(ssh, state, &format!("lldpctl {}", iface)).await?;
        }
        "lldp.neighbors-json" => run_ssh_and_print(ssh, state, "lldpctl -f json").await?,
        "lldp.neighbors-json-dev" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth0");
            run_ssh_and_print(ssh, state, &format!("lldpctl -f json {}", iface)).await?;
        }
        "lldp.neighbors-xml" => run_ssh_and_print(ssh, state, "lldpctl -f xml").await?,
        "lldp.neighbors-details" => run_ssh_and_print(ssh, state, "lldpcli show neighbors details").await?,
        "lldp.neighbors-details-port" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth0");
            run_ssh_and_print(ssh, state, &format!("lldpcli show neighbors ports {} details", iface))
                .await?;
        }
        "lldp.chassis" => run_ssh_and_print(ssh, state, "lldpcli show chassis").await?,
        "lldp.statistics" => run_ssh_and_print(ssh, state, "lldpcli show statistics").await?,
        "lldp.statistics-summary" => {
            run_ssh_and_print(ssh, state, "lldpcli show statistics summary").await?
        }
        "lldp.interfaces" => run_ssh_and_print(ssh, state, "lldpcli show interfaces").await?,
        "lldp.config" => run_ssh_and_print(ssh, state, "lldpcli show configuration").await?,
        "lldp.status" => run_ssh_and_print(ssh, state, "systemctl status lldpd").await?,
        "lldp.tlv-show" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth0");
            run_ssh_and_print(ssh, state, &format!("lldptool get-tlv -n -i {}", iface)).await?;
        }
        "lldp.tlv-local" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth0");
            run_ssh_and_print(ssh, state, &format!("lldptool get-tlv -i {}", iface)).await?;
        }
        "lldp.tlv-get" => {
            let p = parse_opts(rest, &["--interface", "-i", "--tlv", "-t"]);
            let iface = p.get("--interface").unwrap_or("eth0");
            let tlv = req_opt(&p, "--tlv", 0, "lldp.tlv-get --tlv <tlv>")?;
            run_ssh_and_print(ssh, state, &format!("lldptool get-tlv -n -i {} -V {}", iface, tlv))
                .await?;
        }
        "lldp.admin-status" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth0");
            run_ssh_and_print(ssh, state, &format!("lldptool get-lldp -i {} adminStatus", iface))
                .await?;
        }
        "lldp.enable" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth0");
            run_ssh_and_print(ssh, state, &format!("lldptool set-lldp -i {} adminStatus=rxtx", iface))
                .await?;
        }
        "lldp.disable" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth0");
            run_ssh_and_print(
                ssh,
                state,
                &format!("lldptool set-lldp -i {} adminStatus=disabled", iface),
            )
            .await?;
        }
        "lldp.capture" => {
            let p = parse_opts(rest, &["--interface", "-i", "--count", "-c"]);
            let iface = p.get("--interface").unwrap_or("eth0");
            let count = p.get("--count").unwrap_or("2");
            run_ssh_and_print(
                ssh,
                state,
                &format!("tcpdump -i {} -nn -s0 -v -c {} ether proto 0x88cc", iface, count),
            )
            .await?;
        }
        "lldp.neighbor-summary" => {
            run_ssh_and_print(ssh, state, "lldpctl | grep -E 'Interface:|SysName:|PortID:|PortDescr:'")
                .await?;
        }
        "lldp.neighbor-mgmt-ip" => {
            run_ssh_and_print(ssh, state, "lldpctl | grep -E 'Interface:|SysName:|MgmtIP:'").await?;
        }
        "lldp.custom" => {
            if rest.is_empty() {
                return Err(BmcError::InvalidArgs("Usage: lldp.custom <cmd...>".into()));
            }
            run_ssh_and_print(ssh, state, &rest.join(" ")).await?;
        }

        // ── Redfish EthernetInterfaces ──────────────────────────────────────
        "net.interfaces" => {
            rf_req(redfish, state, Method::GET, "/redfish/v1/Managers/bmc/EthernetInterfaces", None)
                .await?;
        }
        "net.interface.get" | "net.hostname.get" | "net.mtu.get" | "net.fqdn.get"
        | "net.mac.get" | "net.dhcp.status" | "net.ipv4.list" | "net.ipv6.list"
        | "net.ipv6.gateway.get" | "net.nameservers.get" | "net.link.status" | "net.vlan.get" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = req_opt(&p, "--interface", 0, &format!("{} --interface <iface>", cmd))?;
            rf_req(
                redfish,
                state,
                Method::GET,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                None,
            )
            .await?;
        }
        "net.hostname.set" => {
            let p = parse_opts(rest, &["--interface", "-i", "--hostname"]);
            let iface = req_opt(&p, "--interface", 0, "net.hostname.set")?;
            let host = req_opt(&p, "--hostname", 1, "net.hostname.set")?;
            let body = json!({ "HostName": host }).to_string();
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body),
            )
            .await?;
        }
        "net.mtu.set" => {
            let p = parse_opts(rest, &["--interface", "-i", "--mtu", "-m"]);
            let iface = req_opt(&p, "--interface", 0, "net.mtu.set")?;
            let mtu: i64 = req_opt(&p, "--mtu", 1, "net.mtu.set")?
                .parse()
                .map_err(|_| BmcError::InvalidArgs("mtu must be an integer".into()))?;
            let body = json!({ "MTUSize": mtu }).to_string();
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body),
            )
            .await?;
        }
        "net.fqdn.set" => {
            let p = parse_opts(rest, &["--interface", "-i", "--fqdn", "-f"]);
            let iface = req_opt(&p, "--interface", 0, "net.fqdn.set")?;
            let fqdn = req_opt(&p, "--fqdn", 1, "net.fqdn.set")?;
            let body = json!({ "FQDN": fqdn }).to_string();
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body),
            )
            .await?;
        }
        "net.mac.set" => {
            let p = parse_opts(rest, &["--interface", "-i", "--mac", "-m"]);
            let iface = req_opt(&p, "--interface", 0, "net.mac.set")?;
            let mac = req_opt(&p, "--mac", 1, "net.mac.set")?;
            let body = json!({ "MACAddress": mac }).to_string();
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body),
            )
            .await?;
        }
        "net.dhcp.enable" => {
            let p = parse_opts(rest, &["--interface", "-i", "--version", "-v"]);
            let iface = req_opt(&p, "--interface", 0, "net.dhcp.enable")?;
            let ver = p.get("--version").unwrap_or("v4").to_lowercase();
            let body = match ver.as_str() {
                "both" => json!({"DHCPv4":{"DHCPEnabled":true},"DHCPv6":{"OperatingMode":"Enabled"}}),
                "v6" => json!({"DHCPv6":{"OperatingMode":"Enabled"}}),
                _ => json!({"DHCPv4":{"DHCPEnabled":true}}),
            };
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body.to_string()),
            )
            .await?;
        }
        "net.dhcp.disable" => {
            let p = parse_opts(rest, &["--interface", "-i", "--version", "-v"]);
            let iface = req_opt(&p, "--interface", 0, "net.dhcp.disable")?;
            let ver = p.get("--version").unwrap_or("v4").to_lowercase();
            let body = match ver.as_str() {
                "both" => json!({"DHCPv4":{"DHCPEnabled":false},"DHCPv6":{"OperatingMode":"Disabled"}}),
                "v6" => json!({"DHCPv6":{"OperatingMode":"Disabled"}}),
                _ => json!({"DHCPv4":{"DHCPEnabled":false}}),
            };
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body.to_string()),
            )
            .await?;
        }
        "net.dhcp.config" => {
            let p = parse_opts(rest, &["--interface", "-i", "--dns", "--ntp", "--domain"]);
            let iface = req_opt(&p, "--interface", 0, "net.dhcp.config")?;
            let dns = p.get("--dns").map(|v| v != "false").unwrap_or(true);
            let ntp = p.get("--ntp").map(|v| v != "false").unwrap_or(true);
            let dom = p.get("--domain").map(|v| v != "false").unwrap_or(true);
            let body = json!({
                "DHCPv4": {
                    "UseDNSServers": dns,
                    "UseNTPServers": ntp,
                    "UseDomainName": dom
                }
            });
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body.to_string()),
            )
            .await?;
        }
        "net.ipv6.slaac.enable" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = req_opt(&p, "--interface", 0, "net.ipv6.slaac.enable")?;
            let body = json!({"StatelessAddressAutoConfig":{"IPv6AutoConfigEnabled":true}});
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body.to_string()),
            )
            .await?;
        }
        "net.ipv6.slaac.disable" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = req_opt(&p, "--interface", 0, "net.ipv6.slaac.disable")?;
            let body = json!({"StatelessAddressAutoConfig":{"IPv6AutoConfigEnabled":false}});
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body.to_string()),
            )
            .await?;
        }
        "net.ipv4.add" => {
            let p = parse_opts(rest, &["--interface", "-i", "--address", "-a", "--netmask", "-n", "--gateway", "-g"]);
            let iface = req_opt(&p, "--interface", 0, "net.ipv4.add")?;
            let addr = req_opt(&p, "--address", 1, "net.ipv4.add")?;
            let mask = req_opt(&p, "--netmask", 2, "net.ipv4.add")?;
            let gw = p.get("--gateway").unwrap_or("");
            let entry = if gw.is_empty() {
                json!({"Address": addr, "SubnetMask": mask})
            } else {
                json!({"Address": addr, "SubnetMask": mask, "Gateway": gw})
            };
            let body = json!({"IPv4StaticAddresses": [entry]});
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body.to_string()),
            )
            .await?;
        }
        "net.ipv4.delete" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = req_opt(&p, "--interface", 0, "net.ipv4.delete")?;
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some("{\"IPv4StaticAddresses\":[null]}".into()),
            )
            .await?;
        }
        "net.ipv6.add" => {
            let p = parse_opts(rest, &["--interface", "-i", "--address", "-a", "--prefix", "-p"]);
            let iface = req_opt(&p, "--interface", 0, "net.ipv6.add")?;
            let addr = req_opt(&p, "--address", 1, "net.ipv6.add")?;
            let prefix: i64 = p.get("--prefix").unwrap_or("64").parse().unwrap_or(64);
            let body = json!({"IPv6StaticAddresses": [{"Address": addr, "PrefixLength": prefix}]});
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body.to_string()),
            )
            .await?;
        }
        "net.ipv6.delete" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = req_opt(&p, "--interface", 0, "net.ipv6.delete")?;
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some("{\"IPv6StaticAddresses\":[null]}".into()),
            )
            .await?;
        }
        "net.ipv6.gateway.set" => {
            let p = parse_opts(rest, &["--interface", "-i", "--gateway", "-g"]);
            let iface = req_opt(&p, "--interface", 0, "net.ipv6.gateway.set")?;
            let gw = req_opt(&p, "--gateway", 1, "net.ipv6.gateway.set")?;
            let body = json!({"IPv6DefaultGateway": gw});
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body.to_string()),
            )
            .await?;
        }
        "net.nameservers.set" => {
            let p = parse_opts(rest, &["--interface", "-i", "--servers", "-s"]);
            let iface = req_opt(&p, "--interface", 0, "net.nameservers.set")?;
            let servers: Vec<Value> = req_opt(&p, "--servers", 1, "net.nameservers.set")?
                .split(',')
                .map(|s| Value::String(s.trim().to_string()))
                .collect();
            let body = json!({"StaticNameServers": servers});
            rf_req(
                redfish,
                state,
                Method::PATCH,
                &format!("/redfish/v1/Managers/bmc/EthernetInterfaces/{}", iface),
                Some(body.to_string()),
            )
            .await?;
        }
        "net.diagnostic.simple-fix" => {
            let p = parse_opts(rest, &["--peer-ip", "-p"]);
            let peer = req_opt(&p, "--peer-ip", 0, "net.diagnostic.simple-fix --peer-ip <ip>")?;
            let script_path = {
                let s = state.read().await;
                Path::new(&s.shell_home).join("simple-fix.sh")
            };
            if !script_path.exists() {
                return Err(BmcError::InvalidArgs(format!(
                    "Diagnostic script not found at {}",
                    script_path.display()
                )));
            }
            let content = tokio::fs::read(&script_path).await?;
            let out = ssh
                .exec_raw(
                    &format!("sh -s '{}'", peer),
                    Some(&content),
                    std::time::Duration::from_secs(60),
                )
                .await?;
            state.write().await.write_output(&out.stdout);
        }

        // ── ethtool ─────────────────────────────────────────────────────────
        "ethtool.show" => ethtool_cmd(rest, state, ssh, "").await?,
        "ethtool.link" => {
            let p = parse_opts(rest, &["--interface", "-i"]);
            let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth2");
            run_ssh_and_print(ssh, state, &format!("ethtool {} | grep 'Link detected'", iface))
                .await?;
        }
        "ethtool.stats" => ethtool_cmd(rest, state, ssh, "-S ").await?,
        "ethtool.driver" => ethtool_cmd(rest, state, ssh, "-i ").await?,
        "ethtool.ring" => ethtool_cmd(rest, state, ssh, "-g ").await?,
        "ethtool.pause" => ethtool_cmd(rest, state, ssh, "-a ").await?,
        "ethtool.coalesce" => ethtool_cmd(rest, state, ssh, "-c ").await?,
        "ethtool.features" => ethtool_cmd(rest, state, ssh, "-k ").await?,
        "ethtool.speed" => {
            let p = parse_opts(rest, &["--interface", "-i", "--speed", "-s", "--duplex", "-d"]);
            let iface = p.get("--interface").unwrap_or("eth2");
            let speed = req_opt(&p, "--speed", 0, "ethtool.speed --speed <mbps>")?;
            let duplex = p.get("--duplex").unwrap_or("full");
            run_ssh_and_print(
                ssh,
                state,
                &format!("ethtool -s {} speed {} duplex {}", iface, speed, duplex),
            )
            .await?;
        }
        "ethtool.autoneg" => {
            let p = parse_opts(rest, &["--interface", "-i", "--enable", "-e"]);
            let iface = p.get("--interface").unwrap_or("eth2");
            let en = p.get("--enable").map(|v| v != "false").unwrap_or(true);
            run_ssh_and_print(
                ssh,
                state,
                &format!("ethtool -s {} autoneg {}", iface, if en { "on" } else { "off" }),
            )
            .await?;
        }
        "ethtool.custom" => {
            let p = parse_opts(rest, &["--command", "-c"]);
            let c = p.get("--command").map(str::to_string).unwrap_or_else(|| rest.join(" "));
            run_ssh_and_print(ssh, state, &format!("ethtool {}", c)).await?;
        }

        // ── tcpdump ─────────────────────────────────────────────────────────
        "tcpdump.arp" => tcpdump_simple(rest, state, ssh, "arp", "eth2", "10").await?,
        "tcpdump.icmp" => tcpdump_simple(rest, state, ssh, "icmp", "eth2", "10").await?,
        "tcpdump.host" => {
            let p = parse_opts(rest, &["--ip", "--interface", "-i", "--count", "-c"]);
            let ip = req_opt(&p, "--ip", 0, "tcpdump.host --ip <ip>")?;
            let iface = p.get("--interface").unwrap_or("eth2");
            let count: i32 = p.get("--count").unwrap_or("20").parse().unwrap_or(20);
            let cmd_str = if count > 0 {
                format!("tcpdump -i {} -n host {} -c {}", iface, ip, count)
            } else {
                format!("tcpdump -i {} -n host {}", iface, ip)
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "tcpdump.port" => {
            let p = parse_opts(rest, &["--port", "-p", "--interface", "-i", "--count", "-c"]);
            let port = req_opt(&p, "--port", 0, "tcpdump.port --port <port>")?;
            let iface = p.get("--interface").unwrap_or("eth0");
            let count: i32 = p.get("--count").unwrap_or("10").parse().unwrap_or(10);
            let cmd_str = if count > 0 {
                format!("tcpdump -i {} -n port {} -c {}", iface, port, count)
            } else {
                format!("tcpdump -i {} -n port {}", iface, port)
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "tcpdump.verbose" => {
            let p = parse_opts(rest, &["--interface", "-i", "--count", "-c", "--verbosity", "-v"]);
            let iface = p.get("--interface").unwrap_or("eth2");
            let count: i32 = p.get("--count").unwrap_or("10").parse().unwrap_or(10);
            let v: usize = p.get("--verbosity").unwrap_or("1").parse().unwrap_or(1).clamp(1, 3);
            let vflag = format!("-{}", "v".repeat(v));
            let cmd_str = if count > 0 {
                format!("tcpdump -i {} -n {} -c {}", iface, vflag, count)
            } else {
                format!("tcpdump -i {} -n {}", iface, vflag)
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "tcpdump.save" => {
            let p = parse_opts(rest, &["--interface", "-i", "--file", "-f", "--count", "-c"]);
            let iface = p.get("--interface").unwrap_or("eth2");
            let file = p.get("--file").unwrap_or("/tmp/capture.pcap");
            let count: i32 = p.get("--count").unwrap_or("100").parse().unwrap_or(100);
            let cmd_str = if count > 0 {
                format!("tcpdump -i {} -n -w {} -c {}", iface, file, count)
            } else {
                format!("tcpdump -i {} -n -w {}", iface, file)
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "tcpdump.read" => {
            let p = parse_opts(rest, &["--file", "-f", "--count", "-c"]);
            let file = req_opt(&p, "--file", 0, "tcpdump.read --file <pcap>")?;
            let count: i32 = p.get("--count").unwrap_or("20").parse().unwrap_or(20);
            let cmd_str = if count > 0 {
                format!("tcpdump -n -r {} -c {}", file, count)
            } else {
                format!("tcpdump -n -r {}", file)
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "tcpdump.filter" => {
            let p = parse_opts(rest, &["--interface", "-i", "--filter", "-f", "--count", "-c"]);
            let iface = p.get("--interface").unwrap_or("eth2");
            let filter = req_opt(&p, "--filter", 0, "tcpdump.filter --filter <expr>")?;
            let count: i32 = p.get("--count").unwrap_or("10").parse().unwrap_or(10);
            let cmd_str = if count > 0 {
                format!("tcpdump -i {} -n '{}' -c {}", iface, filter, count)
            } else {
                format!("tcpdump -i {} -n '{}'", iface, filter)
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "tcpdump.between" => {
            let p = parse_opts(rest, &["--host1", "-h1", "--host2", "-h2", "--interface", "-i", "--count", "-c"]);
            let h1 = req_opt(&p, "--host1", 0, "tcpdump.between --host1 <a> --host2 <b>")?;
            let h2 = req_opt(&p, "--host2", 1, "tcpdump.between --host1 <a> --host2 <b>")?;
            let iface = p.get("--interface").unwrap_or("eth2");
            let count: i32 = p.get("--count").unwrap_or("20").parse().unwrap_or(20);
            let cmd_str = if count > 0 {
                format!("tcpdump -i {} -n 'host {} and host {}' -c {}", iface, h1, h2, count)
            } else {
                format!("tcpdump -i {} -n 'host {} and host {}'", iface, h1, h2)
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "tcpdump.syn" => {
            tcpdump_simple(rest, state, ssh, "'tcp[tcpflags] & tcp-syn != 0'", "eth0", "10").await?;
        }
        "tcpdump.custom" => {
            let p = parse_opts(rest, &["--command", "-c"]);
            let c = p.get("--command").map(str::to_string).unwrap_or_else(|| rest.join(" "));
            run_ssh_and_print(ssh, state, &format!("tcpdump {}", c)).await?;
        }

        _ => return Ok(false),
    }
    Ok(true)
}

async fn rf_req(
    redfish: &RedfishClient,
    state: &SharedState,
    method: Method,
    path: &str,
    body: Option<String>,
) -> Result<()> {
    let (_status, res) = redfish.request(method, path, body.as_deref()).await?;
    state.write().await.write_output(&res);
    Ok(())
}

async fn ethtool_cmd(
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
    flag: &str,
) -> Result<()> {
    let p = parse_opts(rest, &["--interface", "-i"]);
    let iface = p.get("--interface").or(p.pos(0)).unwrap_or("eth2");
    run_ssh_and_print(ssh, state, &format!("ethtool {}{}", flag, iface)).await
}

async fn tcpdump_simple(
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
    expr: &str,
    default_iface: &str,
    default_count: &str,
) -> Result<()> {
    let p = parse_opts(rest, &["--interface", "-i", "--count", "-c"]);
    let iface = p.get("--interface").unwrap_or(default_iface);
    let count: i32 = p
        .get("--count")
        .unwrap_or(default_count)
        .parse()
        .unwrap_or(10);
    let cmd_str = if count > 0 {
        format!("tcpdump -i {} -n {} -c {}", iface, expr, count)
    } else {
        format!("tcpdump -i {} -n {}", iface, expr)
    };
    run_ssh_and_print(ssh, state, &cmd_str).await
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

fn req_opt<'a>(p: &'a Parsed, key: &str, pos_idx: usize, usage: &str) -> Result<&'a str> {
    p.get(key)
        .or(p.pos(pos_idx))
        .ok_or_else(|| BmcError::InvalidArgs(format!("Usage: {}", usage)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_network_flags_and_positionals() {
        let args: Vec<String> = vec!["-i".into(), "eth2".into(), "-c".into(), "5".into()];
        let p = parse_opts(&args, &["--interface", "-i", "--count", "-c"]);
        assert_eq!(p.get("--interface"), Some("eth2"));
        assert_eq!(p.get("--count"), Some("5"));
    }
}

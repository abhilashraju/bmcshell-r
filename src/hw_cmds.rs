use std::collections::{BTreeSet, HashMap};

use colored::Colorize;
use serde_json::Value;

use crate::cli::run_ssh_and_print;
use crate::error::{BmcError, Result};
use crate::ssh::SshManager;
use crate::state::SharedState;

const I2C_ADDRESS_MAP_SH: &str = include_str!("../resources/i2c_address_map.sh");
const I2C_DEVICES_DETAILED_SH: &str = include_str!("../resources/i2c_devices_detailed.sh");
const I2C_FIND_DEVICE_SH: &str = include_str!("../resources/i2c_find_device.sh");
const I2C_MAP_BUS_SH: &str = include_str!("../resources/i2c_map_bus.sh");

const VPD_JSON: &str = "/var/lib/vpd/vpd_inventory.json";

pub const HW_COMMANDS: &[&str] = &[
    // I2C (46)
    "i2c.detect",
    "i2c.detectAll",
    "i2c.buses",
    "i2c.busesInfo",
    "i2c.get",
    "i2c.getWord",
    "i2c.getBlock",
    "i2c.set",
    "i2c.setWord",
    "i2c.setBlock",
    "i2c.dump",
    "i2c.dumpWord",
    "i2c.dumpBlock",
    "i2c.dumpRange",
    "i2c.eepromRead",
    "i2c.eepromDump",
    "i2c.eepromWrite",
    "i2c.devices",
    "i2c.devicesDetailed",
    "i2c.findDevice",
    "i2c.mapBus",
    "i2c.addressMap",
    "i2c.deviceInfo",
    "i2c.pathToAddress",
    "i2c.addressToPath",
    "i2c.tree",
    "i2c.drivers",
    "i2c.driverInfo",
    "i2c.bind",
    "i2c.unbind",
    "i2c.transferWrite",
    "i2c.transferRead",
    "i2c.scan",
    "i2c.probe",
    "i2c.watch",
    "i2c.trace",
    "i2c.traceOff",
    "i2c.traceShow",
    "i2c.traceClear",
    "i2c.stats",
    "i2c.decode",
    "i2c.sensors",
    "i2c.sensorsDetect",
    "i2c.vpdRead",
    "i2c.fruRead",
    "i2c.help",
    // VPD (20)
    "vpd.refresh",
    "vpd.show",
    "vpd.show-pretty",
    "vpd.list-eeprom-paths",
    "vpd.list-inventory-paths",
    "vpd.search-inventory-path",
    "vpd.list-location-codes",
    "vpd.search-location-code",
    "vpd.list-pretty-names",
    "vpd.find-pretty-name",
    "vpd.list-interfaces",
    "vpd.find-by-interface",
    "vpd.list-connectors",
    "vpd.list-pcie-devices",
    "vpd.list-pcie-slots",
    "vpd.list-cables",
    "vpd.summary",
    "vpd.table",
    "vpd.grep",
    "vpd.help",
    // PLDM (1)
    "pldmtool",
    // RBMC (11)
    "rbmc.display",
    "rbmc.display-extended",
    "rbmc.display-json",
    "rbmc.display-extended-json",
    "rbmc.set-disable-redundancy-override",
    "rbmc.clear-disable-redundancy-override",
    "rbmc.reset-sibling",
    "rbmc.failover",
    "rbmc.force-failover",
    "rbmc.help",
    "rbmc.custom",
    // DataSync (11)
    "datasync.status",
    "datasync.full-sync",
    "datasync.enable",
    "datasync.disable",
    "datasync.sync-failure",
    "datasync.test-sync",
    "datasync.list-config-paths",
    "datasync.get-sync-cfg",
    "datasync.watching-paths",
    "datasync.help",
    "datasync.custom",
];

pub async fn dispatch(
    cmd: &str,
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
) -> Result<bool> {
    match cmd {
        // ── I2C Commands ────────────────────────────────────────────────────
        "i2c.detect" => {
            let bus = req(rest, 0, "i2c.detect <bus>")?;
            run_ssh_and_print(ssh, state, &format!("i2cdetect -y {}", bus)).await?;
        }
        "i2c.detectAll" => {
            run_ssh_and_print(
                ssh,
                state,
                "for bus in $(ls /dev/i2c-* 2>/dev/null | sed 's/.*i2c-//' | sort -n); do echo \"=== I2C Bus $bus ===\"; i2cdetect -y $bus; echo; done",
            )
            .await?;
        }
        "i2c.buses" => {
            run_ssh_and_print(ssh, state, "i2cdetect -l").await?;
        }
        "i2c.busesInfo" => {
            run_ssh_and_print(
                ssh,
                state,
                "for bus in /sys/bus/i2c/devices/i2c-*; do echo \"=== $(basename $bus) ===\"; cat $bus/name 2>/dev/null; ls -l $bus/device 2>/dev/null | awk '{print \"  Driver: \" $NF}'; done",
            )
            .await?;
        }
        "i2c.get" => {
            let bus = req(rest, 0, "i2c.get <bus> <dev> <reg>")?;
            let dev = req(rest, 1, "i2c.get <bus> <dev> <reg>")?;
            let reg = req(rest, 2, "i2c.get <bus> <dev> <reg>")?;
            run_ssh_and_print(ssh, state, &format!("i2cget -y {} {} {} b", bus, dev, reg)).await?;
        }
        "i2c.getWord" => {
            let bus = req(rest, 0, "i2c.getWord <bus> <dev> <reg>")?;
            let dev = req(rest, 1, "i2c.getWord <bus> <dev> <reg>")?;
            let reg = req(rest, 2, "i2c.getWord <bus> <dev> <reg>")?;
            run_ssh_and_print(ssh, state, &format!("i2cget -y {} {} {} w", bus, dev, reg)).await?;
        }
        "i2c.getBlock" => {
            let bus = req(rest, 0, "i2c.getBlock <bus> <dev> <reg>")?;
            let dev = req(rest, 1, "i2c.getBlock <bus> <dev> <reg>")?;
            let reg = req(rest, 2, "i2c.getBlock <bus> <dev> <reg>")?;
            run_ssh_and_print(ssh, state, &format!("i2cget -y {} {} {} i", bus, dev, reg)).await?;
        }
        "i2c.set" => {
            let bus = req(rest, 0, "i2c.set <bus> <dev> <reg> <val>")?;
            let dev = req(rest, 1, "i2c.set <bus> <dev> <reg> <val>")?;
            let reg = req(rest, 2, "i2c.set <bus> <dev> <reg> <val>")?;
            let val = req(rest, 3, "i2c.set <bus> <dev> <reg> <val>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!("i2cset -y {} {} {} {} b", bus, dev, reg, val),
            )
            .await?;
        }
        "i2c.setWord" => {
            let bus = req(rest, 0, "i2c.setWord <bus> <dev> <reg> <val>")?;
            let dev = req(rest, 1, "i2c.setWord <bus> <dev> <reg> <val>")?;
            let reg = req(rest, 2, "i2c.setWord <bus> <dev> <reg> <val>")?;
            let val = req(rest, 3, "i2c.setWord <bus> <dev> <reg> <val>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!("i2cset -y {} {} {} {} w", bus, dev, reg, val),
            )
            .await?;
        }
        "i2c.setBlock" => {
            if rest.len() < 4 {
                return Err(BmcError::InvalidArgs(
                    "Usage: i2c.setBlock <bus> <dev> <reg> <v1> [v2...]".into(),
                ));
            }
            let vals = rest[3..].join(" ");
            run_ssh_and_print(
                ssh,
                state,
                &format!("i2cset -y {} {} {} {} i", rest[0], rest[1], rest[2], vals),
            )
            .await?;
        }
        "i2c.dump" => {
            let bus = req(rest, 0, "i2c.dump <bus> <dev>")?;
            let dev = req(rest, 1, "i2c.dump <bus> <dev>")?;
            run_ssh_and_print(ssh, state, &format!("i2cdump -y {} {} b", bus, dev)).await?;
        }
        "i2c.dumpWord" => {
            let bus = req(rest, 0, "i2c.dumpWord <bus> <dev>")?;
            let dev = req(rest, 1, "i2c.dumpWord <bus> <dev>")?;
            run_ssh_and_print(ssh, state, &format!("i2cdump -y {} {} w", bus, dev)).await?;
        }
        "i2c.dumpBlock" => {
            let bus = req(rest, 0, "i2c.dumpBlock <bus> <dev>")?;
            let dev = req(rest, 1, "i2c.dumpBlock <bus> <dev>")?;
            run_ssh_and_print(ssh, state, &format!("i2cdump -y {} {} i", bus, dev)).await?;
        }
        "i2c.dumpRange" => {
            let bus = req(rest, 0, "i2c.dumpRange <bus> <dev> <start> <end>")?;
            let dev = req(rest, 1, "i2c.dumpRange <bus> <dev> <start> <end>")?;
            let start = req(rest, 2, "i2c.dumpRange <bus> <dev> <start> <end>")?;
            let end = req(rest, 3, "i2c.dumpRange <bus> <dev> <start> <end>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!("i2cdump -y -r {}-{} {} {} b", start, end, bus, dev),
            )
            .await?;
        }
        "i2c.eepromRead" => {
            let bus = req(rest, 0, "i2c.eepromRead <bus> <dev> [size]")?;
            let dev = req(rest, 1, "i2c.eepromRead <bus> <dev> [size]")?;
            let size = rest.get(2).map(String::as_str).unwrap_or("256");
            let clean = dev.replace("0x", "00");
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "dd if=/sys/bus/i2c/devices/{}-{}/eeprom bs=1 count={} 2>/dev/null | hexdump -C",
                    bus, clean, size
                ),
            )
            .await?;
        }
        "i2c.eepromDump" => {
            let bus = req(rest, 0, "i2c.eepromDump <bus> <dev> <outFile>")?;
            let dev = req(rest, 1, "i2c.eepromDump <bus> <dev> <outFile>")?;
            let out = req(rest, 2, "i2c.eepromDump <bus> <dev> <outFile>")?;
            let clean = dev.replace("0x", "00");
            run_ssh_and_print(
                ssh,
                state,
                &format!("cp /sys/bus/i2c/devices/{}-{}/eeprom {}", bus, clean, out),
            )
            .await?;
        }
        "i2c.eepromWrite" => {
            let bus = req(rest, 0, "i2c.eepromWrite <bus> <dev> <inFile>")?;
            let dev = req(rest, 1, "i2c.eepromWrite <bus> <dev> <inFile>")?;
            let infile = req(rest, 2, "i2c.eepromWrite <bus> <dev> <inFile>")?;
            let clean = dev.replace("0x", "00");
            run_ssh_and_print(
                ssh,
                state,
                &format!("dd if={} of=/sys/bus/i2c/devices/{}-{}/eeprom bs=1", infile, bus, clean),
            )
            .await?;
        }
        "i2c.devices" => {
            run_ssh_and_print(ssh, state, "ls -1 /sys/bus/i2c/devices/ | grep -v '^i2c-' | sort")
                .await?;
        }
        "i2c.devicesDetailed" => {
            exec_script(ssh, state, I2C_DEVICES_DETAILED_SH, &[]).await?;
        }
        "i2c.findDevice" => {
            let pat = req(rest, 0, "i2c.findDevice <pattern>")?;
            exec_script(ssh, state, I2C_FIND_DEVICE_SH, &[pat]).await?;
        }
        "i2c.mapBus" => {
            let bus = req(rest, 0, "i2c.mapBus <bus>")?;
            exec_script(ssh, state, I2C_MAP_BUS_SH, &[bus]).await?;
        }
        "i2c.addressMap" => {
            exec_script(ssh, state, I2C_ADDRESS_MAP_SH, &[]).await?;
        }
        "i2c.deviceInfo" => {
            let device = req(rest, 0, "i2c.deviceInfo <device>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "dev=/sys/bus/i2c/devices/{}; if [ -d \"$dev\" ]; then echo 'Device: {}'; devname=${{dev##*/}}; bus=${{devname%%-*}}; addr=${{devname##*-}}; echo 'Bus Number: '$bus; echo 'Slave Address: 0x'$addr; echo 'Device Path: '$dev; echo 'Name:'; cat $dev/name 2>/dev/null || echo '  N/A'; echo 'Driver:'; readlink $dev/driver 2>/dev/null | xargs basename || echo '  none'; echo 'Modalias:'; cat $dev/modalias 2>/dev/null || echo '  N/A'; [ -f $dev/eeprom ] && echo 'EEPROM: Available at '$dev'/eeprom'; else echo 'Device not found: {}'; fi",
                    device, device, device
                ),
            )
            .await?;
        }
        "i2c.pathToAddress" => {
            let path = req(rest, 0, "i2c.pathToAddress <devicePath>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "path='{}'; if [ -d \"$path\" ]; then devname=$(basename \"$path\"); bus=${{devname%%-*}}; addr=${{devname##*-}}; echo 'Device Path: '$path; echo 'Device Name: '$devname; echo 'Bus Number: '$bus; echo 'Slave Address: 0x'$addr; else echo 'Invalid device path'; fi",
                    path
                ),
            )
            .await?;
        }
        "i2c.addressToPath" => {
            let bus = req(rest, 0, "i2c.addressToPath <bus> <addr>")?;
            let addr = req(rest, 1, "i2c.addressToPath <bus> <addr>")?;
            let clean = addr.to_lowercase().replace("0x", "");
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "addr='{}'; bus='{}'; devname=\"$bus-00$addr\"; path=\"/sys/bus/i2c/devices/$devname\"; echo 'Bus Number: '$bus; echo 'Slave Address: 0x'$addr; echo 'Device Name: '$devname; echo 'Device Path: '$path; if [ -d \"$path\" ]; then echo 'Status: Device exists'; [ -f \"$path/name\" ] && echo 'Name: '$(cat \"$path/name\"); [ -f \"$path/eeprom\" ] && echo 'EEPROM: Available'; else echo 'Status: Device not registered'; fi",
                    clean, bus
                ),
            )
            .await?;
        }
        "i2c.tree" => {
            run_ssh_and_print(
                ssh,
                state,
                "tree -L 2 /sys/bus/i2c/devices/ 2>/dev/null || find /sys/bus/i2c/devices/ -maxdepth 2 -type d",
            )
            .await?;
        }
        "i2c.drivers" => {
            run_ssh_and_print(ssh, state, "ls -1 /sys/bus/i2c/drivers/").await?;
        }
        "i2c.driverInfo" => {
            let drv = req(rest, 0, "i2c.driverInfo <driver>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "echo 'Driver: {}'; echo 'Bound devices:'; ls -1 /sys/bus/i2c/drivers/{}/ 2>/dev/null | grep -E '^[0-9]+-' || echo 'None'",
                    drv, drv
                ),
            )
            .await?;
        }
        "i2c.bind" => {
            let drv = req(rest, 0, "i2c.bind <driver> <device>")?;
            let dev = req(rest, 1, "i2c.bind <driver> <device>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!("echo {} > /sys/bus/i2c/drivers/{}/bind", dev, drv),
            )
            .await?;
            println!("Device bound to driver.");
        }
        "i2c.unbind" => {
            let drv = req(rest, 0, "i2c.unbind <driver> <device>")?;
            let dev = req(rest, 1, "i2c.unbind <driver> <device>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!("echo {} > /sys/bus/i2c/drivers/{}/unbind", dev, drv),
            )
            .await?;
            println!("Device unbound from driver.");
        }
        "i2c.transferWrite" => {
            if rest.len() < 3 {
                return Err(BmcError::InvalidArgs(
                    "Usage: i2c.transferWrite <bus> <slaveAddr> <bytes...>".into(),
                ));
            }
            let bytes = rest[2..].join(" ");
            let count = bytes.split_whitespace().count();
            let command = format!("i2ctransfer -y {} w{}@{} {}", rest[0], count, rest[1], bytes);
            println!("Executing: {}", command);
            run_ssh_and_print(ssh, state, &command).await?;
        }
        "i2c.transferRead" => {
            let bus = req(rest, 0, "i2c.transferRead <bus> <slaveAddr> <count>")?;
            let addr = req(rest, 1, "i2c.transferRead <bus> <slaveAddr> <count>")?;
            let count = req(rest, 2, "i2c.transferRead <bus> <slaveAddr> <count>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!("i2ctransfer -y {} r{}@{}", bus, count, addr),
            )
            .await?;
        }
        "i2c.scan" => {
            let bus = req(rest, 0, "i2c.scan <bus>")?;
            run_ssh_and_print(ssh, state, &format!("i2cdetect -q -y {}", bus)).await?;
        }
        "i2c.probe" => {
            let bus = req(rest, 0, "i2c.probe <bus> <addr>")?;
            let addr = req(rest, 1, "i2c.probe <bus> <addr>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "i2cget -y {} {} 0x00 >/dev/null 2>&1 && echo 'Device responding at {}' || echo 'No device at {}'",
                    bus, addr, addr, addr
                ),
            )
            .await?;
        }
        "i2c.watch" => {
            let bus = req(rest, 0, "i2c.watch <bus> <dev> <reg>")?;
            let dev = req(rest, 1, "i2c.watch <bus> <dev> <reg>")?;
            let reg = req(rest, 2, "i2c.watch <bus> <dev> <reg>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "for i in $(seq 1 10); do echo -n \"[$(date +%H:%M:%S)] \"; i2cget -y {} {} {} b; sleep 1; done",
                    bus, dev, reg
                ),
            )
            .await?;
        }
        "i2c.trace" => {
            run_ssh_and_print(
                ssh,
                state,
                "echo 1 > /sys/kernel/debug/tracing/events/i2c/enable && echo 'I2C tracing enabled.'",
            )
            .await?;
        }
        "i2c.traceOff" => {
            run_ssh_and_print(
                ssh,
                state,
                "echo 0 > /sys/kernel/debug/tracing/events/i2c/enable && echo 'I2C tracing disabled'",
            )
            .await?;
        }
        "i2c.traceShow" => {
            run_ssh_and_print(ssh, state, "cat /sys/kernel/debug/tracing/trace").await?;
        }
        "i2c.traceClear" => {
            run_ssh_and_print(
                ssh,
                state,
                "echo > /sys/kernel/debug/tracing/trace && echo 'Trace buffer cleared'",
            )
            .await?;
        }
        "i2c.stats" => {
            let bus = req(rest, 0, "i2c.stats <bus>")?;
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "cat /sys/bus/i2c/devices/i2c-{}/statistics/* 2>/dev/null || echo 'Statistics not available'",
                    bus
                ),
            )
            .await?;
        }
        "i2c.decode" => {
            let kind = req(rest, 0, "i2c.decode <dimms|vaio>")?;
            match kind.to_lowercase().as_str() {
                "dimms" => run_ssh_and_print(ssh, state, "decode-dimms").await?,
                "vaio" => run_ssh_and_print(ssh, state, "decode-vaio").await?,
                _ => println!("Unknown decode type. Available: dimms, vaio"),
            }
        }
        "i2c.sensors" => {
            run_ssh_and_print(ssh, state, "sensors").await?;
        }
        "i2c.sensorsDetect" => {
            run_ssh_and_print(ssh, state, "sensors-detect --auto").await?;
        }
        "i2c.vpdRead" => {
            let bus = req(rest, 0, "i2c.vpdRead <bus> <addr>")?;
            let addr = req(rest, 1, "i2c.vpdRead <bus> <addr>")?;
            let clean = addr.replace("0x", "00");
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "dd if=/sys/bus/i2c/devices/{}-{}/eeprom bs=1 count=256 2>/dev/null | hexdump -C | head -20",
                    bus, clean
                ),
            )
            .await?;
        }
        "i2c.fruRead" => {
            let bus = req(rest, 0, "i2c.fruRead <bus> <addr>")?;
            let addr = req(rest, 1, "i2c.fruRead <bus> <addr>")?;
            let clean = addr.replace("0x", "00");
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "dd if=/sys/bus/i2c/devices/{}-{}/eeprom bs=1 2>/dev/null | hexdump -C | grep -A 5 'FRU' || echo 'No FRU data found'",
                    bus, clean
                ),
            )
            .await?;
        }
        "i2c.help" => print_i2c_help(),

        // ── VPD Commands ────────────────────────────────────────────────────
        "vpd.refresh" => {
            let _ = fetch_vpd_json(ssh).await?;
            println!("{}", "VPD cache refreshed.".green());
        }
        "vpd.show" => {
            run_ssh_and_print(ssh, state, &format!("cat {}", VPD_JSON)).await?;
        }
        "vpd.show-pretty" => {
            let root = fetch_vpd_json(ssh).await?;
            let pretty = serde_json::to_string_pretty(&root)?;
            state.write().await.write_output(&pretty);
        }
        "vpd.list-eeprom-paths" => {
            let root = fetch_vpd_json(ssh).await?;
            if let Some(obj) = root.as_object() {
                for (k, v) in obj {
                    if v.is_array() {
                        println!("{}", k);
                    }
                }
            }
        }
        "vpd.list-inventory-paths" => {
            let entries = collect_vpd_entries(&fetch_vpd_json(ssh).await?);
            for e in &entries {
                if let Some(p) = e.get("inventoryPath").and_then(Value::as_str) {
                    println!("{}", p);
                }
            }
        }
        "vpd.search-inventory-path" => {
            let pat = opt_or_pos(rest, &["--pattern", "-p"], 0, "vpd.search-inventory-path --pattern <pat>")?;
            let entries = collect_vpd_entries(&fetch_vpd_json(ssh).await?);
            for e in &entries {
                if let Some(p) = e.get("inventoryPath").and_then(Value::as_str) {
                    if p.to_lowercase().contains(&pat.to_lowercase()) {
                        println!("{}", p);
                    }
                }
            }
        }
        "vpd.list-location-codes" => {
            let entries = collect_vpd_entries(&fetch_vpd_json(ssh).await?);
            let mut set = BTreeSet::new();
            for e in &entries {
                if let Some(loc) = vpd_loc(e) {
                    set.insert(loc.to_string());
                }
            }
            for loc in set {
                println!("{}", loc);
            }
        }
        "vpd.search-location-code" => {
            let pat = opt_or_pos(rest, &["--pattern", "-p"], 0, "vpd.search-location-code --pattern <pat>")?;
            let entries = collect_vpd_entries(&fetch_vpd_json(ssh).await?);
            for e in &entries {
                if let Some(loc) = vpd_loc(e) {
                    if loc.to_lowercase().contains(&pat.to_lowercase()) {
                        println!("{} -> {}", loc, vpd_inv(e).unwrap_or(""));
                    }
                }
            }
        }
        "vpd.list-pretty-names" => {
            let entries = collect_vpd_entries(&fetch_vpd_json(ssh).await?);
            for e in &entries {
                if let Some(name) = vpd_pretty(e) {
                    println!("{} | {}", name, vpd_inv(e).unwrap_or(""));
                }
            }
        }
        "vpd.find-pretty-name" => {
            let name = opt_or_pos(rest, &["--name", "-n"], 0, "vpd.find-pretty-name --name <name>")?;
            let entries = collect_vpd_entries(&fetch_vpd_json(ssh).await?);
            for e in &entries {
                if let Some(pn) = vpd_pretty(e) {
                    if pn.to_lowercase().contains(&name.to_lowercase()) {
                        println!("{} | {} | {}", pn, vpd_loc(e).unwrap_or("N/A"), vpd_inv(e).unwrap_or(""));
                    }
                }
            }
        }
        "vpd.list-interfaces" => {
            let entries = collect_vpd_entries(&fetch_vpd_json(ssh).await?);
            let mut set = BTreeSet::new();
            for e in &entries {
                if let Some(obj) = e.get("extraInterfaces").and_then(Value::as_object) {
                    for k in obj.keys() {
                        set.insert(k.clone());
                    }
                }
            }
            for k in set {
                println!("{}", k);
            }
        }
        "vpd.find-by-interface" => {
            let iface = opt_or_pos(rest, &["--interface", "-i"], 0, "vpd.find-by-interface --interface <iface>")?;
            let entries = collect_vpd_entries(&fetch_vpd_json(ssh).await?);
            for e in &entries {
                if vpd_has_iface(e, &iface) {
                    println!("{} | {} | {}", vpd_loc(e).unwrap_or("N/A"), vpd_pretty(e).unwrap_or("N/A"), vpd_inv(e).unwrap_or(""));
                }
            }
        }
        "vpd.list-connectors" => {
            vpd_print_by_iface(ssh, "xyz.openbmc_project.Inventory.Item.Connector").await?;
        }
        "vpd.list-pcie-devices" => {
            vpd_print_by_iface(ssh, "xyz.openbmc_project.Inventory.Item.PCIeDevice").await?;
        }
        "vpd.list-pcie-slots" => {
            vpd_print_by_iface(ssh, "xyz.openbmc_project.Inventory.Item.PCIeSlot").await?;
        }
        "vpd.list-cables" => {
            let entries = collect_vpd_entries(&fetch_vpd_json(ssh).await?);
            for e in &entries {
                if vpd_has_iface(e, "xyz.openbmc_project.Inventory.Item.Cable") {
                    println!("{} | {}", vpd_pretty(e).unwrap_or("N/A"), vpd_inv(e).unwrap_or(""));
                }
            }
        }
        "vpd.summary" => {
            let root = fetch_vpd_json(ssh).await?;
            let mut eeprom_paths = 0usize;
            let mut total_entries = 0usize;
            if let Some(obj) = root.as_object() {
                for (k, v) in obj {
                    if let Some(arr) = v.as_array() {
                        eeprom_paths += 1;
                        total_entries += arr.len();
                        println!("  {} -> {} entries", k, arr.len());
                    }
                }
            }
            println!("Total EEPROM paths: {}", eeprom_paths);
            println!("Total inventory entries: {}", total_entries);
        }
        "vpd.table" => {
            let entries = collect_vpd_entries(&fetch_vpd_json(ssh).await?);
            println!("{:<30} {:<40} {}", "LocationCode", "PrettyName", "InventoryPath");
            println!("{}", "-".repeat(120));
            for e in &entries {
                println!(
                    "{:<30} {:<40} {}",
                    vpd_loc(e).unwrap_or("N/A"),
                    vpd_pretty(e).unwrap_or("N/A"),
                    vpd_inv(e).unwrap_or("")
                );
            }
        }
        "vpd.grep" => {
            let pat = opt_or_pos(rest, &["--pattern", "-p"], 0, "vpd.grep --pattern <pat>")?;
            run_ssh_and_print(ssh, state, &format!("grep -n '{}' {}", pat, VPD_JSON)).await?;
        }
        "vpd.help" => {
            println!("{}", "VPD Commands:".bold().cyan());
            println!("  vpd.refresh / vpd.show / vpd.show-pretty / vpd.summary / vpd.table");
            println!("  vpd.list-eeprom-paths / vpd.list-inventory-paths / vpd.search-inventory-path --pattern <p>");
            println!("  vpd.list-location-codes / vpd.search-location-code --pattern <p>");
            println!("  vpd.list-pretty-names / vpd.find-pretty-name --name <n>");
            println!("  vpd.list-interfaces / vpd.find-by-interface --interface <i>");
            println!("  vpd.list-connectors / vpd.list-pcie-devices / vpd.list-pcie-slots / vpd.list-cables / vpd.grep --pattern <p>");
        }

        // ── PLDM ────────────────────────────────────────────────────────────
        "pldmtool" => {
            let sub = rest.join(" ");
            run_ssh_and_print(ssh, state, &format!("pldmtool {}", sub)).await?;
        }

        // ── RBMC Tool ───────────────────────────────────────────────────────
        "rbmc.display" => run_ssh_and_print(ssh, state, "rbmctool -d").await?,
        "rbmc.display-extended" => run_ssh_and_print(ssh, state, "rbmctool -d -e").await?,
        "rbmc.display-json" => run_ssh_and_print(ssh, state, "rbmctool -d --json").await?,
        "rbmc.display-extended-json" => {
            run_ssh_and_print(ssh, state, "rbmctool -d -e --json").await?
        }
        "rbmc.set-disable-redundancy-override" => {
            run_ssh_and_print(ssh, state, "rbmctool --set-disable-redundancy-override").await?
        }
        "rbmc.clear-disable-redundancy-override" => {
            run_ssh_and_print(ssh, state, "rbmctool --clear-disable-redundancy-override").await?
        }
        "rbmc.reset-sibling" => {
            run_ssh_and_print(ssh, state, "rbmctool --reset-sibling").await?
        }
        "rbmc.failover" => run_ssh_and_print(ssh, state, "rbmctool --failover").await?,
        "rbmc.force-failover" => {
            run_ssh_and_print(ssh, state, "rbmctool --force-failover").await?
        }
        "rbmc.help" => run_ssh_and_print(ssh, state, "rbmctool --help").await?,
        "rbmc.custom" => {
            if rest.is_empty() {
                return Err(BmcError::InvalidArgs("Usage: rbmc.custom <command...>".into()));
            }
            run_ssh_and_print(ssh, state, &rest.join(" ")).await?;
        }

        // ── DataSync Tool ───────────────────────────────────────────────────
        "datasync.status" => {
            let json = rest.iter().any(|a| a == "--json" || a == "-j" || a == "true");
            let cmd_str = if json { "datasynctool -s -j" } else { "datasynctool -s" };
            run_ssh_and_print(ssh, state, cmd_str).await?;
        }
        "datasync.full-sync" => run_ssh_and_print(ssh, state, "datasynctool -f").await?,
        "datasync.enable" => run_ssh_and_print(ssh, state, "datasynctool -e").await?,
        "datasync.disable" => run_ssh_and_print(ssh, state, "datasynctool -d").await?,
        "datasync.sync-failure" => {
            let mut count: i32 = 1;
            let mut trace = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--count" | "-n" if i + 1 < rest.len() => {
                        count = rest[i + 1].parse().unwrap_or(1);
                        i += 2;
                    }
                    "--trace" | "-T" => {
                        trace = true;
                        i += 1;
                    }
                    v if !v.starts_with('-') => {
                        if let Ok(n) = v.parse::<i32>() {
                            count = n;
                        }
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            if count < 1 {
                return Err(BmcError::InvalidArgs("count must be a positive integer".into()));
            }
            let cmd_str = format!("datasynctool -S {}{}", count, if trace { " -T" } else { "" });
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        "datasync.test-sync" => {
            let trace = rest.iter().any(|a| a == "--trace" || a == "-T" || a == "true");
            let cmd_str = if trace { "datasynctool -t -T" } else { "datasynctool -t" };
            run_ssh_and_print(ssh, state, cmd_str).await?;
        }
        "datasync.list-config-paths" => run_ssh_and_print(ssh, state, "datasynctool -l").await?,
        "datasync.get-sync-cfg" => {
            let path = req(rest, 0, "datasync.get-sync-cfg <abs_path>")?;
            validate_safe_path(path)?;
            run_ssh_and_print(ssh, state, &format!("datasynctool -g '{}'", path)).await?;
        }
        "datasync.watching-paths" => {
            if let Some(path) = rest.first() {
                validate_safe_path(path)?;
                run_ssh_and_print(ssh, state, &format!("datasynctool -w '{}'", path)).await?;
            } else {
                run_ssh_and_print(ssh, state, "datasynctool -w").await?;
            }
        }
        "datasync.help" => run_ssh_and_print(ssh, state, "datasynctool --help").await?,
        "datasync.custom" => {
            if rest.is_empty() {
                return Err(BmcError::InvalidArgs("Usage: datasync.custom <args...>".into()));
            }
            run_ssh_and_print(ssh, state, &format!("datasynctool {}", rest.join(" "))).await?;
        }

        _ => return Ok(false),
    }
    Ok(true)
}

// ── Helpers ─────────────────────────────────────────────────────────────────

fn req<'a>(rest: &'a [String], idx: usize, usage: &str) -> Result<&'a str> {
    rest.get(idx)
        .map(String::as_str)
        .ok_or_else(|| BmcError::InvalidArgs(format!("Usage: {}", usage)))
}

fn opt_or_pos(rest: &[String], keys: &[&str], pos_idx: usize, usage: &str) -> Result<String> {
    let mut vals = HashMap::new();
    let mut pos = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        if keys.contains(&rest[i].as_str()) && i + 1 < rest.len() {
            vals.insert(rest[i].as_str(), rest[i + 1].clone());
            i += 2;
        } else {
            pos.push(rest[i].clone());
            i += 1;
        }
    }
    for k in keys {
        if let Some(v) = vals.get(k) {
            return Ok(v.clone());
        }
    }
    pos.get(pos_idx)
        .cloned()
        .ok_or_else(|| BmcError::InvalidArgs(format!("Usage: {}", usage)))
}

async fn exec_script(
    ssh: &SshManager,
    state: &SharedState,
    script: &str,
    args: &[&str],
) -> Result<()> {
    let mut cmd = String::from("sh -s");
    for a in args {
        cmd.push(' ');
        cmd.push('\'');
        cmd.push_str(&a.replace('\'', "'\\''"));
        cmd.push('\'');
    }
    let out = ssh
        .exec_raw(&cmd, Some(script.as_bytes()), std::time::Duration::from_secs(30))
        .await?;
    let mut s = state.write().await;
    if !out.stdout.is_empty() {
        s.write_output(&out.stdout);
    }
    if !out.stderr.is_empty() {
        eprint!("{}", out.stderr);
    }
    Ok(())
}

async fn fetch_vpd_json(ssh: &SshManager) -> Result<Value> {
    let out = ssh
        .exec_command(&format!("cat {} 2>/dev/null || echo '{{}}'", VPD_JSON))
        .await?;
    Ok(serde_json::from_str(&out.stdout)?)
}

fn collect_vpd_entries(root: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    collect_rec(root, &mut out);
    out
}

fn collect_rec(node: &Value, out: &mut Vec<Value>) {
    match node {
        Value::Array(arr) => out.extend(arr.iter().cloned()),
        Value::Object(map) => {
            for v in map.values() {
                collect_rec(v, out);
            }
        }
        _ => {}
    }
}

fn vpd_loc(entry: &Value) -> Option<&str> {
    entry
        .get("extraInterfaces")?
        .get("com.ibm.ipzvpd.Location")?
        .get("LocationCode")?
        .as_str()
}

fn vpd_pretty(entry: &Value) -> Option<&str> {
    entry
        .get("extraInterfaces")?
        .get("xyz.openbmc_project.Inventory.Item")?
        .get("PrettyName")?
        .as_str()
}

fn vpd_inv(entry: &Value) -> Option<&str> {
    entry.get("inventoryPath")?.as_str()
}

fn vpd_has_iface(entry: &Value, iface: &str) -> bool {
    entry
        .get("extraInterfaces")
        .and_then(Value::as_object)
        .map(|m| m.contains_key(iface))
        .unwrap_or(false)
}

async fn vpd_print_by_iface(ssh: &SshManager, iface: &str) -> Result<()> {
    let entries = collect_vpd_entries(&fetch_vpd_json(ssh).await?);
    for e in &entries {
        if vpd_has_iface(e, iface) {
            println!(
                "{} | {} | {}",
                vpd_loc(e).unwrap_or("N/A"),
                vpd_pretty(e).unwrap_or("N/A"),
                vpd_inv(e).unwrap_or("")
            );
        }
    }
    Ok(())
}

fn validate_safe_path(path: &str) -> Result<()> {
    if !path.starts_with('/')
        || !path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./@:+,=-".contains(c))
    {
        return Err(BmcError::InvalidArgs(
            "path must be an absolute path with no special characters".into(),
        ));
    }
    Ok(())
}

fn print_i2c_help() {
    println!("{}", "=== I2C Commands Help ===".bold().cyan());
    println!("  Bus: i2c.detect <bus> | i2c.detectAll | i2c.buses | i2c.busesInfo | i2c.scan <bus> | i2c.probe <bus> <addr>");
    println!("  Read/Write: i2c.get / getWord / getBlock | i2c.set / setWord / setBlock");
    println!("  Dump: i2c.dump / dumpWord / dumpBlock / dumpRange | i2c.transferWrite / transferRead");
    println!("  EEPROM: i2c.eepromRead / eepromDump / eepromWrite | i2c.vpdRead / i2c.fruRead");
    println!("  Devices & Drivers: i2c.devices / devicesDetailed / findDevice / mapBus / addressMap / deviceInfo / tree");
    println!("                     i2c.pathToAddress / addressToPath | i2c.drivers / driverInfo / bind / unbind");
    println!("  Debug: i2c.watch / i2c.trace / i2c.traceOff / i2c.traceShow / i2c.traceClear / i2c.stats / i2c.sensors");
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn vpd_tree_collection_and_helpers() {
        let doc = json!({
            "/sys/bus/i2c/devices/0-0050/eeprom": [
                {
                    "inventoryPath": "/xyz/openbmc_project/inventory/system/chassis",
                    "extraInterfaces": {
                        "com.ibm.ipzvpd.Location": { "LocationCode": "U78DA.ND0.123-P0" },
                        "xyz.openbmc_project.Inventory.Item": { "PrettyName": "System Chassis" }
                    }
                }
            ]
        });
        let entries = collect_vpd_entries(&doc);
        assert_eq!(entries.len(), 1);
        assert_eq!(vpd_loc(&entries[0]), Some("U78DA.ND0.123-P0"));
        assert_eq!(vpd_pretty(&entries[0]), Some("System Chassis"));
        assert!(vpd_has_iface(&entries[0], "com.ibm.ipzvpd.Location"));
    }

    #[test]
    fn safe_path_validation() {
        assert!(validate_safe_path("/var/lib/phosphor-logging").is_ok());
        assert!(validate_safe_path("relative/path").is_err());
        assert!(validate_safe_path("/tmp/bad;rm -rf").is_err());
    }
}

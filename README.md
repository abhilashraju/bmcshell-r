# bmcshell (Rust)

Rust implementation of `bmcshell` supporting interactive REPL and non-interactive CLI execution for **Redfish** and **SSH** BMC commands.

## Build & Test

```bash
cargo build --release
cargo test
```

## Usage

Interactive REPL:
```bash
BMC_PASSWORD=your_password cargo run -- --machine rain135bmc -k
```

Single command mode:
```bash
BMC_PASSWORD=your_password cargo run -- --machine rain135bmc -k cmd uname -a
```

### Supported Commands

- **Session/Config**: `machine` (`m`), `username`, `password`, `overrideport`, `scheme`, `sshport`, `tls-insecure`, `display_session`, `lastcurl`
- **Redfish**: `token`, `get <path> [--data <json>] [--output <file>]`, `post <path> [json]`, `patch <path> <json>`, `delete <path>`, `rf.index_uris [max]`, `rf.search <pattern>`
- **SSH & Remote**: `ssh` (interactive PTY), `sshkeysetup`, `cmd <command...>` (`ro.cmd`), `ro.ls` (`ls`), `ro.mv` (`mv`), `ro.rm` (`rm`), `ro.cat` (`cat`), `ro.vi` (`vi`), `ro.download` (`download`), `ro.fetch` (`fetch`), `ro.find` (`find`), `ro.grep` (`grep`), `ro.running` (`running`), `ro.makefile`, `ro.digest`, `ro.ping`, `reboot`, `ro.date.get`, `ro.date.set`, `ro.date.sync`, `ro.upload.exec`, `cert.exchange`, `mem.start`/`mem.stop`/`mem.status`, `ro.monitor.start`/`stop`/`status`/`cleanup`, `ro.statistics`, `remote.help`, `list-ssh-sessions`, `select-ssh-session`, `active-ssh-session`, `ssh-clear-sessions`
- **D-Bus**: `bs.list`, `bs.search`, `bs.tree`, `bs.introspect`, `bs.managed_objects`, `bs.subtree`, `bs.subtreepaths`, `bs.associatedsubtreepaths`, `bs.object`, `bs.find-interface`, `bs.find-interface.cancel`, `bs.call`, `bs.property`, `bs.setproperty`, `bs.emit_signal`, `bs.serial_number`, `bs.monitor.start`/`stop`/`diagram`/`stats`/`clear`/`export`

# bmcshell (Rust)

Rust implementation of `bmcshell` supporting interactive REPL and non-interactive CLI execution for **Redfish** and **SSH** BMC commands.

## Contents

- [Build & Test](#build--test)
- [Architecture](#architecture)
- [Usage](#usage)
- [Usage examples](#usage-examples)
- [Running in a container](#running-in-a-container)
- [Supported Commands](#supported-commands)

## Build & Test

```bash
cargo build --release
cargo test
```

## Architecture

### Components

The shell is one process. The prompt (or a single command given on the command line) feeds the
command dispatcher, which routes each command to a command module. The modules reach the BMC over
two channels: Redfish (HTTPS) and SSH. A small HTTPS server inside the shell streams the journal and
relays GraphQL for the VS Code extension and the mobile application.

![Components](docs/architecture.png)

The diagram source is [`docs/architecture.mmd`](docs/architecture.mmd).

### Life of a command

A line typed at the prompt is split at the first unquoted `|`, `>` or `>>`. The left part is the
bmcshell command; the rest, if any, runs locally. Commands are tried against each module in turn
until one of them claims the name. Commands that run on the BMC go through `SshManager`, which wraps
them in `sudo` unless you are logged in as `root`.

![Life of a command](docs/command-flow.png)

The diagram source is [`docs/command-flow.mmd`](docs/command-flow.mmd).

### Modules

| Module | Role |
| --- | --- |
| `main.rs` | Command line, prompt loop, key bindings, starts the SSE server |
| `cli.rs` | Session commands, scripts (`r`, `repeat`, `save`), dispatcher |
| `pipeline.rs` | `\|`, `>` and `>>` at the prompt |
| `ssh.rs` | SSH sessions, remote execution (with sudo), streaming, interactive shell |
| `redfish.rs`, `rf_cmds.rs` | Redfish client and the Redfish command suites (`agg`, `acct`, `cert`, `dump`, `pel`, ...) |
| `remote.rs`, `sys_cmds.rs`, `dbus.rs` | Remote file and process commands, services and journal, D-Bus |
| `dt_sysctl.rs`, `hw_cmds.rs`, `net_cmds.rs`, `crypto_cmds.rs`, `extra_cmds.rs` | Device tree and sysctl, hardware, network, TPM2/OpenSSL, install/AI/misc |
| `sse_server.rs`, `graphql_relay.rs` | HTTPS server for the journal stream and the GraphQL relay |
| `state.rs` | Shared state and the saved settings |
| `completer.rs`, `arg_specs.rs`, `flag_table.rs`, `help.rs` | Tab completion and help |

### Container image

The image is built in two stages, so the compiler is not in the final image. The dependencies are
compiled in their own layer: changing the sources rebuilds only `bmcshell` itself.

![Container image](docs/container-image.png)

The diagram source is [`docs/container-image.mmd`](docs/container-image.mmd).

## Usage

Interactive REPL:
```bash
BMC_PASSWORD=your_password cargo run -- --machine rain135bmc -k
```

Single command mode:
```bash
BMC_PASSWORD=your_password cargo run -- --machine rain135bmc -k cmd uname -a
```

Options: `--machine`/`-m` (`BMC_MACHINE`), `--username`/`-u` (`BMC_USER`, default `service`),
`--password`/`-p` (`BMC_PASSWORD`), `-k` to accept self-signed TLS certificates, `--sse-port`
(`BMCSHELL_SSE_PORT`) and `--sse-bind` (`BMCSHELL_SSE_BIND`, default `127.0.0.1`) for the journal stream.

Type `help` for the overview, `help <command>` for one command. Tab completes commands, options,
services, script names and machines.

## Usage examples

Commands are shown as typed at the `bmcshell>` prompt.

### Connect and talk Redfish

```
machine rain135bmc
username service
password <pw>
tls-insecure true
token                                   # authenticate, stores the X-Auth-Token
get Systems/system                      # Redfish GET
get Systems/system -o system.json       # save the response to a file
patch Systems/system {"AssetTag":"lab-1"}
lastcurl                                # the equivalent curl command
```

### Run commands on the BMC over SSH

Everything that runs on the BMC goes through `sudo` unless you are logged in as `root`.

```
cmd uname -a                            # one-off remote command
ro.ls /tmp
ro.cat /etc/os-release
ro.download /var/log/messages           # copy a file from the BMC
service.list                            # systemd services
service.restart bmcweb.service
journal.start bmcweb.service            # follow the journal (also served on /sse/journal)
bs.list                                 # D-Bus services
bs.tree xyz.openbmc_project.State.BMC
ssh                                     # interactive shell on the BMC
```

### Pipes and redirects

`|`, `>` and `>>` work at the prompt. The command runs in bmcshell; the rest of the line runs locally
with the command's output as its input. Quote an operator to pass it through unchanged.

```
ro.ls /tmp | grep -c ipk                # count the matching lines
service.list | grep -i failed | sort    # chain local commands
get Systems/system > system.json        # write the output to a file
get Systems/system >> all.json          # append to it
service.list | grep bmc > bmc-services.txt
```

The older `redirect <file>` / `closeredirected` pair still works; while it is active, output goes to
that file instead of the screen.

### Scripts

A script is a file in the shell home (`shellhome <path>`; `/bmcshellhome` in the container) with one
command per line. `$1`, `$2`, ... are replaced by the arguments.

```
machine rain135bmc                      # run a few commands ...
service.list
ro.ls /tmp
save check-bmc 3                        # ... and save the last three as a script
list                                    # files in the shell home
r check-bmc                             # run it
repeat check-bmc 5                      # run it five times
repeatpar check-bmc 5                   # run five copies in parallel
```

`save` stores the commands typed at the prompt. For a script started with `r`, the `r <script>` line is
what is stored, not the script's own lines.

### Monitor a service

```
ro.monitor.start -s bmcweb.service -i 5   # sample the service every 5 seconds on the BMC
ro.monitor.status
ro.monitor.stop                           # prints the statistics and charts
mem.start -s bmcweb.service -i 2          # live memory monitoring from the shell
mem.status
mem.stop
```

### GraphQL relay and journal stream

When the shell starts it prints the URLs of its HTTPS server (self-signed certificate, bound to
`127.0.0.1` unless `--sse-bind` says otherwise; `0.0.0.0` is refused):

```
Journal stream: https://127.0.0.1:8443/sse/journal
GraphQL relay:  https://127.0.0.1:8443/graphql (and /graphql/subscribe)
```

Clients talk to it as they would to bmcweb. The request is forwarded to the BMC the shell is
connected to, with only the `X-Auth-Token` and `Authorization` headers passed on.

```bash
curl -k -H "X-Auth-Token: $TOKEN" -d '{"query":"{ __typename }"}' https://127.0.0.1:8443/graphql
```

## Running in a container

Build from this directory (the anonymous base image works without a Red Hat login):

```bash
docker build -f docker/Dockerfile -t bmcshell:latest \
  --build-arg BASE_IMAGE=registry.access.redhat.com/ubi9/ubi-minimal:latest .
```

Run it with the two volumes (`bmcshellhome` for scripts, machines and history,
`bmcshellstate` for the saved settings):

```bash
docker run -it --rm \
  -p 8443:8443 -e PORT1=8443 \
  -v bmcshellhome:/bmcshellhome \
  -v bmcshellstate:/bmcshellstate \
  bmcshell:latest --machine rain135bmc -k
```

The container runs as user `bmcshell` (uid 1001), so the volumes must be owned by that user. A volume
created by an older image that ran as root gives `Permission denied` on `save`; fix it once with:

```bash
docker run --rm --user root -v bmcshellhome:/bmcshellhome --entrypoint chown bmcshell:latest \
  -R 1001:1001 /bmcshellhome
```

With a published port (`-p`, for example podman on macOS) set `BMCSHELL_SSE_BIND=container` so the
journal stream listens on the container's own address (never on `0.0.0.0`).

## Supported Commands

- **Session/Config**: `machine` (`m`), `username`, `password`, `overrideport`, `scheme`, `sshport`, `tls-insecure`, `display_session`, `lastcurl`
- **Redfish**: `token`, `get <path> [--data <json>] [--output <file>]`, `post <path> [json]`, `patch <path> <json>`, `delete <path>`, `rf.index_uris [max]`, `rf.search <pattern>`
- **SSH & Remote**: `ssh` (interactive PTY), `sshkeysetup`, `cmd <command...>` (`ro.cmd`), `ro.ls` (`ls`), `ro.mv` (`mv`), `ro.rm` (`rm`), `ro.cat` (`cat`), `ro.vi` (`vi`), `ro.download` (`download`), `ro.fetch` (`fetch`), `ro.find` (`find`), `ro.grep` (`grep`), `ro.running` (`running`), `ro.makefile`, `ro.digest`, `ro.ping`, `reboot`, `ro.date.get`, `ro.date.set`, `ro.date.sync`, `ro.upload.exec`, `cert.exchange`, `mem.start`/`mem.stop`/`mem.status`, `ro.monitor.start`/`stop`/`status`/`cleanup`, `ro.statistics`, `remote.help`, `list-ssh-sessions`, `select-ssh-session`, `active-ssh-session`, `ssh-clear-sessions`
- **D-Bus**: `bs.list`, `bs.search`, `bs.tree`, `bs.introspect`, `bs.managed_objects`, `bs.subtree`, `bs.subtreepaths`, `bs.associatedsubtreepaths`, `bs.object`, `bs.find-interface`, `bs.find-interface.cancel`, `bs.call`, `bs.property`, `bs.setproperty`, `bs.emit_signal`, `bs.serial_number`, `bs.monitor.start`/`stop`/`diagram`/`stats`/`clear`/`export`
- **Scripts**: `r <file> [args...]`, `repeat <file> <n> [args...]`, `repeatpar <file> <n> [args...]`, `save <file> <n>`, `list`, `system <cmd...>`, `redirect <file>`, `closeredirected`
- **Also available**: system, service and journal commands (`service.*`, `journal.*`, `kernel.*`, `proc.*`), device tree and sysctl (`dt.*`, `sysctl.*`), hardware (`i2c.*`, `vpd.*`, `rbmc.*`, `datasync.*`), network (`ip.*`, `net.*`, `tcpdump.*`, ...), TPM2 and OpenSSL (`tpm2.*`, `ssl.*`), Redfish suites (`agg.*`, `acct.*`, `cert.*`, `dump.*`, `pel.*`, `obmc.*`, `vmi.*`). Run `help` for the full list.

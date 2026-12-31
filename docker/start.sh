#!/bin/bash

# Port of the HTTPS journal stream (/sse/journal) read by the VS Code extension
export BMCSHELL_SSE_PORT="${BMCSHELL_SSE_PORT:-${PORT1:-8443}}"

# With a published port (-p, e.g. podman on macOS) the connection arrives on the container's own
# address, not on its loopback: BMCSHELL_SSE_BIND=container listens there (never on 0.0.0.0).
if [ "${BMCSHELL_SSE_BIND:-}" = "container" ]; then
    BMCSHELL_SSE_BIND="$(ip -4 -o addr show scope global | awk '{split($4, a, "/"); print a[1]; exit}')"
    export BMCSHELL_SSE_BIND
fi

# Ensure shared working directory exists
mkdir -p /bmcshellhome
cd /bmcshellhome

# Arguments are passed on to bmcshell (e.g. --machine <name> -k)
exec bmcshell "$@"

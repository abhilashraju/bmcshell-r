#!/bin/bash

# Port of the HTTPS journal stream (/sse/journal) read by the VS Code extension
export BMCSHELL_SSE_PORT="${BMCSHELL_SSE_PORT:-${PORT1:-8443}}"

# Ensure shared working directory exists
mkdir -p /bmcshellhome
cd /bmcshellhome

# Arguments are passed on to bmcshell (e.g. --machine <name> -k)
exec bmcshell "$@"

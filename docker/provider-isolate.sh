#!/bin/bash
# Usage: provider-isolate <antigravity|claude|codex> <command> [args...]
#
# Runs a provider CLI in a mount namespace that contains only its own login. The providers' native
# sandboxes can approve commands to run outside themselves, so when several providers share a container
# this is what keeps one from reading another's credentials or T3's secrets.
set -euo pipefail
provider="$1"; shift
home=/home/sandbox
data="$home/.t3/userdata"

args=(--dev-bind / / --proc /proc)
hide() { if [ -d "$1" ]; then args+=(--tmpfs "$1"); elif [ -e "$1" ]; then args+=(--ro-bind /dev/null "$1"); fi; }

mkdir -p "$data"
hide "$data"
for d in attachments bin; do [ -d "$data/$d" ] && args+=(--ro-bind "$data/$d" "$data/$d"); done
hide /run/agent
if [ "$provider" = antigravity ]; then
  mkdir -p "$data/providers/antigravity"
  args+=(--bind "$data/providers/antigravity" "$data/providers/antigravity")
else
  hide "$home/.gemini"
fi
[ "$provider" = claude ] || { hide "$home/.claude"; hide "$home/.claude.json"; }
[ "$provider" = codex ] || hide "$home/.codex"

exec bwrap "${args[@]}" --die-with-parent -- "$@"

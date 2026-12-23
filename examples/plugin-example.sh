#!/bin/sh
# Minimal example external policy plugin for agent-guard (protocol v1).
#
# Reads the JSON hook payload from stdin and returns a structured JSON decision
# on stdout. Use absolute paths when referencing this script in [[plugins]].

set -eu

payload="$(cat)"

case "$payload" in
  *"--forbidden-example-flag"*)
    printf '{"decision":"deny","reason":"Blocked by example plugin: --forbidden-example-flag is not allowed"}\n'
    ;;
  *)
    printf '{"decision":"allow"}\n'
    ;;
esac

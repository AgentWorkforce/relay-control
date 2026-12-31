#!/usr/bin/env bash
set -euo pipefail
source "${HATCH_HOOK_RUNTIME:?Run this script through Muse hooks}"
if [[ "${HATCH_HOOK_DRY_RUN:-0}" == 1 ]]; then
  silent "Dry run: no network or state changes"
  exit 0
fi
hook_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
if ! decision=$(python3 "$hook_dir/agent-relay-hint.py" 2>/dev/null); then
  silent "Agent Relay hint helper failed; check Python and script installation"
  exit 0
fi
# Errors are visible in hooks.run/hooks.logs without starting a model worker.
# Match only known diagnostic codes; never echo arbitrary subprocess output.
case "$decision" in
  wake) wake "Agent Relay sequence advanced; check your OAuth inbox" '{}' ;;
  silent) silent "Agent Relay HTTP check succeeded; no new hint" ;;
  error:http-[0-9][0-9][0-9])
    silent "Agent Relay hint check failed: HTTP ${decision#error:http-}; installation is not verified" ;;
  error:configuration) silent "Agent Relay hint configuration is invalid; installation is not verified" ;;
  error:invalid-response) silent "Agent Relay hint response is invalid; installation is not verified" ;;
  error:network) silent "Agent Relay hint network check failed; installation is not verified" ;;
  skip:busy) silent "Agent Relay hint check deferred: another check is running" ;;
  skip:retry-after) silent "Agent Relay hint check deferred: Retry-After cooldown" ;;
  *) silent "Agent Relay hint check failed; check configuration, Python and state permissions" ;;
esac

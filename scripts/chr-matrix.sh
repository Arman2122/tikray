#!/usr/bin/env bash
# A scheduled cache hit only shortens the nightly run, never an explicit check.
set -euo pipefail
stable='{"version":"7.25.3","ros_arch":"x86_64","go_arch":"amd64"}'
lts='{"version":"7.24.6","ros_arch":"x86_64","go_arch":"amd64"}'
arm='{"version":"7.25.3","ros_arch":"arm64","go_arch":"arm64"}'
targets="$stable,$lts"
groups='"install-uninstall","routing-outage","watchdog","runner-update"'
case ${1:-} in
    push|pull_request) ;;
    schedule)
        targets=$arm
        if [[ ${4:-} == true ]]; then groups='"clean-install"'; fi ;;
    workflow_dispatch)
        case ${2:-arm64} in
            arm64) targets=$arm ;;
            stable) targets=$stable ;;
            long-term) targets=$lts ;;
            all) targets="$targets,$arm" ;;
            *) exit 2 ;;
        esac
        case ${3:-full} in
            full) ;;
            clean-install|install-uninstall|routing-outage|watchdog|runner-update) groups="\"$3\"" ;;
            *) exit 2 ;;
        esac ;;
    *) exit 2 ;;
esac
printf '{"target":[%s],"group":[%s]}\n' "$targets" "$groups"

#!/usr/bin/env bash
# Called from the project root on a disposable CI runner. Each invocation of
# test-m3-chr.sh still creates its own network, mount and PID namespaces.
set -euo pipefail
umask 077
cache=${TIKRAY_LAB_CACHE:?}
results=${TIKRAY_LAB_RESULTS:?}

run_suite() {
    # The artifact collector runs as the owner of the private results root.
    # Let it traverse the subdirectories created by these privileged workers.
    (umask 022; mkdir -p "$2")
    TIKRAY_LAB_RESULTS="$2" scripts/test-m3-chr.sh "$TIKRAY_LAB_CHANNEL" "$TIKRAY_LAB_ARCH" "$1"
}

worker() {
    local side=$1 check
    shift
    for check in "$@"; do
        case "$check" in
            Routing|Outage|Install|Uninstall)
                run_suite "^TestM3${check}$" "$results/$side" ;;
            *)
                # Each filtered watchdog run emits the same partial filename.
                run_suite "^TestM3Watchdog$/^$check$" "$results/$side/$check" ;;
        esac
    done
}

case ${1:-} in
    clean-install)
        run_suite '^TestM3Install$/^clean_install$' "$results"
        exit 0 ;;
    runner-update)
        run_suite '^TestM3Watchdog$/^runner_update_and_revert$' "$results"
        exit 0 ;;
    routing-outage) left=(Routing); right=(Outage) ;;
    install-uninstall) left=(Install); right=(Uninstall) ;;
    watchdog) left=(control_restart runner_restart); right=(control_update_and_revert reboot_mid_update) ;;
    *) echo "ci: unknown CHR group" >&2; exit 2 ;;
esac

# Never share a writable guest or the single-lab lock. The private cache copy
# stays outside the uploaded results. Both workers use the same signed files.
copy=$(mktemp -d "$cache.parallel.XXXXXXXX")
trap 'rm -rf -- "$copy"' EXIT
cp -a --reflink=auto "$cache/." "$copy/"
worker left "${left[@]}" &
first=$!
TIKRAY_LAB_CACHE="$copy" worker right "${right[@]}" &
second=$!
# Collect both exit statuses even if the first worker fails.
rc=0
wait "$first" || rc=1
wait "$second" || rc=1
exit "$rc"

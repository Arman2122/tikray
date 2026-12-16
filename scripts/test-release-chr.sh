#!/usr/bin/env bash
# Import the signed archives that will be published, without rebuilding them.
# Run on a disposable Linux runner with the same prerequisites as chr.yml.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
version=${1:?usage: test-release-chr.sh VERSION}
[[ $version =~ ^7\.[0-9]+\.[0-9]+$ ]]
work=$(mktemp -d "${RUNNER_TEMP:-/var/tmp}/tikray-release.XXXXXXXX")
go test -c -tags lab -o "$work/prepare.test" ./test/lab
GOCACHE=$(go env GOCACHE)
GOMODCACHE=$(go env GOMODCACHE)
export GOCACHE GOMODCACHE
lab_parent_net=$(readlink /proc/self/ns/net)
lab_parent_mnt=$(readlink /proc/self/ns/mnt)
lab_parent_pid=$(readlink /proc/self/ns/pid)
export lab_parent_net lab_parent_mnt lab_parent_pid

# Keep the release signing environment out of the guest. The packager verifies
# both archive signatures and compares the installer byte for byte.
check_target() (
    local arch=$1 cpu=$2 dir=$work/$1
    export TIKRAY_LAB_CHANNEL=$version TIKRAY_LAB_ARCH=$arch
    export TIKRAY_LAB_CACHE=$dir/cache TIKRAY_LAB_IMAGES=$dir/images
    export TIKRAY_LAB_RESULTS=$dir/results TIKRAY_LAB_PREPARED_XRAY=$dir/core
    mkdir -p "$dir"/{cache,images,results}
    cp out/{tikray,tikray-runner}-"$cpu".tar{,.sig} "$dir/images/"
    cp out/publisher.pub "$dir/images/cosign.pub"
    cp "out/install-$version-$cpu.rsc" "$dir/images/install.rsc"

    echo "Preparing RouterOS $version $arch"
    prepare_inputs() {
        timeout --kill-after=30s 23m "$work/prepare.test" -test.run '^TestPrepareCHRInputs$' -test.timeout=22m
    }
    if ! prepare_inputs >"$dir/inputs.log" 2>&1 && ! prepare_inputs >"$dir/inputs.log" 2>&1; then
        echo "Could not prepare public CHR inputs for $arch" >&2
        exit 1
    fi
    read -r TIKRAY_LAB_XRAY <"$dir/core"
    [[ $TIKRAY_LAB_XRAY =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
    export TIKRAY_LAB_XRAY
    prepare_guest() {
        sudo --preserve-env=PATH,TIKRAY_LAB_CHANNEL,TIKRAY_LAB_ARCH,TIKRAY_LAB_CACHE,lab_parent_net,lab_parent_mnt,lab_parent_pid \
            timeout --kill-after=30s 52m unshare --mount --net --pid --fork --kill-child --mount-proc --propagation private \
            bash scripts/test-m3-chr.sh --cache-child "$work/prepare.test"
    }
    if ! prepare_guest >"$dir/guest.log" 2>&1 && ! prepare_guest >"$dir/guest.log" 2>&1; then
        echo "Could not prepare isolated CHR guest for $arch" >&2
        exit 1
    fi
    sudo --preserve-env=PATH,GOMODCACHE,GOCACHE,TIKRAY_LAB_CACHE,TIKRAY_LAB_XRAY,TIKRAY_LAB_IMAGES,TIKRAY_LAB_RESULTS \
        scripts/test-m3-chr.sh "$version" "$arch" '^TestM3Install$/^clean_install$'
)
check_target x86_64 amd64
check_target arm64 arm64

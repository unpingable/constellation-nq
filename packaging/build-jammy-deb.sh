#!/usr/bin/env bash
# Repeatable Ubuntu 22.04 (jammy) build of the nq-ng Debian package from a
# named source commit. This is the checked-in build path for the package that
# production installs (cartography#180, cartography#6: the package is the
# source). It replaces the per-lane copies of build-jammy-deb.sh.
#
# Usage: packaging/build-jammy-deb.sh COMMIT PACKAGE_VERSION WORK_DIR
#
#   COMMIT           any revision of this repository; resolved to a full id
#   PACKAGE_VERSION  Debian version; must equal or extend the workspace version
#                    with "+..." (for example 0.2.6+pkg.20261210.1)
#   WORK_DIR         build-owned directory for the source export, cargo cache,
#                    target directory and output; reused across builds
#
# Environment:
#   CONTAINER_ENGINE  podman (default) or docker
#   NQ_BUILD_IMAGE    builder image (default constellation-packager:1.94.0-v1:
#                     Ubuntu 22.04, Rust 1.94.0, dpkg-deb, python3-jsonschema)
#   NQ_BUILD_JOBS     cargo -j (default 8)
#   NQ_BUILD_MEMORY   container memory limit (default 8g)
#   NQ_FETCH_NETWORK  network for the one dependency fetch (default host)
#
# Dependencies are fetched once with network access (`cargo fetch --locked`);
# the compile and package steps then run with --network=none and --offline.
# The output directory receives the .deb, the tarball, SHA256SUMS and
# BUILD-RECORD.json naming the commit, image id, toolchain and member digests.
set -euo pipefail
umask 0022
export LC_ALL=C TZ=UTC

[[ $# -eq 3 ]] || { sed -n '6,14p' "$0" >&2; exit 2; }
commit_arg=$1 package_version=$2 work=$3
engine=${CONTAINER_ENGINE:-podman}
image=${NQ_BUILD_IMAGE:-constellation-packager:1.94.0-v1}
jobs=${NQ_BUILD_JOBS:-8}
memory=${NQ_BUILD_MEMORY:-8g}

repo=$(git -C "$(dirname -- "${BASH_SOURCE[0]}")/.." rev-parse --show-toplevel)
commit=$(git -C "$repo" rev-parse --verify "${commit_arg}^{commit}")
mkdir -p -- "$work"
work=$(cd -- "$work" && pwd -P)
src=$work/src-$commit
out=$work/out/$package_version
target=$work/target-$commit
mkdir -p -- "$work/cargo" "$target"
rm -rf -- "$src" "$out"
mkdir -p -- "$src" "$out"
git -C "$repo" archive --format=tar "$commit" | tar -x -C "$src"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$src/Cargo.toml" | head -n1)
[[ -n $version ]] || { echo "cannot read workspace version" >&2; exit 1; }
case "$package_version" in
    "$version"|"$version"+*) ;;
    *) echo "PACKAGE_VERSION must equal or extend $version" >&2; exit 2 ;;
esac
image_id=$("$engine" image inspect --format '{{.Id}}' "$image")

run() {
    local network=$1; shift
    "$engine" run --rm --network="$network" --memory="$memory" --memory-swap="$memory" \
        --userns=keep-id -u "$(id -u):$(id -g)" \
        -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/build \
        -e RUSTUP_TOOLCHAIN=1.94.0-x86_64-unknown-linux-gnu \
        -e NQ_SOURCE_COMMIT="$commit" -e NQ_PACKAGE_VERSION="$package_version" \
        -e RUSTFLAGS="--remap-path-prefix=/src=." -e SOURCE_DATE_EPOCH=0 \
        -v "$src:/src:ro" -v "$work/cargo:/cargo" -v "$target:/build" -v "$out:/output" \
        -w /src "$image" bash -c "$*"
}

run "${NQ_FETCH_NETWORK:-host}" 'cargo fetch --locked'
run none "cargo --version && rustc --version && cargo build --workspace --release --locked --offline -j$jobs"
run none "scripts/build-release-bundle.sh $version amd64 /build/release /src/profiles /output"

deb=$out/nq-ng_${package_version}_amd64.deb
tmp=$(mktemp -d "$work/members.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
dpkg-deb -x "$deb" "$tmp"
python3 - "$deb" "$tmp" "$commit" "$package_version" "$image" "$image_id" \
    > "$out/BUILD-RECORD.json" <<'PY'
import hashlib, json, pathlib, sys
deb, root, commit, version, image, image_id = sys.argv[1:]
def digest(path):
    return "sha256:" + hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
root = pathlib.Path(root)
members = {
    "/" + str(p.relative_to(root)): digest(p)
    for p in sorted(root.rglob("*"))
    if p.is_file() and ("/bin/" in str(p) or "/lib/nq/helpers/" in str(p))
}
print(json.dumps({
    "schema": "nq.package_build_record.v1",
    "source_commit": commit,
    "package_version": version,
    "package": pathlib.Path(deb).name,
    "package_sha256": digest(deb),
    "builder_image": image,
    "builder_image_id": image_id,
    "toolchain": "1.94.0-x86_64-unknown-linux-gnu",
    "rustflags": "--remap-path-prefix=/src=.",
    "source_date_epoch": 0,
    "executables": members,
}, indent=2, sort_keys=True))
PY
cat "$out/BUILD-RECORD.json"

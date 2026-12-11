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
# BUILD-RECORD.json naming the commit, image id, toolchain and member digests,
# plus HELPER-SOURCE-CLOSURE.json: the helpers' source closure and the helper
# source commit they embed (see "Helpers" below and docs/OPERATIONS.md).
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
target=$work/target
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

# run NETWORK SOURCE_TREE SOURCE_COMMIT TARGET_SUBDIR COMMAND: one container step
# with SOURCE_TREE at /src, NQ_SOURCE_COMMIT=SOURCE_COMMIT and the cargo
# target directory /build/TARGET_SUBDIR (empty: /build).
run() {
    local network=$1 tree=$2 source_commit=$3 subdir=$4; shift 4
    "$engine" run --rm --network="$network" --memory="$memory" --memory-swap="$memory" \
        --userns=keep-id -u "$(id -u):$(id -g)" \
        -e HOME=/tmp -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR="/build${subdir:+/$subdir}" \
        -e RUSTUP_TOOLCHAIN=1.94.0-x86_64-unknown-linux-gnu \
        -e NQ_SOURCE_COMMIT="$source_commit" -e NQ_PACKAGE_VERSION="$package_version" \
        -e NQ_HELPER_SOURCE_COMMIT="${helper_commit:-}" \
        -e RUSTFLAGS="--remap-path-prefix=/src=." -e SOURCE_DATE_EPOCH=0 \
        -v "$tree:/src:ro" -v "$work/cargo:/cargo" -v "$target:/build" -v "$out:/output" \
        -w /src "$image" bash -c "$*"
}

helpers=(nq-host-helper nq-host-resource-helper nq-operator-beta-helper nq-synthetic-cache-result-helper)
helper_packages=$(printf -- ' -p %s' "${helpers[@]}")
helper_commit=

run "${NQ_FETCH_NETWORK:-host}" "$src" "$commit" "" 'cargo fetch --locked'
run none "$src" "$commit" "" "cargo --version && rustc --version && cargo build --workspace --release --locked --offline -j$jobs"

# Helpers: built on their own (-p, so their features do not depend on the
# rest of the workspace) and stamped with the helper source commit, the newest
# commit whose helper source closure equals the release's. An unchanged
# helper then keeps its bytes across releases, and admissions that bind it do
# not drift (packaging/helper-source-commit.py). The closure comes from the
# dep-info of a first build from the release tree.
rm -rf -- "$target/helpers-release" "$target/helpers-selected" "$target/helpers-check"
run none "$src" "$commit" helpers-release "cargo build --release --locked --offline -j$jobs$helper_packages"
depinfos=()
for helper in "${helpers[@]}"; do depinfos+=("$target/helpers-release/release/$helper.d"); done
python3 "$repo/packaging/helper-source-commit.py" "$repo" "$commit" "$src" /src "${depinfos[@]}" \
    > "$out/HELPER-SOURCE-CLOSURE.json"
helper_commit=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$out/HELPER-SOURCE-CLOSURE.json")
[[ $helper_commit =~ ^[0-9a-f]{40}$ ]] || { echo "no helper source commit" >&2; exit 1; }
# Build the stamped helpers twice: from the release tree, and from the
# selected commit's own tree. They must be byte-identical, which checks that
# the closure is complete; the release-tree build is packaged.
helper_src=$work/src-helper-$helper_commit
rm -rf -- "$helper_src"; mkdir -p -- "$helper_src"
git -C "$repo" archive --format=tar "$helper_commit" | tar -x -C "$helper_src"
run none "$src" "$helper_commit" helpers-selected "cargo build --release --locked --offline -j$jobs$helper_packages"
run none "$helper_src" "$helper_commit" helpers-check "cargo build --release --locked --offline -j$jobs$helper_packages"
for helper in "${helpers[@]}"; do
    cmp -s -- "$target/helpers-selected/release/$helper" "$target/helpers-check/release/$helper" || {
        echo "$helper built from $helper_commit differs from its release-tree build; the closure is incomplete" >&2
        exit 1
    }
done
rm -rf -- "$helper_src"
bin=$target/package-bin
rm -rf -- "$bin"; mkdir -p -- "$bin"
cp -p -- "$target/release/nq" "$target/release/nqd" "$bin/"
for helper in "${helpers[@]}"; do cp -p -- "$target/helpers-selected/release/$helper" "$bin/"; done
run none "$src" "$commit" "" "scripts/build-release-bundle.sh $version amd64 /build/package-bin /src/profiles /output"

deb=$out/nq-ng_${package_version}_amd64.deb
tmp=$(mktemp -d "$work/members.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
dpkg-deb -x "$deb" "$tmp"
python3 - "$deb" "$tmp" "$commit" "$package_version" "$image" "$image_id" "$out/HELPER-SOURCE-CLOSURE.json" \
    > "$out/BUILD-RECORD.json" <<'PY'
import hashlib, json, pathlib, sys
deb, root, commit, version, image, image_id, closure_path = sys.argv[1:]
closure = json.load(open(closure_path))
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
    "helper_source_commit": closure["commit"],
    "helper_source_closure_digest": closure["closure_digest"],
    "helper_rebuild_from_helper_commit": "byte-identical",
}, indent=2, sort_keys=True))
PY
cat "$out/BUILD-RECORD.json"

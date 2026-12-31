#!/usr/bin/env bash
# Builds zigame-zig's compiler from this tree, on an x86_64 Linux host.
#
#   zigame/build.sh linux|windows [out dir]      (default: zig-out-<system>; gives <out>/zig[.exe] and <out>/lib,
#                                                and beside it zigame-zig-x86_64-<system>-<version>.tar.xz)
#
# - Host compiler: the Zig release this tree is based on, taken from $ZIG (default: `zig` on PATH). The
#   script stops if it reports another version.
# - LLVM, LLD and Clang: Zig's dev kit for the system, downloaded once from https://ziglang.org/deps/ into
#   $ZIGAME_ZIG_CACHE (default: ~/.cache/zigame-zig) and checked against the SHA-256 below. ziglang.org
#   publishes no signature for the dev kits, so the checksum is the check. The kits are the ones Zig's own
#   ci/x86_64-linux-release.sh and ci/x86_64-windows-release.ps1 name at this commit.
# - Flags: those of Zig's release builds in these CI scripts (ReleaseFast, stripped, static LLVM, Zig's
#   libc++, baseline CPU). `-Dno-lib` keeps lib/ out of the build; the script copies this tree's lib/
#   next to the compiler, where it looks for it.
# - Version: the upstream version and `.zigame.<number of our commits>.<commit>`. It is part of every cache key,
#   so this compiler never takes what stock Zig cached, nor what another one of ours did: the commit tells
#   apart two with as many commits. zigame's tools/zig knows the pinned version by its first part. A tree
#   with changes that are not committed adds `.dirty` and a checksum of the changes.
#
# The archive holds that folder under the name zigame-zig, with no times, owners, permissions or order of this
# machine. (`xz` writes other bytes with one thread than with several, so the script says how many; another
# version of it may still pack differently.) zigame's tools/zigame_zig.txt lists its SHA-256, which the last
# line prints.
#
# It takes about half an hour of processor time, 6 GB of memory, and runs at low priority (nice).
set -euo pipefail

upstream=0.17.0-dev.1963+e00c6c439
kit_version=0.17.0-dev.203+073889523
case "${1:-}" in
    linux) target=x86_64-linux-musl archive=tar.xz exe=zig
        kit_sha256=a88f904d5a7d60348bcd1189792ccb201ca80c49fd2497c3215381413fe330af ;;
    windows) target=x86_64-windows-gnu archive=zip exe=zig.exe
        kit_sha256=a219f7657b8723fa0bb4bba2865bb454efe9b7f19367dd1f55833c409c7cead9 ;;
    *) echo "usage: zigame/build.sh linux|windows [out dir]" >&2; exit 64 ;;
esac
kit=zig+llvm+lld+clang-$target-$kit_version

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=$(realpath -m "${2:-$root/zig-out-$1}")
zig=${ZIG:-zig}
cache=${ZIGAME_ZIG_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/zigame-zig}

# A copy of the tree without git passes the version in.
version=${ZIGAME_ZIG_VERSION:-}
if [ -z "$version" ]; then
    version=$upstream.zigame.$(git -C "$root" rev-list --count "upstream-$upstream..HEAD").$(git -C "$root" rev-parse --short=9 HEAD)
    changed=$(git -C "$root" status --porcelain -- src lib build.zig build.zig.zon; git -C "$root" diff HEAD)
    [ -z "$changed" ] || version+=.dirty.$(sha256sum <<< "$changed" | cut -c1-8)
fi

# Everything in the folder goes before the new compiler comes: so only one that this script made, or none.
if [ -n "$(ls -A "$out" 2>/dev/null)" ] && { [ ! -f "$out/$exe" ] || [ ! -d "$out/lib" ] || [ -e "$out/.git" ]; }; then
    echo "error: $out holds something else; name an empty folder" >&2
    exit 1
fi

host_version=$("$zig" version)
if [ "$host_version" != "$upstream" ]; then
    echo "error: the host compiler '$zig' is $host_version; this tree needs $upstream (set ZIG)" >&2
    exit 1
fi

mkdir -p "$cache"
if [ ! -d "$cache/$kit" ]; then
    if [ ! -f "$cache/$kit.$archive" ]; then
        curl -fL --retry 3 -o "$cache/$kit.$archive.part" "https://ziglang.org/deps/$kit.$archive"
        mv "$cache/$kit.$archive.part" "$cache/$kit.$archive"
    fi
    if ! echo "$kit_sha256  $cache/$kit.$archive" | sha256sum -c -; then
        echo "error: this is not the dev kit the script expects; delete the file to download it again" >&2
        exit 1
    fi
    rm -rf "$cache/$kit.tmp"
    mkdir "$cache/$kit.tmp"
    if [ "$archive" = zip ]; then
        # The zip has Windows paths: unzip turns the backslashes into folders and warns (exit 1). Its
        # folders carry no execute bit, so give them one.
        unzip -q "$cache/$kit.zip" -d "$cache/$kit.tmp" || [ $? -eq 1 ]
        chmod -R u+rwX "$cache/$kit.tmp"
    else
        tar -xf "$cache/$kit.$archive" -C "$cache/$kit.tmp"
    fi
    mv "$cache/$kit.tmp/$kit" "$cache/$kit"
    rmdir "$cache/$kit.tmp"
fi

cd "$root"
nice -n 19 "$zig" build -p "$out.build" --search-prefix "$cache/$kit" \
    -Dtarget="$target" -Dcpu=baseline \
    -Doptimize=ReleaseFast -Dstrip -Dstatic-llvm -Duse-zig-libcxx -Dno-lib \
    -Dversion-string="$version"

rm -rf "$out"
mkdir -p "$out"
mv "$out.build/bin/$exe" "$out/$exe"
rm -rf "$out.build"
cp -r "$root/lib" "$out/lib"
cp "$root/LICENSE" "$out/LICENSE"
echo "built $out/$exe ($version)"

packed=$(dirname "$out")/zigame-zig-x86_64-$1-$version.tar.xz
tar --format=gnu --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --transform "s,^\./,zigame-zig/," \
    -C "$out" -cf - ./LICENSE ./lib "./$exe" | nice -n 19 xz -T4 -6 > "$packed"
sha256sum "$packed" | sed "s,  .*/,  ,"

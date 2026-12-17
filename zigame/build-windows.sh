#!/usr/bin/env bash
# Builds zigame-zig's compiler for x86_64-windows (zig.exe) from this tree, on an x86_64 Linux host.
#
#   zigame/build-windows.sh [out dir]        (default: zig-out-windows; gives <out>/bin/zig.exe and <out>/lib)
#
# - Host compiler: the Zig release this tree is based on, 0.17.0-dev.1963+e00c6c439, taken from $ZIG
#   (default: `zig` on PATH). The script stops if it reports another version.
# - LLVM, LLD and Clang: Zig's dev kit for x86_64-windows-gnu, downloaded once from
#   https://ziglang.org/deps/ into $ZIGAME_ZIG_CACHE (default: ~/.cache/zigame-zig) and checked against
#   the SHA-256 below. ziglang.org publishes no signature for the dev kits, so the checksum is the check.
#   The kit is the one Zig's own ci/x86_64-windows-release.ps1 names at this commit.
# - Flags: those of Zig's release build in that CI script (ReleaseFast, stripped, static LLVM, Zig's
#   libc++, baseline CPU). `-Dno-lib` keeps lib/ out of the build; the script copies this tree's lib/
#   next to it, where zig.exe looks for it.
# - Version: fixed to the upstream version, because `git describe` finds the upstream-* tag and fails,
#   and zigame's tools/zig accepts only a compiler that reports the version it pins.
#
# It takes about half an hour and runs at low priority (nice).
set -euo pipefail

version=0.17.0-dev.1963+e00c6c439
devkit=zig+llvm+lld+clang-x86_64-windows-gnu-0.17.0-dev.203+073889523
devkit_sha256=a219f7657b8723fa0bb4bba2865bb454efe9b7f19367dd1f55833c409c7cead9

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
out=$(realpath -m "${1:-$root/zig-out-windows}")
zig=${ZIG:-zig}
cache=${ZIGAME_ZIG_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/zigame-zig}

host_version=$("$zig" version)
if [ "$host_version" != "$version" ]; then
    echo "error: the host compiler '$zig' is $host_version; this tree needs $version (set ZIG)" >&2
    exit 1
fi

mkdir -p "$cache"
if [ ! -d "$cache/$devkit" ]; then
    if [ ! -f "$cache/$devkit.zip" ]; then
        curl -fL --retry 3 -o "$cache/$devkit.zip.part" "https://ziglang.org/deps/$devkit.zip"
        mv "$cache/$devkit.zip.part" "$cache/$devkit.zip"
    fi
    echo "$devkit_sha256  $cache/$devkit.zip" | sha256sum -c -
    rm -rf "$cache/$devkit.tmp"
    # The zip has Windows paths: unzip turns the backslashes into folders and warns (exit 1). Its
    # folders carry no execute bit, so give them one.
    unzip -q "$cache/$devkit.zip" -d "$cache/$devkit.tmp" || [ $? -eq 1 ]
    chmod -R u+rwX "$cache/$devkit.tmp"
    mv "$cache/$devkit.tmp/$devkit" "$cache/$devkit"
    rmdir "$cache/$devkit.tmp"
fi

cd "$root"
nice -n 19 "$zig" build -p "$out" --search-prefix "$cache/$devkit" \
    -Dtarget=x86_64-windows-gnu -Dcpu=baseline \
    -Doptimize=ReleaseFast -Dstrip -Dstatic-llvm -Duse-zig-libcxx -Dno-lib \
    -Dversion-string="$version"

rm -rf "$out/lib"
cp -r "$root/lib" "$out/lib"
echo "built $out/bin/zig.exe ($version, zigame-zig)"

#!/usr/bin/env bash
# Build minitunnel.
#
#   ./build.sh            release build for this machine (dynamically linked)
#   ./build.sh static     fully static Linux binary - zero shared-library deps
#   ./build.sh static <triple>   static Linux binary for another Rust target
#   ./build.sh windows    Windows .exe (cross-compiled)
#   ./build.sh all        static Linux (amd64 + arm64) + Windows
#
# The resulting binaries need no Rust and no runtime on the target machine;
# Rust compiles to a plain native executable.
#
# The static Linux build defaults to the host triple, so it always works on the
# machine it runs on. A cross target needs that target's std *and* a cross gcc
# with the target's libc.a (Debian/Ubuntu: gcc-<arch>-linux-gnu and
# libc6-dev-<arch>-cross); the script points cargo and cc at that gcc.
set -euo pipefail
cd "$(dirname "$0")"

# Prefer a rustup toolchain when one is installed. Cross-compiling needs rustup,
# because a distro-packaged rustc only ships the std library for its own host
# target and cannot install others.
if [ -x "$HOME/.cargo/bin/cargo" ]; then
    export PATH="$HOME/.cargo/bin:$PATH"
fi

# Panic messages embed source paths; keep the builder's home out of the binary.
REMAP="--remap-path-prefix=$HOME=/build"

host_triple() {
    rustc -vV | sed -n 's/^host: //p'
}

# x86_64-unknown-linux-gnu -> amd64, aarch64-... -> arm64
arch_name() {
    case "${1%%-*}" in
        x86_64) echo amd64 ;;
        aarch64) echo arm64 ;;
        *) echo "${1%%-*}" ;;
    esac
}

have_target() {
    command -v rustup >/dev/null 2>&1 && rustup target list --installed 2>/dev/null | grep -qx "$1"
}

require_target() {
    local target=$1 pkg=${2:-}
    if have_target "$target"; then return 0; fi
    {
        echo "error: Rust target '$target' is not installed."
        echo
        echo "  This needs rustup (a distro rustc cannot add targets):"
        echo "    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y"
        echo "    source \"\$HOME/.cargo/env\""
        echo "    rustup target add $target"
        if [ -n "$pkg" ]; then echo "    $pkg"; fi
        echo
    } >&2
    exit 1
}

# Debian/Ubuntu packages that provide a cross gcc plus the target's libc.a.
cross_pkgs() {
    case "$1" in
        x86_64-unknown-linux-gnu) echo "gcc-x86-64-linux-gnu libc6-dev-amd64-cross" ;;
        aarch64-unknown-linux-gnu) echo "gcc-aarch64-linux-gnu libc6-dev-arm64-cross" ;;
    esac
}

# Use the cross gcc as linker for a non-host Linux target. The C parts of the
# build (ring) pick the same gcc up through cc-rs's own target-prefix lookup.
setup_cross_linker() {
    local target=$1 gcc pkgs var
    gcc="${target%%-*}-linux-gnu-gcc"   # x86_64-unknown-linux-gnu -> x86_64-linux-gnu-gcc
    pkgs=$(cross_pkgs "$target")
    if ! command -v "$gcc" >/dev/null 2>&1; then
        echo "error: cross linker '$gcc' missing for $target." >&2
        if [ -n "$pkgs" ]; then echo "  Install it: sudo apt install -y $pkgs" >&2; fi
        exit 1
    fi
    var="CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER"
    export "$var=$gcc"
}

build_linux_static() {
    # crt-static links the C runtime in, so the binary has no shared-library
    # dependencies at all. Hostname resolution still works (verified against
    # both /etc/hosts and real DNS); only exotic NSS backends (LDAP/SSSD/mDNS)
    # would need the plain dynamic build.
    local target=${1:-$(host_triple)}
    if [ "$target" != "$(host_triple)" ]; then
        local pkgs; pkgs=$(cross_pkgs "$target")
        require_target "$target" "${pkgs:+sudo apt install -y $pkgs}"
        setup_cross_linker "$target"
    else
        require_target "$target"
    fi
    RUSTFLAGS="-C target-feature=+crt-static $REMAP" \
        cargo build --release --target "$target"
    echo "-> target/$target/release/minitunnel (static)"
}

build_windows() {
    require_target x86_64-pc-windows-gnu "sudo apt install -y mingw-w64"
    if ! command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
        echo "error: mingw linker missing. Install it: sudo apt install -y mingw-w64" >&2
        exit 1
    fi
    # The linker is wired up in .cargo/config.toml.
    RUSTFLAGS="$REMAP" cargo build --release --target x86_64-pc-windows-gnu
    echo "-> target/x86_64-pc-windows-gnu/release/minitunnel.exe"
}

case "${1:-release}" in
release) cargo build --release; echo "-> target/release/minitunnel" ;;
static)  build_linux_static "${2:-}" ;;
windows) build_windows ;;
all)
    LINUX_TARGETS="x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu"
    for t in $LINUX_TARGETS; do build_linux_static "$t"; done
    build_windows
    mkdir -p dist
    for t in $LINUX_TARGETS; do
        cp "target/$t/release/minitunnel" "dist/minitunnel-linux-$(arch_name "$t")"
    done
    cp target/x86_64-pc-windows-gnu/release/minitunnel.exe dist/minitunnel-windows-amd64.exe
    echo "-> dist/"
    ;;
*) echo "usage: $0 [release|static [target]|windows|all]" >&2; exit 2 ;;
esac

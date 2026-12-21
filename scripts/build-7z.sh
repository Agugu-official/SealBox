#!/usr/bin/env bash
set -euo pipefail

# Build native 7-Zip / 7-Zip-zstd shared library (`7z.so` on Linux, `7z.dylib` on macOS)
# from upstream `CPP/7zip/Bundles/Format7zF/` makefiles.
#
# Mirrors `scripts/build-7z.ps1` for Unix platforms and supports dual-flavor (`full` / `--foss`)
# builds where `--foss` excludes all non-OSI UnRAR handlers, decoders, and crypto objects.

UPSTREAM="zstd"
TAG="v26.05-v1.5.7-R1"
TAG_EXPLICIT=0
ARCH=""
FOSS=0
OUT_DIR=""
SKIP_CLONE=0
JOBS=""

usage() {
    cat <<'EOF'
Usage: scripts/build-7z.sh [options]

Options:
  --upstream <zstd|official>  Source repository (default: zstd -> mcmilk/7-Zip-zstd;
                              official -> ip7z/7zip)
  --tag <git-tag>             Git tag/branch to clone (default: v26.05-v1.5.7-R1 for zstd;
                              default HEAD branch for official unless explicitly passed)
  --arch <x64|arm64>          Target CPU architecture (default: host architecture)
  --foss                      Build pure-OSI FOSS library without UnRAR/RAR5 objects
  --out-dir <path>            Output directory (default: build/native/<os>-<arch>[-foss])
  --skip-clone                Do not clone vendor/7zip; require an existing checkout
  --jobs, -j <N>              Parallel make jobs (default: CPU core count)
  -h, --help                  Show this help text
EOF
}

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

normalize_arch() {
    case "$1" in
        x64|x86_64|amd64)
            printf 'x64\n'
            ;;
        arm64|aarch64)
            printf 'arm64\n'
            ;;
        *)
            die "Unsupported architecture '$1'. Supported values: x64, arm64."
            ;;
    esac
}

detect_jobs() {
    if command -v nproc >/dev/null 2>&1; then
        nproc
    elif command -v sysctl >/dev/null 2>&1; then
        sysctl -n hw.ncpu 2>/dev/null || printf '4\n'
    else
        printf '4\n'
    fi
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --upstream)
            [[ $# -ge 2 ]] || die "--upstream requires a value (zstd or official)."
            UPSTREAM="$2"
            shift 2
            ;;
        --upstream=*)
            UPSTREAM="${1#*=}"
            shift
            ;;
        --tag)
            [[ $# -ge 2 ]] || die "--tag requires a value."
            TAG="$2"
            TAG_EXPLICIT=1
            shift 2
            ;;
        --tag=*)
            TAG="${1#*=}"
            TAG_EXPLICIT=1
            shift
            ;;
        --arch)
            [[ $# -ge 2 ]] || die "--arch requires a value (x64 or arm64)."
            ARCH="$2"
            shift 2
            ;;
        --arch=*)
            ARCH="${1#*=}"
            shift
            ;;
        --foss)
            FOSS=1
            shift
            ;;
        --out-dir)
            [[ $# -ge 2 ]] || die "--out-dir requires a path."
            OUT_DIR="$2"
            shift 2
            ;;
        --out-dir=*)
            OUT_DIR="${1#*=}"
            shift
            ;;
        --skip-clone)
            SKIP_CLONE=1
            shift
            ;;
        --jobs|-j)
            [[ $# -ge 2 ]] || die "$1 requires a positive integer."
            JOBS="$2"
            shift 2
            ;;
        --jobs=*)
            JOBS="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown argument: $1 (use --help for usage)."
            ;;
    esac
done

case "$UPSTREAM" in
    zstd|official)
        ;;
    *)
        die "Invalid --upstream '$UPSTREAM'. Expected 'zstd' or 'official'."
        ;;
esac

if [[ -n "$ARCH" ]]; then
    ARCH="$(normalize_arch "$ARCH")"
fi

if [[ -n "$JOBS" ]] && ! [[ "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
    die "Invalid --jobs value '$JOBS'. Expected a positive integer."
fi

UNAME_S="$(uname -s)"
case "$UNAME_S" in
    Linux)
        OS="linux"
        OUT_LIB_NAME="7z.so"
        ;;
    Darwin)
        OS="macos"
        OUT_LIB_NAME="7z.dylib"
        ;;
    *)
        die "Unsupported OS '$UNAME_S'. Use scripts/build-7z.ps1 on Windows."
        ;;
esac

HOST_ARCH="$(normalize_arch "$(uname -m)")"
if [[ -z "$ARCH" ]]; then
    ARCH="$HOST_ARCH"
fi

if [[ -z "$JOBS" ]]; then
    JOBS="$(detect_jobs)"
fi
if ! [[ "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
    die "Invalid --jobs value '$JOBS'. Expected a positive integer."
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENDOR_DIR="${REPO_ROOT}/vendor/7zip"

FLAVOR="full"
FOSS_SUFFIX=""
if [[ "$FOSS" -eq 1 ]]; then
    FLAVOR="foss"
    FOSS_SUFFIX="-foss"
fi

if [[ -z "$OUT_DIR" ]]; then
    OUT_DIR="${REPO_ROOT}/build/native/${OS}-${ARCH}${FOSS_SUFFIX}"
else
    mkdir -p "$OUT_DIR"
    OUT_DIR="$(cd "$OUT_DIR" && pwd)"
fi

if [[ "$SKIP_CLONE" -eq 1 ]]; then
    if [[ ! -d "${VENDOR_DIR}/CPP/7zip/Bundles/Format7zF" ]]; then
        die "--skip-clone was specified, but '${VENDOR_DIR}/CPP/7zip/Bundles/Format7zF' does not exist."
    fi
elif [[ ! -d "$VENDOR_DIR" ]]; then
    if [[ "$UPSTREAM" == "zstd" ]]; then
        printf 'Cloning mcmilk/7-Zip-zstd (%s)...\n' "$TAG"
        git clone --depth 1 --branch "$TAG" https://github.com/mcmilk/7-Zip-zstd.git "$VENDOR_DIR"
    else
        if [[ "$TAG_EXPLICIT" -eq 1 ]]; then
            printf 'Cloning official 7-Zip mirror ip7z/7zip (%s)...\n' "$TAG"
            git clone --depth 1 --branch "$TAG" https://github.com/ip7z/7zip.git "$VENDOR_DIR"
        else
            printf 'Cloning official 7-Zip mirror (ip7z/7zip)...\n'
            git clone --depth 1 https://github.com/ip7z/7zip.git "$VENDOR_DIR"
        fi
    fi
fi

BUNDLE_DIR="${VENDOR_DIR}/CPP/7zip/Bundles/Format7zF"
[[ -d "$BUNDLE_DIR" ]] || die "Expected bundle directory not found: $BUNDLE_DIR"
[[ -f "${BUNDLE_DIR}/makefile.gcc" ]] || die "Expected makefile.gcc not found in: $BUNDLE_DIR"
[[ -f "${BUNDLE_DIR}/Arc_gcc.mak" ]] || die "Expected Arc_gcc.mak not found in: $BUNDLE_DIR"

# Select verified upstream makefiles under CPP/7zip/:
#   - Linux x64:   ../../cmpl_gcc_x64.mak   (var_gcc_x64.mak + warn_gcc.mak + makefile.gcc)
#   - Linux arm64: ../../cmpl_gcc_arm64.mak (var_gcc_arm64.mak + warn_gcc.mak + makefile.gcc)
#   - macOS arm64: ../../cmpl_mac_arm64.mak (var_mac_arm64.mak + warn_clang_mac.mak + makefile.gcc)
#   - macOS x64:   ../../cmpl_mac_x64.mak   (var_mac_x64.mak + warn_clang_mac.mak + makefile.gcc)
MAKE_ARGS=()
if [[ "$OS" == "linux" ]]; then
    if [[ "$ARCH" == "x64" ]]; then
        MAKEFILE="../../cmpl_gcc_x64.mak"
        OBJ_DIR="b/g_x64"
        # var_gcc_x64.mak enables USE_ASM=1 (MY_ASM=asmc in 7zip_gcc.mak).
        # Auto-detect uasm/asmc/jwasm; fall back cleanly to C implementations if absent.
        if command -v uasm >/dev/null 2>&1; then
            MAKE_ARGS+=("USE_ASM=1" "MY_ASM=uasm")
        elif command -v asmc >/dev/null 2>&1; then
            MAKE_ARGS+=("USE_ASM=1" "MY_ASM=asmc")
        elif command -v jwasm >/dev/null 2>&1; then
            MAKE_ARGS+=("USE_ASM=1" "USE_JWASM=1")
        else
            MAKE_ARGS+=("USE_ASM=")
        fi
    else
        MAKEFILE="../../cmpl_gcc_arm64.mak"
        OBJ_DIR="b/g_arm64"
    fi

    # var_gcc_*.mak unconditionally sets CROSS_COMPILE=, so forward any env or auto-detected
    # cross-compiler prefix explicitly on the make command line.
    EFFECTIVE_CROSS_COMPILE="${CROSS_COMPILE:-}"
    if [[ "$ARCH" == "arm64" && "$HOST_ARCH" != "arm64" && -z "$EFFECTIVE_CROSS_COMPILE" ]] && command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
        EFFECTIVE_CROSS_COMPILE="aarch64-linux-gnu-"
    fi
    if [[ -n "$EFFECTIVE_CROSS_COMPILE" ]]; then
        MAKE_ARGS+=("CROSS_COMPILE=${EFFECTIVE_CROSS_COMPILE}")
    fi

    # 7zip_gcc.mak sets FLAGS_FLTO=-flto=auto; disable if host/cross GCC does not support it.
    GCC_BIN="${EFFECTIVE_CROSS_COMPILE}gcc"
    if ! printf 'int main(void){return 0;}\n' | "$GCC_BIN" -flto=auto -x c - -c -o /dev/null 2>/dev/null; then
        MAKE_ARGS+=("FLAGS_FLTO=")
    fi
else
    if [[ "$ARCH" == "arm64" ]]; then
        MAKEFILE="../../cmpl_mac_arm64.mak"
        OBJ_DIR="b/m_arm64"
    else
        MAKEFILE="../../cmpl_mac_x64.mak"
        OBJ_DIR="b/m_x64"
    fi
    # 7zip_gcc.mak defaults FLAGS_FLTO=-flto=auto, which Apple Clang rejects.
    MAKE_ARGS+=("FLAGS_FLTO=")
fi

if [[ "$FOSS" -eq 1 ]]; then
    OBJ_DIR="${OBJ_DIR}_foss"
    # Arc_gcc.mak guards RAR_OBJS, Rar*Decoder/Rar3Vm/RarCodecsRegister, and Rar*Crypto behind
    # `ifndef DISABLE_RAR` / `ifndef DISABLE_RAR_COMPRESS`. Refuse to proceed if missing.
    if ! grep -q 'DISABLE_RAR' "${BUNDLE_DIR}/Arc_gcc.mak"; then
        die "Arc_gcc.mak does not contain DISABLE_RAR guards; refusing to build an unverified FOSS binary."
    fi
    MAKE_ARGS+=("DISABLE_RAR=1" "DISABLE_RAR_COMPRESS=1")
fi

[[ -f "${BUNDLE_DIR}/${MAKEFILE}" ]] || die "Expected upstream makefile not found: ${BUNDLE_DIR}/${MAKEFILE}"

# Override -Werror (7zip_gcc.mak) and -Weverything -Wfatal-errors (warn_clang_mac.mak) /
# strict -Wconversion (warn_gcc.mak) so third-party codecs (zstd/brotli/lz4/fast-lzma2) build
# cleanly across modern GCC and Apple Clang toolchains.
MAKE_ARGS+=(
    "O=${OBJ_DIR}"
    "CFLAGS_WARN_WALL=-Wall -Wextra"
    "CFLAGS_WARN="
)

if [[ "$FOSS" -eq 1 ]]; then
    rm -rf "${BUNDLE_DIR:?}/${OBJ_DIR}"
fi

printf 'Building native %s (%s / %s-%s / %s) using %s...\n' \
    "$OUT_LIB_NAME" "$UPSTREAM" "$OS" "$ARCH" "$FLAVOR" "$MAKEFILE"

(
    cd "$BUNDLE_DIR"
    make -j"$JOBS" -f "$MAKEFILE" "${MAKE_ARGS[@]}"
)

if [[ "$FOSS" -eq 1 ]]; then
    RAR_OBJS_FOUND="$(find "${BUNDLE_DIR}/${OBJ_DIR}" -maxdepth 1 -iname '*rar*.o' -print)"
    if [[ -n "$RAR_OBJS_FOUND" ]]; then
        die "FOSS verification failed: unexpected UnRAR object files found in ${BUNDLE_DIR}/${OBJ_DIR}: ${RAR_OBJS_FOUND}"
    fi
fi

# makefile.gcc + 7zip_gcc.mak always emit $(O)/7z.so (even on macOS where clang -shared emits Mach-O dylib).
BUILT_LIB="${BUNDLE_DIR}/${OBJ_DIR}/7z.so"
[[ -f "$BUILT_LIB" ]] || die "Expected built shared library not found at: $BUILT_LIB"

mkdir -p "$OUT_DIR"
OUT_PATH="${OUT_DIR}/${OUT_LIB_NAME}"
cp -f "$BUILT_LIB" "$OUT_PATH"

if [[ "$OS" == "macos" ]]; then
    # 7zip_gcc.mak omits -s for clang on macOS; strip local symbols and refresh ad-hoc signature
    # (required on Apple Silicon arm64 after modifying a Mach-O binary).
    if command -v strip >/dev/null 2>&1; then
        strip -x "$OUT_PATH"
    fi
    if command -v codesign >/dev/null 2>&1; then
        codesign --force --sign - "$OUT_PATH"
    fi
fi

SIZE_BYTES="$(wc -c < "$OUT_PATH" | tr -d '[:space:]')"
SIZE_MIB="$(awk -v b="$SIZE_BYTES" 'BEGIN { printf "%.2f", b / 1048576 }')"
printf 'Built (%s): %s (%s MiB)\n' "$FLAVOR" "$OUT_PATH" "$SIZE_MIB"

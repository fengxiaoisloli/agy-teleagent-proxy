#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"

TARGET="local"
VERSION="0.1.0"
OUT_DIR="dist"

usage() {
    cat <<'EOF'
Usage: scripts/build.sh [--target local|all] [--version <ver>] [--out-dir <dir>]

Options:
  --target, -t   Build target: "local" (default) or "all" (windows/amd64, linux/amd64, linux/arm64, darwin/arm64)
  --version, -v  Version injected into main.version ldflags (default: 0.1.0)
  --out-dir, -o  Output directory for assembled plugin bundles (default: dist)
  -h, --help     Show this help message
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --target|-t)
            TARGET="${2:-}"
            shift 2
            ;;
        --version|-v)
            VERSION="${2:-}"
            shift 2
            ;;
        --out-dir|-o)
            OUT_DIR="${2:-}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        local|all)
            TARGET="$1"
            shift
            ;;
        *)
            printf 'error: unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "${TARGET}" in
    local|all) ;;
    *)
        printf 'error: invalid target %q (expected "local" or "all")\n' "${TARGET}" >&2
        exit 2
        ;;
esac

case "${OUT_DIR}" in
    /*) OUT_ROOT="${OUT_DIR}" ;;
    *)  OUT_ROOT="${REPO_ROOT}/${OUT_DIR}" ;;
esac

TMP_ROOT="${REPO_ROOT}/.tmp"
GO_TMP_DIR="${TMP_ROOT}/go"
GO_CACHE_DIR="${TMP_ROOT}/gocache"

cleanup() {
    rm -rf "${GO_TMP_DIR}" "${GO_CACHE_DIR}"
}
trap cleanup EXIT

mkdir -p "${GO_TMP_DIR}" "${GO_CACHE_DIR}" "${OUT_ROOT}"

export GOTMPDIR="${GO_TMP_DIR}"
export GOCACHE="${GO_CACHE_DIR}"
export TMPDIR="${TMP_ROOT}"
export CGO_ENABLED=0

if [ "${TARGET}" = "all" ]; then
    TARGETS="windows/amd64 linux/amd64 linux/arm64 darwin/arm64"
else
    HOST_OS="$(go env GOHOSTOS)"
    HOST_ARCH="$(go env GOHOSTARCH)"
    TARGETS="${HOST_OS}/${HOST_ARCH}"
fi

cd "${REPO_ROOT}"

for spec in ${TARGETS}; do
    GOOS="${spec%/*}"
    GOARCH="${spec#*/}"
    BUNDLE_NAME="teleagent-subagent-${GOOS}-${GOARCH}"
    BUNDLE_DIR="${OUT_ROOT}/${BUNDLE_NAME}"

    rm -rf "${BUNDLE_DIR}"
    mkdir -p "${BUNDLE_DIR}/scripts"

    cp "${REPO_ROOT}/plugin.json" "${BUNDLE_DIR}/plugin.json"
    cp "${REPO_ROOT}/README.md" "${BUNDLE_DIR}/README.md"
    cp -R "${REPO_ROOT}/assets" "${BUNDLE_DIR}/assets"
    cp -R "${REPO_ROOT}/skills" "${BUNDLE_DIR}/skills"
    cp -R "${REPO_ROOT}/rules" "${BUNDLE_DIR}/rules"

    BIN_NAME="agy-teleagent-mcp"
    if [ "${GOOS}" = "windows" ]; then
        BIN_NAME="agy-teleagent-mcp.exe"
    fi
    BIN_PATH="${BUNDLE_DIR}/scripts/${BIN_NAME}"

    printf '[build] Compiling %s (%s/%s, version=%s)...\n' "${BUNDLE_NAME}" "${GOOS}" "${GOARCH}" "${VERSION}"
    GOOS="${GOOS}" GOARCH="${GOARCH}" go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o "${BIN_PATH}" ./cmd/agy-teleagent-mcp

    if [ "${GOOS}" != "windows" ]; then
        chmod 0755 "${BIN_PATH}"
    fi

    cat > "${BUNDLE_DIR}/mcp_config.json" <<EOF
{
  "mcpServers": {
    "teleagent": {
      "command": "./scripts/${BIN_NAME}",
      "args": [
        "serve"
      ],
      "timeoutSeconds": 600
    }
  }
}
EOF
done

printf '\n[build] Done. Output directory: %s\n' "${OUT_ROOT}"

#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PARENT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
STARCY_DIR="${PARENT_DIR}/starcy"
DIMIC_DIR="${PARENT_DIR}/dimic"

echo "=== android-orchestrator Setup ==="

check_cmd() {
  local name="$1" cmd="$2" arg="${3:---version}"
  if command -v "$cmd" >/dev/null 2>&1; then
    echo "[OK] ${name}: $("$cmd" "$arg" 2>&1 | head -n 1)"
  else
    echo "[WARN] ${name} not found on PATH"
  fi
}

ensure_repo() {
  local name="$1" dir="$2" url="$3"
  if [[ -f "${dir}/Cargo.toml" ]]; then
    echo "[OK] ${name} repository present: ${dir}"
    return 0
  fi
  if ! command -v git >/dev/null 2>&1; then
    echo "[WARN] git not found; cannot clone ${name} from ${url}"
    return 0
  fi
  echo "[STEP] Cloning ${name} from ${url}..."
  git clone "$url" "$dir"
}

ensure_build() {
  local name="$1" dir="$2" bin_rel="$3" locked="${4:-0}"
  if [[ ! -f "${dir}/Cargo.toml" ]]; then
    echo "[WARN] ${name} workspace not found at ${dir} (skipping)"
    return 0
  fi
  local bin="${dir}/${bin_rel}"
  if [[ -f "$bin" || -f "${bin}.exe" ]]; then
    echo "[OK] ${name} already built"
    return 0
  fi
  echo "[STEP] Building ${name} (release)..."
  if [[ "$locked" == "1" && -f "${dir}/Cargo.lock" ]]; then
    (cd "$dir" && cargo build --release --locked)
  else
    (cd "$dir" && cargo build --release)
  fi
  echo "[OK] Built ${name}"
}

check_cmd "Rust cargo" cargo --version
check_cmd "Git" git --version
check_cmd "ADB" adb version
check_cmd "Java" java -version
check_cmd "Python" python3 --version
check_cmd "Node.js" node --version

ensure_repo "starcy" "$STARCY_DIR" "https://github.com/tshivaneshk/starcy.git"
ensure_repo "dimic" "$DIMIC_DIR" "https://github.com/tshivaneshk/dimic.git"

ensure_build "starcy" "$STARCY_DIR" "target/release/starcy" 0
ensure_build "dimic" "$DIMIC_DIR" "target/release/android-dynamic-analyzer" 1
ensure_build "combined" "$SCRIPT_DIR" "target/release/combined" 0

if [[ -f "${SCRIPT_DIR}/target/release/combined" ]]; then
  echo "[STEP] Running combined doctor..."
  "${SCRIPT_DIR}/target/release/combined" doctor --fix || true
elif [[ -f "${SCRIPT_DIR}/target/release/combined.exe" ]]; then
  echo "[STEP] Running combined doctor..."
  "${SCRIPT_DIR}/target/release/combined.exe" doctor --fix || true
fi

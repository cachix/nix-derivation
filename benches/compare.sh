#!/usr/bin/env bash
set -euo pipefail

case "$*" in
  ""|--check) ;;
  -h|--help) echo "Usage: $0 [--check]"; exit 0 ;;
  *) echo "Usage: $0 [--check]" >&2; exit 2 ;;
esac

if [[ $(uname -s) != Linux ]] || ! command -v nix-shell >/dev/null; then
  echo "The comparison requires Linux and nix-shell." >&2
  exit 1
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
export COMPARE_MODE=${1:-}
export CARGO_HTTP_CAINFO=${CARGO_HTTP_CAINFO:-${SSL_CERT_FILE:-}}
# Expand the build commands inside the pinned shell.
# shellcheck disable=SC2016
exec nix-shell --pure --keep COMPARE_MODE --keep CARGO_HTTP_CAINFO --max-jobs 1 --cores 1 benches/compare/shell.nix --run '
  set -euo pipefail
  export CARGO_TARGET_DIR="$PWD/target/compare"
  export CARGO_HOME="$CARGO_TARGET_DIR/cargo-home"
  export CARGO_HTTP_CAINFO=${CARGO_HTTP_CAINFO:-$SSL_CERT_FILE}
  manifest="$PWD/benches/compare/Cargo.toml"
  # Avoid picking up toolchain overrides from parent .cargo/config.toml files.
  (cd "$TMPDIR" && cargo build --manifest-path "$manifest" --release --locked --jobs 1)

  # Respect cpusets and any affinity the caller requested.
  cpu=$(sed -n "s/^Cpus_allowed_list:[[:space:]]*\([0-9]*\).*/\1/p" /proc/self/status)
  echo "Nix $NIX_BENCH_VERSION, $(rustc --version), CPU $cpu" >&2
  exec taskset -c "$cpu" "$CARGO_TARGET_DIR/release/compare-derivations" ${COMPARE_MODE:+"$COMPARE_MODE"}
'

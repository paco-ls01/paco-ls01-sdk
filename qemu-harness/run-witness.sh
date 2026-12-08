#!/usr/bin/env bash
# PACO LS-01 v1.13.0 witness harness.
# Writes witness-out/aroe.ls01.report.v10-pqc.json itself. Logs go to stderr.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SCENARIO="${1:-surgical-hitl-revoke}"
if [[ "${1:-}" == "--scenario" ]]; then
  SCENARIO="${2:-surgical-hitl-revoke}"
fi

OUT_DIR="$ROOT/witness-out"
mkdir -p "$OUT_DIR"
export RUST_MIN_STACK="${RUST_MIN_STACK:-33554432}"

echo "==================================================================" >&2
echo " PACO LS-01 (v1.13.0) // DETERMINISTIC WITNESS HARNESS" >&2
echo " Motto: Verify, don't trust. | Policy: NO RADIO IN THIS BUILD" >&2
echo " Scenario: $SCENARIO" >&2
echo "==================================================================" >&2

echo "[1/3] Bit geometry, capacity, authority, zero-copy, Merkle root" >&2
cargo test --workspace --exclude paco-pqc-ledger
cargo test --release -p paco-pqc-ledger --lib

IMG="$ROOT/microkit/build/paco_sel4_riscv.img"
if [[ -e "$IMG" ]]; then
  echo "[2/3] Refusing $IMG. This SDK does not boot a prebuilt image." >&2
  exit 1
fi
echo "[2/3] Source witness (release, one SLH-DSA signature). No boot image." >&2
cargo run --release -p paco-pqc-ledger --example surgical_hitl_witness -- \
  --scenario "$SCENARIO" \
  --out "$OUT_DIR/aroe.ls01.report.v10-pqc.json"

echo "[3/3] Witness file: $OUT_DIR/aroe.ls01.report.v10-pqc.json" >&2
echo "      Load it in the estate console. The console does not open a socket to fetch it." >&2
echo "==================================================================" >&2

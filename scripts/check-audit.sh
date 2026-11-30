#!/usr/bin/env bash

set -e

here="$(dirname "$0")"
src_root="$(readlink -f "${here}/..")"
cd "${src_root}"

# `cargo-audit` doesn't give us a way to do this nicely, so hammer it is...
dep_tree_filter="grep -Ev '│|└|├|─'"

while [[ -n $1 ]]; do
  if [[ $1 = "--display-dependency-trees" ]]; then
    dep_tree_filter="cat"
    shift
  fi
done

cargo_audit_ignores=(
  # Crate:     curve25519-dalek
  # Version:   4.1.3
  # Title:     Scalar Multiplication Arithmetic Bug in AVX-512 Backend
  # Date:      2026-11-29
  # ID:        RUSTSEC-2026-0620
  # URL:       https://rustsec.org/advisories/RUSTSEC-2026-0620
  # Solution:  Upgrade to >=5.1.0
  # curve25519-dalek 4.x compiles the AVX-512 backend only with a nightly rustc,
  # and the 5.x upgrade breaks the solana-curve25519 API
  --ignore RUSTSEC-2026-0620
)
cargo audit "${cargo_audit_ignores[@]}" | $dep_tree_filter
# we want the `cargo audit` exit code, not `$dep_tree_filter`'s
exit "${PIPESTATUS[0]}"

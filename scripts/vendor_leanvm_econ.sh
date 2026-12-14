#!/usr/bin/env bash
# Copies the economic proving engine (leanvm-e1) into research/leanvm_econ, as a second, SDK-only copy beside
# research/leanvm (beta's vault engine, leanvm-b3, which Core links and which this script never touches).
#
#   scripts/vendor_leanvm_econ.sh <source worktree> <commit>
#
# - Takes the committed tree of <commit> (git archive: nothing uncommitted, nothing built) and copies only the crates
#   the economic aggregation API needs (the aggregation crate's dependency closure, plus `allocator`, which two of
#   them name as a dev-dependency), the guests the programs are compiled from, and the workspace manifest.
# - Copies Core's repeated-payments vector (VECTORS, produced by Core's own tests on the source branch, whose Core
#   source is main's) and the faucet reserve's lineage vector (RESERVE_VECTORS, Core's verdicts written outside Core
#   by research/reserve_vectors) into research/leanvm_econ/vectors, for the SDK's econ-proof tests; Core's tree is
#   not touched.
# - The workspace version becomes ECON_VERSION, so Cargo keeps these packages apart from research/leanvm's (same
#   names, semver-incompatible versions). The SDK names them under renamed keys (econ_aggregation, ...).
# - Writes research/leanvm_econ/VENDORED_FROM with the source branch and commit.
# - Refuses to run over uncommitted changes in research/leanvm_econ, and checks afterwards that research/leanvm and
#   Core are as origin/main has them.
set -euo pipefail

ECON_VERSION="0.4.0"
VECTORS=(economic_credit_repeated.bin)
# The faucet reserve's lineage vector (Core's verdicts, written outside Core by research/reserve_vectors).
RESERVE_VECTORS=(reserve_lineage.bin)
CRATES=(
    aggregation
    allocator
    bench_harness
    claims
    fiat_shamir_prover
    isa
    keccak256
    lean_da
    lean_sphincs
    lean_xmss
    stable_prover/flock
    stable_prover/flock_parallel
    stable_prover/keccak_gkr
    stable_prover/lean_vm_core
    stable_prover/parallel
    stable_prover/pcs
    stable_prover/primitives
    vault_step
    verifier
    zkdsl_compiler
)

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <source worktree> <commit>" >&2
    exit 2
fi
src="$1"
repo="$(git rev-parse --show-toplevel)"
dst="$repo/research/leanvm_econ"
full="$(git -C "$src" rev-parse --verify "$2^{commit}")"
branch="$(git -C "$src" branch --contains "$full" --format='%(refname:short)' | head -n 1)"

if [ -d "$dst" ] && [ -n "$(git -C "$repo" status --porcelain -- research/leanvm_econ)" ]; then
    echo "research/leanvm_econ has uncommitted changes; commit or set them aside first" >&2
    exit 1
fi

paths=(research/leanvm/Cargo.toml research/leanvm/LICENSE-APACHE research/leanvm/LICENSE-MIT research/leanvm/guests)
for c in "${CRATES[@]}"; do
    paths+=("research/leanvm/crates/$c")
done
for v in "${VECTORS[@]}"; do
    paths+=("dsm_client/deterministic_state_machine/dsm/tests/vectors/$v")
done
for v in "${RESERVE_VECTORS[@]}"; do
    paths+=("research/reserve_vectors/vectors/$v")
done

tmp="$(mktemp -d)"
trap 'rm -r "$tmp"' EXIT
git -C "$src" archive "$full" "${paths[@]}" | tar -x -C "$tmp"

# Replace this script's own earlier copy (and only that).
if [ -d "$dst" ]; then
    rm -r "$dst/crates" "$dst/guests"
    if [ -d "$dst/vectors" ]; then
        rm -r "$dst/vectors"
    fi
fi
mkdir -p "$dst/vectors"
cp -R "$tmp/research/leanvm/crates" "$tmp/research/leanvm/guests" "$dst/"
for v in "${VECTORS[@]}"; do
    cp "$tmp/dsm_client/deterministic_state_machine/dsm/tests/vectors/$v" "$dst/vectors/"
done
for v in "${RESERVE_VECTORS[@]}"; do
    cp "$tmp/research/reserve_vectors/vectors/$v" "$dst/vectors/"
done
cp "$tmp/research/leanvm/LICENSE-APACHE" "$tmp/research/leanvm/LICENSE-MIT" "$dst/"

python3 - "$tmp/research/leanvm/Cargo.toml" "$dst/Cargo.toml" "$ECON_VERSION" "${CRATES[@]}" <<'PY'
import re, sys
src, dst, version, crates = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
text = open(src).read()
members = "members = [\n" + "".join(f'    "crates/{c}",\n' for c in crates) + "]"
text, n = re.subn(r"members = \[.*?\n\]", members, text, count=1, flags=re.S)
assert n == 1, "the workspace members list"
text, n = re.subn(r'(\[workspace\.package\]\nversion = )"[^"]*"', rf'\1"{version}"', text, count=1)
assert n == 1, "the workspace version"
# The language bindings are not copied.
text = re.sub(r'# The language bindings[^\n]*\nexclude = \["bindings"\]\n', "", text)
header = (
    "# Vendored copy of the economic proving engine (leanvm-e1): see VENDORED_FROM and scripts/vendor_leanvm_econ.sh.\n"
    "# SDK-only (feature econ-proof). Core links research/leanvm (leanvm-b3) and never this copy.\n"
)
open(dst, "w").write(header + text)
PY

cat > "$dst/VENDORED_FROM" <<EOF
source: research/leanvm
branch: ${branch:-unknown}
commit: $full
version: $ECON_VERSION
crates: ${CRATES[*]}
vectors: ${VECTORS[*]} (from dsm_client/deterministic_state_machine/dsm/tests/vectors at that commit), ${RESERVE_VECTORS[*]} (from research/reserve_vectors/vectors at that commit)
also: guests/, the workspace manifest (members trimmed, version $ECON_VERSION), the two licence files
script: scripts/vendor_leanvm_econ.sh
EOF

if [ -n "$(git -C "$repo" diff origin/main -- research/leanvm dsm_client/deterministic_state_machine/dsm)" ]; then
    echo "research/leanvm or Core differs from origin/main" >&2
    exit 1
fi
echo "vendored $full ($branch) into research/leanvm_econ at $ECON_VERSION"

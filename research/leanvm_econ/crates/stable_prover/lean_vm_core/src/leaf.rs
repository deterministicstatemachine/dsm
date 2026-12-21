//! The bus (§sec:gp to §sec:leafstack): its three trees' leaves, their grand products by GKR, and the leaf claims
//! that GKR ends on, split into what the verifier can check.
//!
//! A tree's leaves are a stack of blocks, one per flush of each table and one per boundary set: block `b` holds the
//! fingerprints `β + Σ_x α_x·σ_x(z)` of its rows' tuples (characteristic two), the identity on its padding rows.
//! The push and pull trees have one product (the bus balances), the count tree the product of every access count
//! (each nonzero). The batched GKR ([`gkr`]) leaves one claim per tree at one point `ζ`, which splits by block
//! (eq:gkr_leaves): a boundary block's share is a combination of public columns and of committed columns at `ζ`,
//! whose values are sent; a table's blocks become one degree-two [`Form`] over its columns, `B^s_j`, which the table
//! sumcheck proves ([`crate::constraints`]).

use crate::constraints::Form;
use crate::gkr::{self, Ones};
use pcs::sumcheck::product_sumcheck;
use primitives::field::{Acc8, F64, F64x8, F128, F128x8, g_pow, mul_by_g};
use primitives::multilinear::eq_eval;
use primitives::transcript::ProverState;
use verifier::N_BUS_TREES;
use verifier::layout::{BUS_BITS, GLOBAL_COLUMN_BASES, TABLE_WIDTHS};

/// The stacked bytecode, an instruction at a time: `(rows, slots)`, `slots(pc)[s]` its column `s` at row `pc < rows`
/// ([`isa::Program::bytecode_slots`]). Read so, the table is never held whole.
#[derive(Clone, Copy)]
pub(crate) struct BytecodeRows<'a> {
    pub(crate) rows: usize,
    pub(crate) slots: &'a (dyn Fn(usize) -> [u64; 1 << BUS_BITS] + Sync),
}

impl BytecodeRows<'_> {
    /// The tuples of rows `z..z + 8`, zero past the table.
    #[inline(always)]
    fn eight(&self, z: usize) -> [[u64; 1 << BUS_BITS]; 8] {
        std::array::from_fn(|p| if z + p < self.rows { (self.slots)(z + p) } else { [0; 1 << BUS_BITS] })
    }

    /// Slot `s` of eight rows' tuples, as lanes.
    #[inline(always)]
    fn lanes(tuples: &[[u64; 1 << BUS_BITS]; 8], s: usize) -> F64x8 {
        F64x8::from_array(&std::array::from_fn(|p| F64(tuples[p][s])))
    }
}

/// One tuple coordinate as a function of the block's row `z`.
#[derive(Clone, Debug)]
pub enum Coord {
    /// A public constant (domain separator, opcode, the seed count `1`).
    Const(F64),
    /// A committed column, value `col[z]`.
    Col(usize),
    /// `g^k · col[z]`, a virtual column (§sec:vm): a count's increment or the fall-through pc, `k = 1`.
    GCol(usize, u32),
    /// The product `g^k · col_a[z] · col_b[z]` of two committed columns: an address `fp·g^o` rides the bus as one,
    /// committed nowhere (§sec:m3).
    Prod(usize, usize, u32),
    /// The index column `g^z` (§sec:idxcol), free via the factored MLE.
    Index,
    /// Column `s` of the stacked bytecode (§sec:e2e-bc, [`isa::Program::stacked_bytecode`]): public, not committed,
    /// both parties form its MLE. The prover reads it an instruction at a time ([`BytecodeRows`]).
    Public(usize),
    /// A sum of `Const`/`Col`/`GCol`/`Prod` terms: a value a row derives from its columns (an `XOR`/`MUL` result, a
    /// `DEREF` store, a `JUMP` successor) without committing it. Only a table's blocks carry one, or a `Prod`: the
    /// table sumcheck settles them, while a boundary block's coordinates must be single columns.
    Sum(Vec<Coord>),
}

/// A flushing rule: `2^kappa` rows, each a tuple of coordinates. The first `rows` flush; the rest are a table's
/// padding rows (§sec:e2e-pad), whose leaves are `1`, and `padding` is the tuple at the table's padding row, which the
/// guest's padding term reads.
#[derive(Clone, Debug)]
pub struct Block {
    pub kappa: usize,
    pub rows: usize,
    pub coords: Vec<Coord>,
    pub padding: Vec<F64>,
    /// The table whose flush this is, by index; `None` for a boundary block.
    pub owner: Option<usize>,
}

impl Block {
    /// A boundary block, every row of which flushes.
    pub fn full(kappa: usize, coords: Vec<Coord>) -> Self {
        Self {
            kappa,
            rows: 1 << kappa,
            coords,
            padding: Vec::new(),
            owner: None,
        }
    }
}

/// A table coordinate's value on a row whose local columns are `row`.
pub(crate) fn coord_at(c: &Coord, row: &[F64]) -> F64 {
    match c {
        Coord::Const(v) => *v,
        Coord::Col(i) => row[*i],
        Coord::GCol(i, k) => g_pow(*k as usize) * row[*i],
        Coord::Prod(i, j, k) => g_pow(*k as usize) * row[*i] * row[*j],
        Coord::Sum(cs) => cs.iter().map(|c| coord_at(c, row)).sum(),
        Coord::Index | Coord::Public(_) => unreachable!("a table's bus block carries no virtual coordinate"),
    }
}

/// Placement of each block in the stacked leaf vector (input order).
#[derive(Clone, Debug)]
pub struct Layout {
    pub mu: usize,
    pub offsets: Vec<usize>,
}

/// Stack blocks largest-first at aligned offsets; `μ = ⌈log2 Σ 2^{κ_b}⌉`.
pub fn layout(blocks: &[Block]) -> Layout {
    let kappas: Vec<usize> = blocks.iter().map(|b| b.kappa).collect();
    let (offsets, mu) = verifier::stack_offsets(&kappas);
    Layout {
        mu,
        offsets: offsets.into_iter().map(|offset| offset as usize).collect(),
    }
}

/// An evaluation claim on a committed column, settled by the PCS opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ColumnClaim {
    pub col: usize,
    pub point: Vec<F128>,
    pub value: F128,
}

/// What the bus hands on: the boundary blocks' column claims, the GKR's point `ζ` (the table sumcheck's eq point),
/// and per tree each table's form `B^s_j`. What the forms sum to is never sent: the verifier derives each tree's total.
pub(crate) struct BusProof {
    pub claims: Vec<ColumnClaim>,
    pub point: Vec<F128>,
    /// `forms[tree][table]`.
    pub forms: [Vec<Form>; N_BUS_TREES],
}

/// One bus tree: its blocks, where they sit, and its fingerprint weights `α⃗` and `β`.
struct Tree<'a> {
    blocks: &'a [Block],
    layout: Layout,
    alpha: &'a [F128],
    beta: F128,
}

/// Prove the bus balances (§sec:gp to §sec:leafstack).
///
/// The stream: the [`verifier::bus_grinding_bits`] grind and the fingerprint `(α⃗, β)`; the batched GKR
/// ([`gkr::prove_products`]); the boundary blocks' fresh column values; the bytecode's share
/// ([`prove_bytecode_share`]).
pub(crate) fn prove_balance(
    blocks: [&[Block]; N_BUS_TREES],
    cols: &[&[F64]],
    public: BytecodeRows<'_>,
    ps: &mut ProverState,
) -> BusProof {
    let mut layouts = blocks.map(layout);
    let mu = layouts[0].mu;
    assert_eq!(
        layouts[1].mu, mu,
        "push and pull blocks are paired, so their layouts match"
    );
    assert!(layouts[2].mu <= mu, "the count tree is the shortest");
    let widest = blocks.iter().flat_map(|b| b.iter()).map(|b| b.coords.len()).max();
    assert!(
        widest.unwrap_or(0) <= 1 << BUS_BITS,
        "a tuple's coordinates index its slots"
    );

    let bits = verifier::bus_grinding_bits(mu);
    tracing::info_span!("Bus grind", mu, bits).in_scope(|| ps.grind(bits));
    let alpha = ps.sample_vec(1 << BUS_BITS);
    let beta = ps.sample();
    // The count tree's leaf is the count itself: weight one in slot 0, `β = 0`. Its leaves are a prefix of the push
    // tree's depth, at which `ζ` splits.
    let mut count_alpha = vec![F128::ZERO; 1 << BUS_BITS];
    count_alpha[0] = F128::ONE;
    let fingerprints = [(&alpha, beta), (&alpha, beta), (&count_alpha, F128::ZERO)];
    layouts[2].mu = mu;
    let trees: [Tree; N_BUS_TREES] = std::array::from_fn(|s| Tree {
        blocks: blocks[s],
        layout: layouts[s].clone(),
        alpha: fingerprints[s].0,
        beta: fingerprints[s].1,
    });

    // The leaves are computed where the GKR reads them, never held whole ([`gkr::Source`]).
    let leaves = trees.each_ref().map(|tree| TreeLeaves::new(tree, cols, public));
    let fills = leaves.each_ref().map(|leaves| move |start: usize, out: &mut [F128]| leaves.fill(start, out));
    let sources = std::array::from_fn(|s| gkr::Source::Computed {
        len: leaves[s].len,
        fill: &fills[s],
    });
    let ones = trees.each_ref().map(padding_runs);
    let (zeta, _) = crate::stage!("Bus GKR", || gkr::prove_products(sources, ones, ps));

    let mut claims = Vec::new();
    let mut forms = std::array::from_fn(|_| TABLE_WIDTHS.map(Form::new).to_vec());
    crate::stage!("Bus decompose", || {
        for (tree, forms) in trees.iter().zip(&mut forms) {
            decompose(tree, cols, &zeta, forms, &mut claims, ps);
        }
        prove_bytecode_share(blocks[0], public, &zeta, &alpha, ps);
    });
    BusProof {
        claims,
        point: zeta,
        forms,
    }
}

/// A non-constant coordinate's term of a leaf, which is its coefficient times this. `GCol` folds its `g^k` into the
/// coefficient.
enum Term {
    Col(usize),
    Prod(usize, usize),
    Index,
    /// A slot of the stacked bytecode.
    Public(usize),
}

/// One block's leaves, `constant + Σ_terms w·term(z)` on its first `rows` rows and the identity past them.
struct Formula<'a> {
    offset: usize,
    size: usize,
    rows: usize,
    constant: F128,
    terms: Vec<(Term, F128x8)>,
    /// The bytecode, for a block that reads it.
    public: Option<BytecodeRows<'a>>,
    /// Research build ([`forged_padding`]): the padding rows' leaves are what the verifier's totals imply of the
    /// rows' own columns, not the identity: this plus the row's terms, `1 + fingerprint(row) + fingerprint(padding
    /// row)`.
    forged: Option<F128>,
}

/// Research build: whether `block`'s padding rows are forged, as [`crate::cpu::prove_padding_compressions`]'s
/// prover forges the `BLAKE3` table's. The verifier takes a padding row's leaf for `1`, and takes the table's form
/// over every row, less the padding rows' share at the padding row's tuple: so a padding row that holds another
/// tuple leaves the bus balanced with the leaf `1 + fingerprint(row) + fingerprint(padding row)`, which this prover
/// writes. With the bus passed, what refuses the run is the check on what the rows hold: Flock's.
fn forged_padding(block: &Block) -> bool {
    block.owner == Some(verifier::layout::OP_BLAKE3) && crate::cpu::padding_compressions()
}

impl<'a> Formula<'a> {
    fn new(block: &Block, offset: usize, alpha: &[F128], beta: F128, public: BytecodeRows<'a>) -> Self {
        let mut constant = beta;
        let mut terms = Vec::with_capacity(block.coords.len());
        for (c, &w) in block.coords.iter().zip(alpha) {
            Self::add(c, w, &mut terms, &mut constant);
        }
        let reads = terms.iter().any(|(t, _)| matches!(t, Term::Public(_)));
        Self {
            offset,
            size: 1 << block.kappa,
            rows: block.rows,
            constant,
            terms: terms.into_iter().map(|(t, w)| (t, F128x8::splat(w))).collect(),
            public: reads.then_some(public),
            forged: forged_padding(block).then(|| {
                assert!(!reads, "a forged block reads columns alone");
                // Both fingerprints' constants, and the padding row's tuple.
                let padding = block.padding.iter().zip(alpha).fold(beta, |sum, (&v, &w)| sum + w.mul_base(v));
                F128::ONE + constant + padding
            }),
        }
    }

    /// Add coordinate `c` at weight `w`. A [`Coord::Sum`]'s terms share its weight, and the products of one pair in
    /// a sum (a gated count's) one term.
    fn add(c: &Coord, w: F128, terms: &mut Vec<(Term, F128)>, constant: &mut F128) {
        match c {
            Coord::Const(v) => *constant += w.mul_base(*v),
            Coord::Col(i) => terms.push((Term::Col(*i), w)),
            Coord::GCol(i, k) => terms.push((Term::Col(*i), w.mul_base(g_pow(*k as usize)))),
            Coord::Prod(i, j, k) => {
                let v = w.mul_base(g_pow(*k as usize));
                match terms.last_mut() {
                    Some((Term::Prod(a, b), u)) if (*a, *b) == (*i, *j) => *u += v,
                    _ => terms.push((Term::Prod(*i, *j), v)),
                }
            }
            Coord::Index => terms.push((Term::Index, w)),
            Coord::Public(s) => terms.push((Term::Public(*s), w)),
            Coord::Sum(cs) => {
                for c in cs {
                    Self::add(c, w, terms, constant);
                }
            }
        }
    }

    /// The leaves of rows `z..z + 8`, each a sum of products reduced once.
    #[inline(always)]
    fn leaves(&self, cols: &[&[F64]], z: usize) -> [F128; 8] {
        if let Some(forged) = self.forged {
            return self.forged_leaves(cols, z, forged);
        }
        if z >= self.rows {
            return [F128::ONE; 8];
        }
        let n = self.rows - z;
        let load = |values: &[F64]| crate::load_k(values, z, n);
        // The eight rows' bytecode tuples, read once for all the block's slots; zero past its rows, as `load` is.
        let tuples = self.public.map(|p| BytecodeRows { rows: p.rows.min(self.rows), ..p }.eight(z));
        let sum = self.terms.iter().fold(Acc8::ZERO, |acc, (term, w)| {
            acc + w.mul_base_unreduced(match *term {
                Term::Col(i) => load(cols[i]),
                Term::Prod(i, j) => load(cols[i]) * load(cols[j]),
                Term::Index => F64x8::splat(F64(isa::g_pow(z as u32))) * F64x8::from_array(&G_POWERS),
                Term::Public(s) => BytecodeRows::lanes(tuples.as_ref().expect("a block reading the bytecode"), s),
            })
        });
        let mut leaves = (sum.reduce() + F128x8::splat(self.constant)).to_array();
        leaves[n.min(8)..].fill(F128::ONE);
        leaves
    }
}

impl Formula<'_> {
    /// Research build: [`Formula::leaves`] of a block whose padding rows are forged ([`forged_padding`]): a row past
    /// the block's `rows` holds `forged` plus its own terms, where the honest leaf is `1`.
    fn forged_leaves(&self, cols: &[&[F64]], z: usize, forged: F128) -> [F128; 8] {
        let n = self.size - z;
        let load = |values: &[F64]| crate::load_k(values, z, n);
        let sum = self.terms.iter().fold(Acc8::ZERO, |acc, (term, w)| {
            acc + w.mul_base_unreduced(match *term {
                Term::Col(i) => load(cols[i]),
                Term::Prod(i, j) => load(cols[i]) * load(cols[j]),
                Term::Index | Term::Public(_) => unreachable!("a forged block reads columns alone"),
            })
        });
        let mut leaves = sum.reduce().to_array();
        for (i, leaf) in leaves.iter_mut().enumerate() {
            *leaf += if z + i < self.rows { self.constant } else { forged };
        }
        leaves
    }
}

/// `g^0` to `g^7`, which step a row's index to the next seven's.
const G_POWERS: [F64; 8] = {
    let mut powers = [F64::ONE; 8];
    let mut i = 1;
    while i < 8 {
        powers[i] = mul_by_g(powers[i - 1]);
        i += 1;
    }
    powers
};

/// A tree's leaves, every block's rows at its offset, up to the last block: the identity past them is left out. Read
/// in runs ([`TreeLeaves::fill`]), each a function of the columns, never held.
struct TreeLeaves<'a> {
    formulas: Vec<Formula<'a>>,
    cols: &'a [&'a [F64]],
    len: usize,
}

impl<'a> TreeLeaves<'a> {
    fn new(tree: &Tree, cols: &'a [&'a [F64]], public: BytecodeRows<'a>) -> Self {
        let mut formulas: Vec<Formula> = (tree.blocks.iter().zip(&tree.layout.offsets))
            .map(|(block, &offset)| Formula::new(block, offset, tree.alpha, tree.beta, public))
            .collect();
        formulas.sort_unstable_by_key(|f| f.offset);
        // The blocks tile the leaves from zero, largest first ([`verifier::stack_offsets`]); a tree of no blocks has
        // the one leaf `1`.
        let len = formulas.iter().map(|f| f.size).sum::<usize>().max(1);
        Self { formulas, cols, len }
    }

    /// The leaves from `start`, a multiple of eight, over `out`, eight at a time, the identity past the last block.
    fn fill(&self, start: usize, out: &mut [F128]) {
        let (formulas, cols, len) = (&self.formulas, self.cols, self.len);
        let at = |i: usize| &formulas[formulas.partition_point(|f| f.offset <= i) - 1];
        // The block of the last eight, which the next eight are most often in.
        let mut block: Option<&Formula> = None;
        for (i, eight) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let z = start + 8 * i;
            if z >= len || formulas.is_empty() {
                *eight = [F128::ONE; 8];
                continue;
            }
            let f = match block {
                Some(f) if z < f.offset + f.size => f,
                _ => at(z),
            };
            block = Some(f);
            *eight = if f.size >= 8 {
                // Aligned at its size, the block holds all eight.
                f.leaves(cols, z - f.offset)
            } else {
                // The blocks of fewer than eight rows, which come last: a leaf at a time.
                std::array::from_fn(|i| match z + i {
                    z if z < len => at(z).leaves(cols, z - at(z).offset)[0],
                    _ => F128::ONE,
                })
            };
        }
    }
}

/// The leaves of a tree's padding rows, which hold the identity, as sorted runs.
fn padding_runs(tree: &Tree) -> Ones {
    let mut runs: Ones = (tree.blocks.iter().zip(&tree.layout.offsets))
        // Research build: a forged block's padding rows do not hold the identity.
        .filter(|(block, _)| block.rows < 1 << block.kappa && !forged_padding(block))
        .map(|(block, &offset)| offset + block.rows..offset + (1 << block.kappa))
        .collect();
    runs.sort_unstable_by_key(|run| run.start);
    runs
}

/// Split a tree's leaf claim by block (eq:gkr_leaves). A table's blocks accumulate into its form, `forms[t]`; a
/// boundary block's committed columns are claimed at `ζ_{<κ}`, each value not already in `claims` sent and recorded,
/// in coordinate order. The rest of the claim is public, and the verifier derives the forms' share from it.
fn decompose(
    tree: &Tree,
    cols: &[&[F64]],
    zeta: &[F128],
    forms: &mut [Form],
    claims: &mut Vec<ColumnClaim>,
    ps: &mut ProverState,
) {
    let (alpha, beta) = (tree.alpha, tree.beta);
    assert_eq!(zeta.len(), tree.layout.mu);
    for (block, &offset) in tree.blocks.iter().zip(&tree.layout.offsets) {
        let (zeta_lo, zeta_hi) = zeta.split_at(block.kappa);
        if let Some(t) = block.owner {
            let sel = offset >> block.kappa;
            let sel_bits: Vec<F128> = (0..zeta_hi.len())
                .map(|k| F128::new(((sel >> k) & 1) as u64, 0))
                .collect();
            let eq_sel = eq_eval(&sel_bits, zeta_hi);
            let (form, base) = (&mut forms[t], GLOBAL_COLUMN_BASES[t]);
            form.constant += eq_sel * beta;
            for (c, &w) in block.coords.iter().zip(alpha) {
                add_to_form(c, eq_sel * w, base, form);
            }
            continue;
        }

        // The block's columns not yet claimed at `ζ_lo`, in coordinate order, at `ζ_lo` in one pass.
        let mut fresh: Vec<usize> = Vec::new();
        for c in &block.coords {
            if let Coord::Col(i) | Coord::GCol(i, _) = c
                && !known_claim(claims, *i, zeta_lo)
                && !fresh.contains(i)
            {
                fresh.push(*i);
            }
        }
        let terms: Vec<(&[F64], Option<&[F64]>)> = fresh.iter().map(|&i| (cols[i], None)).collect();
        for (&col, value) in fresh.iter().zip(crate::eq::eq_sums(zeta_lo, &terms)) {
            ps.add_scalar(value);
            let point = zeta_lo.to_vec();
            claims.push(ColumnClaim { col, point, value });
        }
    }
}

/// Add coordinate `c` of a table's block to that table's form at weight `w`, global column `i` its local `i - base`.
/// A [`Coord::Sum`]'s terms share its weight.
fn add_to_form(c: &Coord, w: F128, base: usize, form: &mut Form) {
    match c {
        Coord::Const(v) => form.constant += w.mul_base(*v),
        Coord::Col(i) => form.coeffs[*i - base] += w,
        Coord::GCol(i, k) => form.coeffs[*i - base] += w.mul_base(g_pow(*k as usize)),
        Coord::Prod(i, j, k) => form.prods.push((*i - base, *j - base, w.mul_base(g_pow(*k as usize)))),
        Coord::Sum(cs) => {
            for c in cs {
                add_to_form(c, w, base, form);
            }
        }
        Coord::Index | Coord::Public(_) => unreachable!("a table's bus block carries no virtual coordinate"),
    }
}

/// Whether `(col, point)` is already claimed: push and pull share their point, so a column read by both, or by two
/// blocks of one height, is sent and opened once.
fn known_claim(claims: &[ColumnClaim], col: usize, point: &[F128]) -> bool {
    claims.iter().any(|c| c.col == col && c.point == point)
}

/// A block's bytecode slots, in coordinate order.
fn public_slots(block: &Block) -> impl Iterator<Item = usize> + '_ {
    block.coords.iter().filter_map(|c| match c {
        Coord::Public(s) => Some(*s),
        _ => None,
    })
}

/// `Σ_z eq(point, z)·P_s(z)` for each slot `s` of `slots`, `P_s` column `s` of the stacked bytecode, zero past its
/// rows: [`crate::eq::eq_sums`] over the bytecode's columns, each row's tuple read once.
fn public_eq_sums(point: &[F128], public: BytecodeRows<'_>, slots: &[usize]) -> Vec<F128> {
    let crate::eq::SplitEq { lo, hi, .. } = crate::eq::SplitEq::new(point);
    let lo_bits = lo.len().trailing_zeros() as usize;
    let row = |h: usize| -> Vec<F128> {
        let z0 = h << lo_bits;
        let mut acc = vec![Acc8::ZERO; slots.len()];
        for v in 0..lo.len().div_ceil(8) {
            let i = 8 * v;
            let weights = crate::load_e(&lo, i, lo.len() - i);
            let tuples = public.eight(z0 + i);
            for (acc, &s) in acc.iter_mut().zip(slots) {
                *acc = *acc + weights.mul_base_unreduced(BytecodeRows::lanes(&tuples, s));
            }
        }
        acc.into_iter().map(|a| hi[h] * a.sum()).collect()
    };
    let add = |a: Vec<F128>, b: Vec<F128>| a.iter().zip(b).map(|(&a, b)| a + b).collect();
    let zero = || vec![F128::ZERO; slots.len()];
    if hi.len() * lo.len() < 8 * crate::SERIAL_BELOW {
        (0..hi.len()).map(row).fold(zero(), add)
    } else {
        parallel::map_reduce(hi.len(), zero, row, add)
    }
}

/// The program's share of a bytecode leaf, `S = Σ_x α_x·P(ζ_lo, x)` over the slots `x` of the stacked bytecode `P`
/// (§sec:e2e-bc), reduced to one evaluation of `P`. The stream: `S`, a sumcheck of [`BUS_BITS`] degree-two rounds
/// over `x`, the low bit bound first, ending at `r⃗`, then `P(ζ_lo, r⃗)`, whose product with `α̃(r⃗)` the verifier
/// checks against the last round.
fn prove_bytecode_share(push: &[Block], public: BytecodeRows<'_>, zeta: &[F128], alpha: &[F128], ps: &mut ProverState) {
    let block = (push.iter())
        .find(|block| public_slots(block).next().is_some())
        .expect("the push side seeds the bytecode");
    let zeta_lo = &zeta[..block.kappa];
    let slots: Vec<usize> = public_slots(block).collect();
    let mut evals = public_eq_sums(zeta_lo, public, &slots).into_iter();
    let slots: Vec<F128> = (0..1 << BUS_BITS)
        .map(|x| match block.coords.get(x) {
            Some(Coord::Public(_)) => evals.next().unwrap(),
            _ => F128::ZERO,
        })
        .collect();
    ps.add_scalar(alpha.iter().zip(&slots).map(|(&a, &p)| a * p).sum());
    let (_, slots, _) = product_sumcheck(ps, alpha.to_vec(), slots, 1, F128::ONE);
    ps.add_scalar(slots[0]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use primitives::test_rng::Rng;

    /// A coordinate's value at row `z`, from its definition.
    fn coord_value(c: &Coord, cols: &[&[F64]], public: &[&[F64]], z: usize) -> F64 {
        match c {
            Coord::Const(v) => *v,
            Coord::Col(i) => cols[*i][z],
            Coord::GCol(i, k) => g_pow(*k as usize) * cols[*i][z],
            Coord::Prod(i, j, k) => g_pow(*k as usize) * cols[*i][z] * cols[*j][z],
            Coord::Index => g_pow(z),
            Coord::Public(s) => public[*s][z],
            Coord::Sum(cs) => cs.iter().map(|c| coord_value(c, cols, public, z)).sum(),
        }
    }

    /// The leaves by their definition, every block at its offset.
    fn naive_leaves(tree: &Tree, cols: &[&[F64]], public: &[&[F64]]) -> Vec<F128> {
        let len = tree.blocks.iter().map(|blk| 1 << blk.kappa).sum::<usize>().max(1);
        let mut leaves = vec![F128::ONE; len];
        for (b, blk) in tree.blocks.iter().enumerate() {
            for z in 0..blk.rows {
                leaves[tree.layout.offsets[b] + z] = (blk.coords.iter().zip(tree.alpha))
                    .fold(tree.beta, |acc, (c, &wi)| {
                        acc + wi.mul_base(coord_value(c, cols, public, z))
                    });
            }
        }
        leaves
    }

    /// The builder's leaves are their definitions.
    #[test]
    fn built_leaves_match_the_definition() {
        let mut rng = Rng::new(0x9E37_79B9_7F4A_7C15);
        let columns: Vec<Vec<F64>> = (0..6)
            .map(|_| (0..1 << 12).map(|_| F64(rng.next_u64())).collect())
            .collect();
        let cols: Vec<&[F64]> = columns.iter().map(Vec::as_slice).collect();
        let bytecode: Vec<F64> = (0..1 << 11).map(|_| F64(rng.next_u64())).collect();
        let public = [bytecode.as_slice()];
        let slots = |pc: usize| std::array::from_fn(|s| if s == 0 { bytecode[pc].0 } else { 0 });
        let source = BytecodeRows { rows: bytecode.len(), slots: &slots };
        let block = |kappa: usize, rows: usize, coords: Vec<Coord>| Block {
            kappa,
            rows,
            coords,
            padding: Vec::new(),
            owner: None,
        };
        use Coord::*;
        let wide = |count: Coord| {
            vec![
                Const(F64(5)),
                Index,
                count,
                Prod(0, 2, 1),
                Sum(vec![Col(4), GCol(5, 3)]),
            ]
        };
        let narrow = |count: Coord| vec![Const(F64(7)), Col(3), count, Public(0)];
        let push = vec![
            block(12, 3001, wide(GCol(1, 1))),
            block(11, 1 << 11, narrow(Col(2))),
            block(2, 3, vec![Const(F64(1)), Col(4)]),
            block(0, 1, vec![Const(F64(2))]),
        ];
        let pull = vec![
            block(12, 3001, wide(Col(1))),
            block(11, 1 << 11, narrow(GCol(2, 1))),
            block(1, 2, vec![Const(F64(3)), Col(0)]),
        ];
        let count = vec![block(12, 3001, vec![Col(1)]), block(11, 1 << 11, vec![Col(2)])];
        let alpha = rng.ext_vec(1 << BUS_BITS);
        let beta = F128::new(27, 18);
        for (blocks, beta) in [(&push, beta), (&pull, beta), (&count, F128::ZERO)] {
            let tree = Tree {
                blocks,
                layout: layout(blocks),
                alpha: &alpha,
                beta,
            };
            let col_refs: Vec<&[F64]> = cols.to_vec();
            let leaves = TreeLeaves::new(&tree, &col_refs, source);
            let mut built = vec![F128::ONE; leaves.len.next_multiple_of(8)];
            leaves.fill(0, &mut built);
            built.truncate(leaves.len);
            assert_eq!(built, naive_leaves(&tree, &cols, &public));
        }
    }
}

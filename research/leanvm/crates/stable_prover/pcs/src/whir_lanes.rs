//! Level 0's fold rounds, on the weight's terms ([`crate::stack_open::Terms`]) and the lanes' projections onto them.
//!
//! The weight stays `W(l, x) = sum_t A(l, t) K_t(x)`, so a round's inner products are rows of `A` against rows of
//! projections `P(lane)(t) = sum_x lane(x) K_t(x)`: over the pairs `(F, G)`, lanes `2m` and `2m + 1`,
//!
//! ```text
//!     v_G = sum_m <A(2m), P(G)>,   v_F = sum_m <A(2m) + A(2m+1), P(F)>,   t_i = sum_m <A(2m+i), P(X F)>.
//! ```
//!
//! Round 1 projects the stack's lanes. The folded lanes `G + alpha F + beta X F` have the projections
//! `P(G) + alpha P(F) + beta P(X F)`, so every round projects only `X F` beyond that. A fold writes the folded lanes
//! out, for the next round's `X F`, and takes `A`'s rows at `alpha`. After the last fold one lane is left, and the
//! weight is lifted over it.
//!
//! The first [`READ_ROUNDS`] rounds' folds write nothing: round 1's lanes, `E` coefficients as many as the stack's `K`
//! words, would be the largest buffer of the opening, beside the stack that level 0's queries keep, and each later
//! round's half the one before. Round 2 reads round 1's lanes from the stack instead, each coefficient
//! `G(c) + alpha F(c) + beta (X F)(c)` from the few words it is made of, and each round after it reads its lanes the
//! same way from the lanes before them ([`Read`]), a run of coefficients at a time; the last such round's fold writes
//! the first lanes held, `2^-READ_ROUNDS` of the stack's size. The coefficients are the same, so the rounds are.
//!
//! The stack's absent lanes are zero, so they take no projection, but `A` keeps a row for every lane: a claim's
//! weight may reach past the committed lanes. A lane without a partner folds against zero.

use primitives::field::{F64, F128, F128x8, dot};
use primitives::multilinear::fold;

use crate::stack_open::{LOW_VARS, Live, Terms};
use crate::whir::{FoldChallenges, FoldRounds, FoldTable};
use crate::xmul::{x_at, x_coef};

const BLOCK: usize = 1 << LOW_VARS;

/// Row `l` of a table of rows of `n` values, empty past the table: a lane without data.
fn row<T>(v: &[T], n: usize, l: usize) -> &[T] {
    v.get(l * n..(l + 1) * n).unwrap_or_default()
}

/// Eight coefficients of a lane from `c`, zero past it.
fn coefs<T: Copy + Default>(lane: &[T], c: usize) -> [T; 8] {
    core::array::from_fn(|j| lane.get(c + j).copied().unwrap_or_default())
}

/// Coefficient `c` of the stack's lanes `(F, G)` folded once by `ch`: `G(c) + alpha F(c) + beta (X F)(c)`, zero past
/// the folded lane, as a fold writes a later round's lanes.
#[inline(always)]
fn folded_once(f: &[F64], g: &[F64], ch: &FoldChallenges, c: usize) -> F128 {
    let at = |v: &[F64], i: usize| v.get(i).copied().unwrap_or_default();
    (ch.alpha.mul_base_unreduced(at(f, c)) ^ ch.beta.mul_base_unreduced(x_at(f, c))).reduce() + F128::from(at(g, c))
}

/// Rounds whose folds write nothing, their lanes read from the stack by the rounds after them ([`Read`]).
const READ_ROUNDS: usize = 3;

/// Coefficients `c0..c0 + out.len()` of the stack's lanes `(F, G)` folded once by `ch` ([`folded_once`]).
fn once_run(f: &[F64], g: &[F64], ch: &FoldChallenges, c0: usize, out: &mut [F128]) {
    for (i, o) in out.iter_mut().enumerate() {
        *o = folded_once(f, g, ch, c0 + i);
    }
}

/// `(X h)(c0 + i)` into `out[i]`, from `h` on `c0 - 1..c0 + out.len()` in `run`, which starts at `c0 - 1` (at 0 for
/// `c0 = 0`), and the coefficients it reads past the run, at most one, from `h` itself.
fn x_run(run: &[F128], c0: usize, h: impl Fn(usize) -> F128, out: &mut [F128]) {
    let lo = c0.saturating_sub(1);
    let at = |i: usize| run.get(i.wrapping_sub(lo)).copied().unwrap_or_else(|| h(i));
    for (i, o) in out.iter_mut().enumerate() {
        *o = x_coef(at, c0 + i);
    }
}

/// The stack's lanes folded by `chs` in turn, read where they are wanted: lane `m` folded `d` times is lanes `2m` and
/// `2m + 1` folded `d - 1` times, folded by `chs[d - 1]`, down to the stack's lanes `m 2^d..(m + 1) 2^d`, the absent
/// ones zero.
struct Read<'a> {
    words: &'a [F64],
    len: usize,
    chs: &'a [FoldChallenges],
}

/// The longest run [`Read::run`] writes at the top: a block and the coefficient before it.
const RUN: usize = BLOCK + 1;

impl Read<'_> {
    /// Coefficient `c` of lane `m` folded `d >= 1` times, zero past the folded lane.
    fn coef(&self, d: usize, m: usize, c: usize) -> F128 {
        let ch = &self.chs[d - 1];
        if d == 1 {
            return folded_once(row(self.words, self.len, 2 * m), row(self.words, self.len, 2 * m + 1), ch, c);
        }
        let f = |i: usize| self.coef(d - 1, 2 * m, i);
        self.coef(d - 1, 2 * m + 1, c) + ch.alpha * f(c) + ch.beta * x_coef(f, c)
    }

    /// Coefficients `c0..c0 + out.len()` of lane `m` folded `d >= 1` times: each coefficient of the lanes below read
    /// once, in their own runs, which reach one coefficient further down per fold.
    fn run(&self, d: usize, m: usize, c0: usize, out: &mut [F128]) {
        assert!(out.len() + d <= RUN + READ_ROUNDS + 1, "a run of a block");
        let ch = &self.chs[d - 1];
        if d == 1 {
            return once_run(row(self.words, self.len, 2 * m), row(self.words, self.len, 2 * m + 1), ch, c0, out);
        }
        let lo = c0.saturating_sub(1);
        let (mut f, mut g) = ([F128::ZERO; RUN + READ_ROUNDS + 1], [F128::ZERO; RUN + READ_ROUNDS + 1]);
        let (f, g) = (&mut f[..c0 + out.len() - lo], &mut g[..out.len()]);
        self.run(d - 1, 2 * m, lo, f);
        self.run(d - 1, 2 * m + 1, c0, g);
        x_run(f, c0, |i| self.coef(d - 1, 2 * m, i), out);
        for (i, (o, g)) in out.iter_mut().zip(g).enumerate() {
            *o = *g + ch.alpha * f[c0 + i - lo] + ch.beta * *o;
        }
    }
}

/// The projections a round reads of lanes made from the stack where they are read, as [`Lanes::Folded`]'s are of
/// lanes held: each lane's own onto what its pair reads and its row of `p` lacks (`held`), written into `p`, and each
/// pair's `X F`, returned. `run(l, c0, out)` writes lane `l`'s coefficients from `c0`, at most `BLOCK + 1`, and
/// `coef(l, c)` is one coefficient.
fn project_read(
    terms: &Terms,
    held: &[Live],
    live: &[Live],
    p: &mut [F128],
    run: impl Fn(usize, usize, &mut [F128]) + Sync,
    coef: impl Fn(usize, usize) -> F128 + Sync,
) -> Vec<F128> {
    let nt = terms.n_terms();
    let lacking: Vec<Live> = held.iter().enumerate().map(|(l, held)| live[l / 2].without(held)).collect();
    if lacking.iter().any(|lacking| !lacking.is_empty()) {
        let rows = terms.project(lacking.len(), |l| &lacking[l], |l, h, [lo, hi]| {
            let mut f = [F128::ZERO; BLOCK];
            run(l, h * BLOCK, &mut f);
            for ((lo, hi), f) in lo.iter_mut().zip(hi).zip(f) {
                [lo.0, hi.0] = f.to_limbs();
            }
        });
        for ((p, limbs), lacking) in p.chunks_exact_mut(nt).zip(rows.chunks_exact(2 * nt)).zip(&lacking) {
            let (lo, hi) = limbs.split_at(nt);
            terms.terms_of(lacking).for_each(|t| p[t] = lo[t] + F128::Y * hi[t]);
        }
    }
    let rows = terms.project(live.len(), |m| &live[m], |m, h, [lo, hi]| {
        let (c0, mut f, mut xf) = (h * BLOCK, [F128::ZERO; BLOCK + 1], [F128::ZERO; BLOCK]);
        let f = &mut f[..c0 + BLOCK - c0.saturating_sub(1)];
        run(2 * m, c0.saturating_sub(1), f);
        x_run(f, c0, |c| coef(2 * m, c), &mut xf);
        for ((lo, hi), xf) in lo.iter_mut().zip(hi).zip(xf) {
            [lo.0, hi.0] = xf.to_limbs();
        }
    });
    rows.chunks_exact(2 * nt)
        .flat_map(|r| {
            let (lo, hi) = r.split_at(nt);
            lo.iter().zip(hi).map(|(&lo, &hi)| lo + F128::Y * hi)
        })
        .collect()
}

/// The lanes that carry data.
enum Lanes {
    /// Round 1's: the committed stack, lanes of `len` words end to end.
    Stack { words: Vec<F64>, len: usize },
    /// A round's after round 1's, to the [`READ_ROUNDS`]th's fold: the stack's lanes folded by `chs` in turn, read
    /// from the stack ([`Read`]), never written.
    Read {
        words: Vec<F64>,
        len: usize,
        chs: Vec<FoldChallenges>,
    },
    /// A later round's: lanes of `len` coefficients, `stride` apart, zeros between.
    Folded {
        coefs: Vec<F128>,
        len: usize,
        stride: usize,
    },
}

impl Lanes {
    fn count(&self) -> usize {
        match self {
            Lanes::Stack { words, len } => words.len() / len,
            Lanes::Read { words, len, chs } => (words.len() / len).div_ceil(1 << chs.len()),
            Lanes::Folded { coefs, stride, .. } => coefs.len() / stride,
        }
    }

    fn len(&self) -> usize {
        match self {
            Lanes::Stack { len, .. } | Lanes::Folded { len, .. } => *len,
            Lanes::Read { len, chs, .. } => chs.len() + len,
        }
    }

    /// The lanes `G + alpha F + beta X F`, one coefficient longer, written by the pool: a later round's, the first
    /// rounds' being read from the stack ([`Lanes::Read`]).
    fn fold(&self, ch: &FoldChallenges) -> Lanes {
        let (n_pairs, len) = (self.count().div_ceil(2), 1 + self.len());
        match self {
            Lanes::Stack { .. } => unreachable!("round 1's fold keeps the stack"),
            Lanes::Read { words, len: n, chs } => {
                // A block of a folded lane at a time: the stack's lanes folded once more, by `ch`.
                let chs = [&chs[..], &[*ch]].concat();
                let read = Read { words, len: *n, chs: &chs };
                let stride = len.next_multiple_of(BLOCK);
                let coefs = parallel::map_collect(n_pairs * stride / BLOCK, |k| {
                    let mut p = [F128::ZERO; BLOCK];
                    read.run(chs.len(), k * BLOCK / stride, k * BLOCK % stride, &mut p);
                    p
                })
                .into_flattened();
                Lanes::Folded { coefs, len, stride }
            }
            Lanes::Folded { coefs: v, stride: s, .. } => {
                // Eight coefficients at a time.
                let (alpha, beta) = (F128x8::splat(ch.alpha), F128x8::splat(ch.beta));
                let stride = len.next_multiple_of(8);
                let coefs = parallel::map_collect(n_pairs * stride / 8, |k| {
                    let (m, c) = (8 * k / stride, 8 * k % stride);
                    let (f, g) = (row(v, *s, 2 * m), row(v, *s, 2 * m + 1));
                    let xf = F128x8::from_array(&core::array::from_fn(|j| x_at(f, c + j)));
                    let f = F128x8::from_array(&coefs(f, c));
                    ((alpha.mul_unreduced(f) + beta.mul_unreduced(xf)).reduce() + F128x8::from_array(&coefs(g, c))).to_array()
                })
                .into_flattened();
                Lanes::Folded { coefs, len, stride }
            }
        }
    }
}

pub(crate) struct LaneRounds {
    terms: Terms,
    /// `A`: a row of `n_terms` for every lane of the round, absent ones included.
    a: Vec<F128>,
    lanes: Lanes,
    /// The projections of the lanes that carry data, a row per lane.
    p: Vec<F128>,
    /// The projections of `X F`, a row per pair, from a round's table to its fold.
    pxf: Vec<F128>,
    /// What each lane's row of `p` holds, after the first fold.
    held: Vec<Live>,
    /// What the round reads of each pair, which its fold leaves the folded lane holding.
    live: Vec<Live>,
    /// The committed stack once the first lanes held are written, for level 0's queries ([`crate::whir`]'s `Codeword::Encoded`).
    message: Vec<F64>,
}

impl LaneRounds {
    /// The rounds on `stack`, its lanes of `2^terms.lane_vars` words end to end, against the weight with terms
    /// `terms` and table `a`.
    pub(crate) fn new(stack: Vec<F64>, terms: Terms, a: Vec<F128>) -> Self {
        let len = 1 << terms.lane_vars;
        assert!(stack.len().is_multiple_of(len));
        assert!(a.len() >= stack.len() / len * terms.n_terms(), "a row of A per lane");
        Self {
            terms,
            a,
            lanes: Lanes::Stack { words: stack, len },
            p: Vec::new(),
            pxf: Vec::new(),
            held: Vec::new(),
            live: Vec::new(),
            message: Vec::new(),
        }
    }

    /// The one lane left, low coefficients then high, the weight lifted over its low coefficients, and the committed
    /// stack.
    pub(crate) fn finish(self) -> (Vec<F128>, Vec<F128>, Vec<F64>) {
        assert_eq!(
            (self.lanes.count(), self.a.len()),
            (1, self.terms.n_terms()),
            "every lane variable is folded"
        );
        let Lanes::Folded { mut coefs, len, .. } = self.lanes else {
            panic!("a fold before the end")
        };
        coefs.truncate(len);
        let w = tracing::info_span!("Lift").in_scope(|| self.terms.lift(&self.a));
        (coefs, w, self.message)
    }
}

impl FoldRounds for LaneRounds {
    fn table(&mut self) -> FoldTable {
        let (nt, n_pairs) = (self.terms.n_terms(), self.lanes.count().div_ceil(2));
        let span = tracing::info_span!("Project", pairs = n_pairs).entered();
        // A pair's lanes are read against their two rows of `A` alone.
        let (terms, a) = (&self.terms, &self.a);
        let live: Vec<Live> = (0..n_pairs).map(|m| terms.live(&[row(a, nt, 2 * m), row(a, nt, 2 * m + 1)])).collect();
        match &self.lanes {
            Lanes::Stack { words, len } => {
                // Each pair's `F`, `G` and `X F`, in one pass over the pair.
                let rows = terms.project(n_pairs, |m| &live[m], |m, h, [f_out, g_out, xf_out]| {
                    let (f, g) = (row(words, *len, 2 * m), row(words, *len, 2 * m + 1));
                    f_out.copy_from_slice(&f[h * BLOCK..][..BLOCK]);
                    match g.get(h * BLOCK..(h + 1) * BLOCK) {
                        Some(g) => g_out.copy_from_slice(g),
                        None => g_out.fill(F64::ZERO),
                    }
                    for (i, o) in xf_out.iter_mut().enumerate() {
                        *o = x_at(f, h * BLOCK + i);
                    }
                });
                self.p = rows.chunks_exact(3 * nt).flat_map(|r| &r[..2 * nt]).copied().collect();
                self.pxf = rows.chunks_exact(3 * nt).flat_map(|r| &r[2 * nt..]).copied().collect();
            }
            Lanes::Read { words, len, chs } => {
                // As the `Folded` arm below, each coefficient made from the stack where it is read.
                let (read, d) = (Read { words, len: *len, chs }, chs.len());
                self.pxf = project_read(
                    terms,
                    &self.held,
                    &live,
                    &mut self.p,
                    |l, c0, out| read.run(d, l, c0, out),
                    |l, c| read.coef(d, l, c),
                );
            }
            Lanes::Folded { coefs, stride, .. } => {
                // A lane's own projections onto what its pair reads and its row lacks: the terms that weigh the
                // lane beside it and not the lanes it was folded from. As its two limbs, each a `K` sequence.
                let lacking: Vec<Live> = self.held.iter().enumerate().map(|(l, held)| live[l / 2].without(held)).collect();
                if lacking.iter().any(|lacking| !lacking.is_empty()) {
                    let rows = terms.project(lacking.len(), |l| &lacking[l], |l, h, [lo, hi]| {
                        let f = &row(coefs, *stride, l)[h * BLOCK..][..BLOCK];
                        for ((lo, hi), f) in lo.iter_mut().zip(hi).zip(f) {
                            [lo.0, hi.0] = f.to_limbs();
                        }
                    });
                    for ((p, limbs), lacking) in self.p.chunks_exact_mut(nt).zip(rows.chunks_exact(2 * nt)).zip(&lacking) {
                        let (lo, hi) = limbs.split_at(nt);
                        terms.terms_of(lacking).for_each(|t| p[t] = lo[t] + F128::Y * hi[t]);
                    }
                }
                // `X F` as its two limbs.
                let rows = terms.project(n_pairs, |m| &live[m], |m, h, [lo, hi]| {
                    let f = row(coefs, *stride, 2 * m);
                    for (i, (lo, hi)) in lo.iter_mut().zip(hi).enumerate() {
                        [lo.0, hi.0] = x_at(f, h * BLOCK + i).to_limbs();
                    }
                });
                self.pxf = rows
                    .chunks_exact(2 * nt)
                    .flat_map(|r| {
                        let (lo, hi) = r.split_at(nt);
                        lo.iter().zip(hi).map(|(&lo, &hi)| lo + F128::Y * hi)
                    })
                    .collect();
            }
        }
        drop(span);
        self.live = live;

        let mut table = [F128::ZERO; 4];
        for m in 0..n_pairs {
            let (f, g, xf) = (
                row(&self.p, nt, 2 * m),
                row(&self.p, nt, 2 * m + 1),
                row(&self.pxf, nt, m),
            );
            let (a0, a1) = (row(&self.a, nt, 2 * m), row(&self.a, nt, 2 * m + 1));
            for (s, v) in table
                .iter_mut()
                .zip([dot(a0, g), dot(a0, f) + dot(a1, f), dot(a0, xf), dot(a1, xf)])
            {
                *s += v;
            }
        }
        table
    }

    fn fold(&mut self, ch: &FoldChallenges) {
        let (nt, n_pairs) = (self.terms.n_terms(), self.lanes.count().div_ceil(2));
        let FoldChallenges { alpha, beta } = *ch;
        let p = &self.p;
        self.a = fold(&self.a, nt, alpha);
        self.p = (0..n_pairs * nt)
            .map(|i| {
                let (m, t) = (i / nt, i % nt);
                let at = |l: usize| p.get(l * nt + t).copied().unwrap_or(F128::ZERO);
                at(2 * m + 1) + alpha * at(2 * m) + beta * self.pxf[i]
            })
            .collect();
        // The first rounds keep the stack and their challenges; the last of them writes the first folded lanes and
        // gives the stack back.
        self.lanes = match std::mem::replace(&mut self.lanes, Lanes::Stack { words: Vec::new(), len: 1 }) {
            Lanes::Stack { words, len } => Lanes::Read { words, len, chs: vec![*ch] },
            Lanes::Read { words, len, mut chs } if chs.len() < READ_ROUNDS => {
                chs.push(*ch);
                Lanes::Read { words, len, chs }
            }
            lanes => {
                let folded = tracing::info_span!("Lanes").in_scope(|| lanes.fold(ch));
                if let Lanes::Read { words, .. } = lanes {
                    self.message = words;
                }
                folded
            }
        };
        self.held = std::mem::take(&mut self.live);
    }
}

/-
  LeanVM.Guest.Batch.Node

  A node's batching as the statement states it (`NodeRelation`: the program `nodeBatchingProgram` run on the stream
  of the children's claims and the hints) is the guest program's transcript `Node.batch`.
-/

module

public import LeanVM.Guest.Batch.Prog
public import LeanVM.Protocol.Verifier.DeferredShape
public import LeanVM.Protocol.WithHash
public import LeanVM.Guest.WithHashBridge
public import LeanVM.Guest.WithHash
public import LeanVM.Guest.AcceptableChild

/-!
# A node's batching

`batchRun_batchOf_iff`: for a deferred claim `d` of the bytecode's shape and hints of the matrix
batch's `2 BLAKE3_R1CS_LOG_SIZE` rounds, the batching program `nodeBatchingProgram (· = d)` accepts
the stream of the children's claims and the hints exactly where `Node.batch` defers `d`. The
program reads the bytecode sumcheck's `log₂ |bytecode|` rounds, then (research build) the matrix
batch's nonce and `2 BLAKE3_R1CS_LOG_SIZE` rounds and three final values; an accepting run consumes
the whole stream (`accepts_out`), which fixes the two sumchecks' rounds together, so with the matrix
rounds the hints have `log₂ |bytecode|` bytecode rounds (`rounds_length_of_accepts`), and `batch`
defers a claim at a point of as many coordinates as the hints have rounds. An accepting run defers
claims of the bytecode's and the matrices' shapes, whatever the hints (`shape_of_batchRun`,
`matrixShape_of_batchRun`).
-/

namespace LeanVM.Guest.Batch

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol LeanVM.Protocol.KeccakHash
open LeanVM.Protocol.Compile LeanVM.Protocol.Verifier LeanVM.Node

@[expose] public section

theorem rsRun_length : ∀ (rounds : List (E × E)) (claim : E) (sp : Sponge),
    (rsRun rounds claim sp).1.1.length = rounds.length
  | [], _, _ => rfl
  | _ :: rest, _, _ => by simp [rsRun, rsRun_length rest]

/-- **The rounds read their messages**: a run of `k` rounds, then a continuation, on a stream
reads `2k` scalars and runs the continuation on the rest. -/
theorem runD_roundsProg_bind {β : Type} (f : List E × E → VerifierProgram β) :
    ∀ (k : ℕ) (claim : E) (sp : Sponge) (zs : List E) (os : List (List Opening))
      (roots : List (Digest × ℕ × ℕ)) {r : β × VerifierProgramState},
      runD ((sumcheckRoundsProgram claim k).bind f) ⟨sp, zs, os, roots⟩ = some r →
        2 * k ≤ zs.length ∧ ∃ x sp', runD (f x) ⟨sp', zs.drop (2 * k), os, roots⟩ = some r
  | 0, claim, sp, zs, os, roots, r, h => ⟨by omega, _, _, h⟩
  | k + 1, claim, sp, zs, os, roots, r, h => by
    obtain ⟨st, pe, _ | c⟩ := sp
    swap
    · exfalso
      revert h
      rcases zs with _ | ⟨_, _⟩ <;> simp [sumcheckRoundsProgram_succ, VerifierProgram.readScalar, VerifierProgram.bind_eq, VerifierProgram.bind, runD, Compile.runWithHash]
    rcases zs with _ | ⟨g1, _ | ⟨gInf, zs⟩⟩
    · exact absurd h (by simp [sumcheckRoundsProgram_succ, VerifierProgram.readScalar, VerifierProgram.bind_eq, VerifierProgram.bind, runD, Compile.runWithHash])
    · exact absurd h (by simp [sumcheckRoundsProgram_succ, VerifierProgram.readScalar, VerifierProgram.bind_eq, VerifierProgram.bind, runD, Compile.runWithHash])
    · simp only [sumcheckRoundsProgram_succ, VerifierProgram.readScalar, VerifierProgram.sampleChallenge, VerifierProgram.bind_eq, VerifierProgram.pure_eq, VerifierProgram.bind_assoc,
        VerifierProgram.ret_bind] at h
      have h' : runD ((sumcheckRoundsProgram (sumcheckRoundPolynomial claim (g1, gInf)
          (sq (obs (obs ⟨st, pe, none⟩ g1) gInf)).1) k).bind
            fun a ↦ f ((sq (obs (obs ⟨st, pe, none⟩ g1) gInf)).1 :: a.1, a.2))
          ⟨(sq (obs (obs ⟨st, pe, none⟩ g1) gInf)).2, zs, os, roots⟩ = some r := by
        rw [runD_read_cons _ rfl, runD_read_cons _ ((obs_ground _ _).trans rfl), runD_sample] at h
        exact h
      obtain ⟨hlen, x, sp', hx⟩ := runD_roundsProg_bind _ k _ _ zs os roots h'
      have e : (g1 :: gInf :: zs).drop (2 * (k + 1)) = zs.drop (2 * k) := by
        rw [show 2 * (k + 1) = 2 * k + 2 by ring]
        rfl
      rw [e]
      exact ⟨by simp; omega, _, sp', hx⟩

/-- The stream of the batching, its parts. -/
theorem batchStream_eq (cs : List ChildClaims) (h : BatchingHints) :
    batchingStream cs h = cellsBeforeChallenge cs ++
      (h.lambdaGrindNonce :: (h.sumcheckMessages.flatMap (fun g ↦ [g.1, g.2]) ++
        (h.matrixGrindNonce :: (h.matrixMessages.flatMap (fun g ↦ [g.1, g.2]) ++
          ([h.finalBytecodeValue] ++ ([h.finalMatrixValues.1] ++ ([h.finalMatrixValues.2] ++
            ([] : List E)))))))) := by
  simp only [batchingStream, lambdaGrindNonceCells_eq, matrixGrindNonceCells_eq,
    sumcheckRoundCells_eq, List.append_assoc, List.cons_append, List.nil_append, List.append_nil]

theorem length_rounds_flat (rounds : List (E × E)) :
    (rounds.flatMap fun g ↦ [g.1, g.2]).length = 2 * rounds.length := by
  induction rounds with
  | nil => rfl
  | cons g rest ih => simp [ih]; ring

/-- The run of the batching from its seed, with the count's and the children's cells read. -/
theorem runD_batchOf (check : DeferredClaim → Prop) {bytecode : List K} {cs : List ChildClaims}
    (rest : List E) :
    runD (nodeBatchingProgram check bytecode cs)
        ⟨⟨batchSeed, [], none⟩, cellsBeforeChallenge cs ++ rest, [], []⟩ =
      runD (batchingAfterChildren check bytecode cs) ⟨batchSponge cs, rest, [], []⟩ := by
  rw [nodeBatchingProgram, runD_bind_of_runsTo (runsTo_readN' rfl (cellsBeforeChallenge cs) rfl),
    ← List.nil_append rest, runD_bind_of_runsTo (runsTo_require rfl _)]
  rfl

/-- The tail of the batching: the final value read, the check, acceptance. -/
theorem runD_tail_accepts {c : E → Prop} {dc : DecidablePred c} {sp : Sponge} {zs : List E}
    {s : VerifierProgramState} (h : runD (VerifierProgram.readScalar >>= fun bv ↦
        @VerifierProgram.require (c bv) (dc bv) >>= fun _ ↦
      (pure true : VerifierProgram Bool)) ⟨sp, zs, [], []⟩ = some (true, s)) (hs : s.stream = []) :
    zs.length = 1 := by
  obtain ⟨st, pe, _ | g⟩ := sp
  swap
  · exfalso
    revert h
    rcases zs with _ | ⟨_, _⟩ <;> simp [VerifierProgram.readScalar, VerifierProgram.bind_eq, VerifierProgram.bind, runD, Compile.runWithHash]
  rcases zs with _ | ⟨v, ws⟩
  · exact absurd h (by simp [VerifierProgram.readScalar, VerifierProgram.bind_eq, VerifierProgram.bind, runD, Compile.runWithHash])
  · have e := runD_bind_of_runsTo (f := fun bv ↦ @VerifierProgram.require (c bv) (dc bv) >>= fun _ ↦
      (pure true : VerifierProgram Bool)) (runsTo_readE (sp := ⟨st, pe, none⟩) rfl v) ws [] []
    simp only [List.singleton_append] at e
    rw [e, @runD_require_true (c v) (dc v)] at h
    split_ifs at h with hc
    · simp only [Option.some.injEq, Prod.mk.injEq] at h
      have hw : ws = [] := by rw [← h.2] at hs; exact hs
      rw [hw]
      rfl

/-- **A read that runs reads the stream's first scalar.** -/
theorem runD_read_some {β : Type} {f : E → VerifierProgram β} {sp : Sponge} {zs : List E}
    {r : β × VerifierProgramState}
    (h : runD (VerifierProgram.readScalar >>= f) ⟨sp, zs, [], []⟩ = some r) :
    ∃ v ws sp', zs = v :: ws ∧ runD (f v) ⟨sp', ws, [], []⟩ = some r := by
  obtain ⟨st, pe, _ | g⟩ := sp
  swap
  · exfalso
    revert h
    rcases zs with _ | ⟨_, _⟩ <;> simp [VerifierProgram.readScalar, VerifierProgram.bind_eq, VerifierProgram.bind, runD, Compile.runWithHash]
  rcases zs with _ | ⟨v, ws⟩
  · exact absurd h (by simp [VerifierProgram.readScalar, VerifierProgram.bind_eq, VerifierProgram.bind, runD, Compile.runWithHash])
  · have e := runD_bind_of_runsTo (f := f) (runsTo_readE (sp := ⟨st, pe, none⟩) rfl v) ws [] []
    simp only [List.singleton_append] at e
    rw [e] at h
    exact ⟨v, ws, _, rfl, h⟩

/-- **A proof of work that runs reads a nonce.** -/
theorem runD_grind_nil {β : Type} {bits : ℕ} (hb : bits ≠ 0) (f : Unit → VerifierProgram β)
    {sp : Sponge} (hg : sp.ground = none) {r : β × VerifierProgramState} :
    runD (VerifierProgram.grindProofOfWork bits >>= f) ⟨sp, [], [], []⟩ ≠ some r := by
  obtain ⟨st, pe, g⟩ := sp
  cases hg
  unfold VerifierProgram.grindProofOfWork
  simp only [hb, ↓reduceIte]
  rw [show (VerifierProgram.grind bits (VerifierProgram.ret ()) >>= f) = .grind bits (f ()) from rfl]
  simp [runD, Compile.runWithHash]

/-- **The rounds read their messages, with their challenges**: a run of `k` rounds, then a
continuation, from a sponge with no challenge waiting, reads `2k` scalars and runs the continuation
on the rest, on `k` challenges, with no challenge waiting. -/
theorem runD_roundsProg_bind' {β : Type} (f : List E × E → VerifierProgram β) :
    ∀ (k : ℕ) (claim : E) (sp : Sponge) (zs : List E) (os : List (List Opening))
      (roots : List (Digest × ℕ × ℕ)) {r : β × VerifierProgramState}, sp.ground = none →
      runD ((sumcheckRoundsProgram claim k).bind f) ⟨sp, zs, os, roots⟩ = some r →
        2 * k ≤ zs.length ∧ ∃ x sp', x.1.length = k ∧ sp'.ground = none ∧
          runD (f x) ⟨sp', zs.drop (2 * k), os, roots⟩ = some r
  | 0, claim, sp, zs, os, roots, r, hg, h => by
    refine ⟨by omega, _, _, ?_, hg, h⟩
    rfl
  | k + 1, claim, sp, zs, os, roots, r, hg, h => by
    obtain ⟨st, pe, g⟩ := sp
    cases hg
    rcases zs with _ | ⟨g1, _ | ⟨gInf, zs⟩⟩
    · exact absurd h (by simp [sumcheckRoundsProgram_succ, VerifierProgram.readScalar, VerifierProgram.bind_eq, VerifierProgram.bind, runD, Compile.runWithHash])
    · exact absurd h (by simp [sumcheckRoundsProgram_succ, VerifierProgram.readScalar, VerifierProgram.bind_eq, VerifierProgram.bind, runD, Compile.runWithHash])
    · simp only [sumcheckRoundsProgram_succ, VerifierProgram.readScalar, VerifierProgram.sampleChallenge, VerifierProgram.bind_eq, VerifierProgram.pure_eq, VerifierProgram.bind_assoc,
        VerifierProgram.ret_bind] at h
      have h' : runD ((sumcheckRoundsProgram (sumcheckRoundPolynomial claim (g1, gInf)
          (sq (obs (obs ⟨st, pe, none⟩ g1) gInf)).1) k).bind
            fun a ↦ f ((sq (obs (obs ⟨st, pe, none⟩ g1) gInf)).1 :: a.1, a.2))
          ⟨(sq (obs (obs ⟨st, pe, none⟩ g1) gInf)).2, zs, os, roots⟩ = some r := by
        rw [runD_read_cons _ rfl, runD_read_cons _ ((obs_ground _ _).trans rfl), runD_sample] at h
        exact h
      obtain ⟨hlen, x, sp', hxl, hg', hx⟩ := runD_roundsProg_bind' _ k _ _ zs os roots (sq_ground _) h'
      have e : (g1 :: gInf :: zs).drop (2 * (k + 1)) = zs.drop (2 * k) := by
        rw [show 2 * (k + 1) = 2 * k + 2 by ring]
        rfl
      rw [e]
      exact ⟨by simp; omega, _, sp', by simp [hxl], hg', hx⟩

/-- **What an accepting batching after the children reads and defers**: `1 + 2 log₂ |bytecode| + 1
+ 2 · 2 BLAKE3_R1CS_LOG_SIZE + 3` scalars, and a deferred claim meeting the check, at the sumchecks'
challenges, `log₂ |bytecode|` and `2 BLAKE3_R1CS_LOG_SIZE` of them. -/
theorem accepts_after {check : DeferredClaim → Prop} {bytecode : List K} {cs : List ChildClaims}
    {rest : List E} {s : VerifierProgramState}
    (h : runD (batchingAfterChildren check bytecode cs) ⟨batchSponge cs, rest, [], []⟩ =
      some (true, s)) (hs : s.stream = []) :
    rest.length = 2 * Nat.log2 bytecode.length + 2 * (2 * blake3R1csLogSize) + 5 ∧
      ∃ d : DeferredClaim, check d ∧ d.bytecodePoint.length = Nat.log2 bytecode.length ∧
        d.matrix.point.length = 2 * blake3R1csLogSize := by
  rw [batchingAfterChildren] at h
  rcases rest with _ | ⟨n, rest⟩
  · exact absurd h (runD_grind_nil (by decide) _ (batchSponge_ground cs))
  rw [runD_grind_bind (by decide) _ (batchSponge_ground cs)] at h
  split_ifs at h with hp
  rw [← List.nil_append rest, runD_bind_of_runsTo (runsTo_sampleE _)] at h
  obtain ⟨hle, x, sp', hxl, hg', hx⟩ := runD_roundsProg_bind' _ _ _ _ _ _ _ (sq_ground _) h
  generalize hz : rest.drop (2 * Nat.log2 bytecode.length) = z at hx
  rcases z with _ | ⟨m, z⟩
  · exact absurd hx (runD_grind_nil (by decide) _ hg')
  rw [runD_grind_bind (by decide) _ hg'] at hx
  split_ifs at hx with hq
  rw [← List.nil_append z, runD_bind_of_runsTo (runsTo_sampleE _)] at hx
  obtain ⟨hle2, y, sp2, hyl, -, hy⟩ := runD_roundsProg_bind' _ _ _ _ _ _ _ (sq_ground _) hx
  obtain ⟨a, w1, _, e1, h1⟩ := runD_read_some hy
  obtain ⟨b, w2, _, e2, h2⟩ := runD_read_some h1
  obtain ⟨c, w3, _, e3, h3⟩ := runD_read_some h2
  dsimp only at h3
  rw [runD_require_true] at h3
  split_ifs at h3 with hc
  simp only [Option.some.injEq, Prod.mk.injEq] at h3
  have hw3 : w3 = [] := by rw [← h3.2] at hs; exact hs
  refine ⟨?_, ⟨⟨x.1, a⟩, ⟨y.1, b, c⟩⟩, hc.2.2, hxl, hyl⟩
  have l1 := congrArg List.length hz
  have l2 := congrArg List.length e1
  rw [e2, e3, hw3] at l2
  simp only [List.length_drop, List.length_cons, List.length_nil] at l1 l2 hle hle2 ⊢
  omega

/-- **What an accepting batching reads and defers**: its stream past the children's cells has
`1 + 2 log₂ |bytecode| + 1 + 2 · 2 BLAKE3_R1CS_LOG_SIZE + 3` scalars, and its deferred claim meets
the check, at `log₂ |bytecode|` and `2 BLAKE3_R1CS_LOG_SIZE` challenges. -/
theorem accepts_out {check : DeferredClaim → Prop} {bytecode : List K} {cs : List ChildClaims}
    {h : BatchingHints}
    (hacc : Id.run (runBatchingWithHash (m := Id) keccak256 keccakF1600
      (nodeBatchingProgram check bytecode cs) ⟨batchingStream cs h, []⟩) = true) :
    h.sumcheckMessages.length + h.matrixMessages.length =
        Nat.log2 bytecode.length + 2 * blake3R1csLogSize ∧
      ∃ d : DeferredClaim, check d ∧ d.bytecodePoint.length = Nat.log2 bytecode.length ∧
        d.matrix.point.length = 2 * blake3R1csLogSize := by
  change (match runD (nodeBatchingProgram check bytecode cs)
      ⟨⟨batchSeed, [], none⟩, batchingStream cs h, [], []⟩ with
    | some (true, s) => s.stream.isEmpty && s.openings.isEmpty
    | _ => false) = true at hacc
  rw [batchStream_eq, runD_batchOf check] at hacc
  generalize hR : runD (batchingAfterChildren check bytecode cs) _ = R at hacc
  rcases R with _ | ⟨_ | _, s⟩
  · simp at hacc
  · simp at hacc
  · simp only [Bool.and_eq_true, List.isEmpty_iff] at hacc
    obtain ⟨hl, hd⟩ := accepts_after hR hacc.1
    refine ⟨?_, hd⟩
    simp only [List.length_cons, List.length_append, length_rounds_flat, List.length_nil] at hl
    omega

/-- **An accepting run reads the hints' rounds as the program's**: with the matrix batch's
`2 BLAKE3_R1CS_LOG_SIZE` rounds, the hints have `log₂ |bytecode|` bytecode rounds (the stream fixes
only the two sumchecks' rounds together). -/
theorem rounds_length_of_accepts {check : DeferredClaim → Prop} {bytecode : List K}
    {cs : List ChildClaims} {h : BatchingHints}
    (hacc : Id.run (runBatchingWithHash (m := Id) keccak256 keccakF1600 (nodeBatchingProgram check bytecode cs)
      ⟨batchingStream cs h, []⟩) = true)
    (hrm : h.matrixMessages.length = 2 * blake3R1csLogSize) :
    h.sumcheckMessages.length = Nat.log2 bytecode.length := by
  have := (accepts_out hacc).1
  omega

/-- **With the program's rounds, a node's batching is `Node.batch`**: for hints of
`log₂ |bytecode|` bytecode rounds and `2 BLAKE3_R1CS_LOG_SIZE` matrix rounds, the program accepts
the stream exactly where `batch` defers `d`. -/
theorem batchRun_iff_of_rounds {bytecode : List K} {cs : List ChildClaims} {h : BatchingHints}
    {d : DeferredClaim}
    (hr : h.sumcheckMessages.length = Nat.log2 bytecode.length)
    (hrm : h.matrixMessages.length = 2 * blake3R1csLogSize) :
    Id.run (runBatchingWithHash (m := Id) keccak256 keccakF1600 (nodeBatchingProgram (· = d) bytecode cs)
      ⟨batchingStream cs h, []⟩) = true ↔ batch cs h = some d := by
  change (match runD (nodeBatchingProgram (· = d) bytecode cs)
      ⟨⟨batchSeed, [], none⟩, batchingStream cs h, [], []⟩ with
    | some (true, s) => s.stream.isEmpty && s.openings.isEmpty
    | _ => false) = true ↔ _
  rw [batchStream_eq, runD_batchOf _, batchingAfterChildren,
    runD_grind_bind (by decide) _ (batchSponge_ground cs), batch_eq']
  rw [show powStep keccakF1600 (batchSponge cs) h.lambdaGrindNonce = powB cs h from rfl]
  by_cases hp : powOk batchLambdaGrindBits (powB cs h).1
  · simp only [hp, ↓reduceIte]
    rw [← List.nil_append (List.flatMap _ _ ++ _),
      runD_bind_of_runsTo (runsTo_sampleE _),
      runD_bind_of_runsTo (runsTo_roundsProg h.sumcheckMessages _ (sq_ground _) hr),
      runD_grind_bind (by decide) _ (rsRun_ground _ _ (sq_ground _))]
    simp only [lambdasB, claimB, spB, sqL]
    unfold matTail
    by_cases hq : powOk matrixLambdaGrindBits (powStep keccakF1600 (rsRun h.sumcheckMessages
      (batchedClaim cs (lambdaPowers (sq (powB cs h).2).1 cs.length)) (sq (powB cs h).2).2).2
        h.matrixGrindNonce).1
    · simp only [hq, ↓reduceIte]
      rw [← List.nil_append (List.flatMap _ _ ++ _),
        runD_bind_of_runsTo (runsTo_sampleE _),
        runD_bind_of_runsTo (runsTo_roundsProg h.matrixMessages _ (sq_ground _) hrm),
        runD_bind_of_runsTo (runsTo_readE (rsRun_ground _ _ (sq_ground _)) _),
        runD_bind_of_runsTo (runsTo_readE ((obs_ground _ _).trans (rsRun_ground _ _ (sq_ground _))) _),
        runD_bind_of_runsTo (runsTo_readE ((obs_ground _ _).trans ((obs_ground _ _).trans
          (rsRun_ground _ _ (sq_ground _)))) _),
        runD_require_true]
      split_ifs <;> simp_all
    · simp only [hq, Bool.false_eq_true, ↓reduceIte, ite_self, reduceCtorEq]
  · simp only [hp, Bool.false_eq_true, ↓reduceIte, reduceCtorEq]

/-- `batch` defers a claim at a point of as many coordinates as the hints have rounds. -/
theorem batch_point_length {cs : List ChildClaims} {h : BatchingHints} {d : DeferredClaim}
    (hb : batch cs h = some d) : d.bytecodePoint.length = h.sumcheckMessages.length := by
  have e := hb
  rw [batch_eq'] at e
  split_ifs at e
  have := congrArg (fun c : DeferredBytecodeClaim ↦ c.bytecodePoint.length) (matTail_toBytecodeClaim e)
  simp only [rsRun_length] at this
  exact this

/-- `batch` defers a matrix claim at a point of as many coordinates as the hints have matrix
rounds. -/
theorem batch_matrix_point_length {cs : List ChildClaims} {h : BatchingHints} {d : DeferredClaim}
    (hb : batch cs h = some d) : d.matrix.point.length = h.matrixMessages.length := by
  have e := hb
  rw [batch_eq'] at e
  split_ifs at e
  unfold matTail at e
  simp only at e
  split at e
  · split at e
    · cases e
      exact rsRun_length _ _ _
    · cases e
  · cases e

/-- **An accepting batching defers a claim of the bytecode's shape**: the sumcheck's
`log₂ |bytecode|` challenges. -/
theorem shape_of_batchRun {bytecode : List K} {cs : List ChildClaims} {h : BatchingHints}
    {d : DeferredClaim}
    (hacc : Id.run (runBatchingWithHash (m := Id) keccak256 keccakF1600
      (nodeBatchingProgram (· = d) bytecode cs) ⟨batchingStream cs h, []⟩) = true) :
    DeferredBytecodeClaim.HasBytecodeShape bytecode d.toBytecodeClaim := by
  obtain ⟨-, d', rfl, hd, -⟩ := accepts_out hacc
  exact hd

/-- **An accepting batching defers a matrix claim at the matrix sumcheck's
`2 BLAKE3_R1CS_LOG_SIZE` challenges.** -/
theorem matrixShape_of_batchRun {bytecode : List K} {cs : List ChildClaims} {h : BatchingHints}
    {d : DeferredClaim}
    (hacc : Id.run (runBatchingWithHash (m := Id) keccak256 keccakF1600
      (nodeBatchingProgram (· = d) bytecode cs) ⟨batchingStream cs h, []⟩) = true) :
    d.matrix.point.length = 2 * blake3R1csLogSize := by
  obtain ⟨-, d', rfl, -, hd⟩ := accepts_out hacc
  exact hd

/-- **A node's batching is `Node.batch`**: for a deferred claim of the bytecode's shape and hints
of the matrix batch's `2 BLAKE3_R1CS_LOG_SIZE` rounds, the program accepts the stream exactly where
`batch` defers that claim. -/
theorem batchRun_batchOf_iff {bytecode : List K} {cs : List ChildClaims} {h : BatchingHints}
    {d : DeferredClaim} (hd : DeferredBytecodeClaim.HasBytecodeShape bytecode d.toBytecodeClaim)
    (hrm : h.matrixMessages.length = 2 * blake3R1csLogSize) :
    Id.run (runBatchingWithHash (m := Id) keccak256 keccakF1600 (nodeBatchingProgram (· = d) bytecode cs)
      ⟨batchingStream cs h, []⟩) = true ↔ batch cs h = some d := by
  constructor
  · intro hacc
    exact (batchRun_iff_of_rounds (rounds_length_of_accepts hacc hrm) hrm).mp hacc
  · intro hb
    have hr : h.sumcheckMessages.length = Nat.log2 bytecode.length := by
      rw [← batch_point_length hb]
      exact hd
    exact (batchRun_iff_of_rounds hr hrm).mpr hb

/-! ## `NodeRelation` with the guest program's transcript -/

/-- What a node batches of its children under `seed` (`DeferredClaimBatched`'s children): each
child's public input, its proof's claims (the bytecode's and the Flock claim with the advised matrix
part) and its statement's deferred claims. -/
noncomputable def _root_.LeanVM.Node.batchChildren (bytecode : List K) (seed : Digest)
    (w : NodeWitness) : List ChildClaims :=
  w.children.map fun c ↦
    ⟨statementDigest seed c.statement, c.freshClaim,
      FreshFlockClaim.ofFlockClaims
        ((deferredFlockClaims bytecode seed (statementDigest seed c.statement)
          c.freshClaim c.proof).getD default) c.flockMatrix,
      c.statement.deferredClaim, c.statement.matrixClaim⟩

/-- `NodeRelation` with the batching as the guest program's transcript (`Node.batch`), the hints
holding the matrix batch's `2 BLAKE3_R1CS_LOG_SIZE` rounds, as the guest program reads them. -/
def _root_.LeanVM.Node.NodeRelB (bytecode : List K) (seed : Digest) (s : NodeStatement)
    (w : NodeWitness) : Prop :=
  s.deferredClaim.HasBytecodeShape bytecode ∧
  (∀ c ∈ w.children, c.statement.deferredClaim.HasBytecodeShape bytecode ∧
    verifyDeferred bytecode seed (statementDigest seed c.statement) c.freshClaim c.proof = true) ∧
  SignatureClaimsHeld s w ∧
  (match w.daMatrix with
    | some (c, m) => s.claims.daDigest = daClaimDigest c ∧ m.Opens c.daRoot c.membershipChallenge
    | none => s.claims.daDigest = zeroDigest ∨ ∃ c ∈ w.children, c.statement.claims.daDigest = s.claims.daDigest) ∧
  if w.children = [] then
    s.deferredClaim.HasZeroPoint bytecode ∧
      s.matrixClaim.point = List.replicate (2 * blake3R1csLogSize) 0
  else w.batchingHints.matrixMessages.length = 2 * blake3R1csLogSize ∧
    batch (batchChildren bytecode seed w) w.batchingHints = some ⟨s.deferredClaim, s.matrixClaim⟩

/-- **The batched deferred claim has the bytecode's shape**: the zero point's, or the batching
sumcheck's challenges. -/
theorem _root_.LeanVM.Node.DeferredClaimBatched.hasBytecodeShape {bytecode : List K}
    {seed : Digest} {s : NodeStatement} {w : NodeWitness}
    (hb : DeferredClaimBatched bytecode seed s w) : s.deferredClaim.HasBytecodeShape bytecode := by
  unfold DeferredClaimBatched at hb
  split at hb
  · unfold DeferredBytecodeClaim.HasZeroPoint at hb
    rw [DeferredBytecodeClaim.HasBytecodeShape, hb.1, List.length_replicate]
  · dsimp only at hb
    rw [LeanVM.Guest.Batch.runBatching_deployed] at hb
    exact shape_of_batchRun hb.2.2

/-- **A node's deferred claim has the bytecode's shape**, under `NodeRelation`. -/
theorem _root_.LeanVM.Node.NodeRelation.hasBytecodeShape {bytecode : List K} {seed : Digest}
    {s : NodeStatement} {w : NodeWitness} (h : NodeRelation bytecode seed s w) :
    s.deferredClaim.HasBytecodeShape bytecode :=
  DeferredClaimBatched.hasBytecodeShape h.2.2.2

/-- **The hints' round counts**, under `NodeRelation` with children: the bytecode sumcheck's
`log₂ |bytecode|` and the matrix batch's `2 BLAKE3_R1CS_LOG_SIZE`, as the guest program reads them. -/
theorem _root_.LeanVM.Node.NodeRelation.rounds {bytecode : List K} {seed : Digest}
    {s : NodeStatement} {w : NodeWitness} (h : NodeRelation bytecode seed s w)
    (hne : w.children ≠ []) :
    w.batchingHints.sumcheckMessages.length = Nat.log2 bytecode.length ∧
      w.batchingHints.matrixMessages.length = 2 * blake3R1csLogSize := by
  have hb := h.2.2.2
  unfold DeferredClaimBatched at hb
  simp only [hne, ↓reduceIte] at hb
  exact ⟨hb.1, hb.2.1⟩

/-- **`NodeRelB` gives `NodeRelation`**: where the guest program's transcript defers the node's
claims, the statement's batching program accepts the node's stream. -/
theorem _root_.LeanVM.Node.nodeRel_of_relB {bytecode : List K} {seed : Digest} {s : NodeStatement}
    {w : NodeWitness} (h : NodeRelB bytecode seed s w) : NodeRelation bytecode seed s w := by
  unfold NodeRelB at h
  obtain ⟨h1, h2, hsig, hda, hb⟩ := h
  refine ⟨hsig, hda, h2, ?_⟩
  unfold DeferredClaimBatched
  split
  · simpa [*] using hb
  · rename_i hne
    simp only [hne, ↓reduceIte] at hb
    dsimp only
    have hr : w.batchingHints.sumcheckMessages.length = Nat.log2 bytecode.length := by
      rw [← batch_point_length hb.2]
      exact h1
    rw [LeanVM.Guest.Batch.runBatching_deployed]
    exact ⟨hr, hb.1, (batchRun_batchOf_iff (d := ⟨s.deferredClaim, s.matrixClaim⟩) h1 hb.1).mpr hb.2⟩

/-- **`NodeRelation` gives `NodeRelB`**: the guest program's transcript defers the node's claims
(the relation fixes the matrix batch's `2 BLAKE3_R1CS_LOG_SIZE` rounds, as the guest program reads
them). -/
theorem _root_.LeanVM.Node.relB_of_nodeRel {bytecode : List K} {seed : Digest} {s : NodeStatement}
    {w : NodeWitness} (h : NodeRelation bytecode seed s w) : NodeRelB bytecode seed s w := by
  have h1 := h.hasBytecodeShape
  unfold NodeRelation DaDigestHeld at h
  obtain ⟨hsig, hda, h2, hb⟩ := h
  refine ⟨h1, h2, hsig, hda, ?_⟩
  unfold DeferredClaimBatched at hb
  split
  · rename_i he
    simpa [he] using hb
  · rename_i hne
    simp only [hne, ↓reduceIte] at hb
    rw [LeanVM.Guest.Batch.runBatching_deployed] at hb
    exact ⟨hb.2.1, (batchRun_batchOf_iff (d := ⟨s.deferredClaim, s.matrixClaim⟩) h1 hb.2.1).mp hb.2.2⟩

/-- **`NodeRelation` is `NodeRelB`**: the statement's relation, its batching the program's run on
the stream, is the guest program's transcript deferring the node's claims. -/
theorem _root_.LeanVM.Node.nodeRel_iff {bytecode : List K} {seed : Digest} {s : NodeStatement}
    {w : NodeWitness} : NodeRelation bytecode seed s w ↔ NodeRelB bytecode seed s w :=
  ⟨relB_of_nodeRel, nodeRel_of_relB⟩

end
end LeanVM.Guest.Batch

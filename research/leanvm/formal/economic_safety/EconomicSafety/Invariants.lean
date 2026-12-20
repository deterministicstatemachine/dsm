import EconomicSafety.CoreModel

/-!
# The five invariants over `A_Narrow`, hence over `A_Core`

`Core narrow bundle` is `narrow ∧ bundle` for an arbitrary `bundle` that no field of
`CoreModel` mentions (F10). The paper's section 4 invariants are proved over
`Accepted narrow` (`A_Narrow`) from the fields of `CoreModel`, and carried to
`Accepted (Core narrow bundle)` (`A_Core`) by `core_subset_narrow`.

Where the paper's argument had to change:

- **I2 (section 5).** Core routes a position's cell from the previous root as well as `(r, q)`
  (PL:1142-1149), so "the one cell routed for (r, q)" holds only once the previous root is known
  to be unique. I2 is proved by induction on the position: at position 1 the previous root is
  the activation root `rho0`; above it, the parents are unique by induction (F2), hence so is the
  pre-root, the cell and its Final claim. This uses F2, which the paper's I2 proof does not.
- **I2's conclusion.** From one Final claim the model concludes one witness and one operation
  (`claim_binds`, an assumption the paper does not list); full equality of steps follows from a
  claim that binds every field (`I2_steps`).
- **I4 (section 5).** The induction base needs the consumed-source leaf present in the post-state
  of the step that wrote it, which needs the step's mutation keys distinct (`F3_keys`, WT:301-319),
  not listed in the paper. The step's own position in the chain is found through I2.
- **I4's conclusion.** A peer credit is identified by its step and its credit source's index
  (the paper's "credit mutation whose source is a peer-debit descriptor"); I4 concludes the same
  register, position and index, hence by I2 the same witness and operation.
-/

namespace EconomicSafety

variable {U : Sorts} {narrow : Step U → Deps U → Prop}

/-- Core's predicate: the narrow one and the bundle check. -/
def Core (narrow bundle : Step U → Deps U → Prop) : Step U → Deps U → Prop :=
  fun s δ => narrow s δ ∧ bundle s δ

/-- (a) `A_Core ⊆ A_Narrow`. -/
theorem core_subset_narrow (bundle : Step U → Deps U → Prop) {s : Step U}
    (h : Accepted (Core narrow bundle) s) : Accepted narrow s :=
  h.mono fun _ _ hP => hP.1

theorem nodup_map_index {α β : Type} {f : α → β} :
    ∀ {l : List α} {i j : Nat} {a b : α}, (l.map f).Nodup → l[i]? = some a → l[j]? = some b →
      f a = f b → i = j
  | [], _, _, _, _, _, h, _, _ => by simp at h
  | x :: l, i, j, a, b, hnd, ha, hb, hf => by
    rw [List.map_cons, List.nodup_cons] at hnd
    cases i <;> cases j
    · rfl
    · simp only [List.getElem?_cons_zero, List.getElem?_cons_succ, Option.some.injEq] at ha hb
      subst ha
      exact absurd (hf ▸ List.mem_map_of_mem (List.mem_of_getElem? hb)) hnd.1
    · simp only [List.getElem?_cons_zero, List.getElem?_cons_succ, Option.some.injEq] at ha hb
      subst hb
      exact absurd (hf.symm ▸ List.mem_map_of_mem (List.mem_of_getElem? ha)) hnd.1
    · simp only [List.getElem?_cons_succ] at ha hb
      rw [nodup_map_index hnd.2 ha hb hf]

section
variable (M : CoreModel U narrow)
include M

theorem one_le_pos {s : Step U} (h : Accepted narrow s) : 1 ≤ s.pos := by
  obtain ⟨δ, hN, -, -⟩ := h.view
  rcases M.F2_chain s δ hN with ⟨hp, -⟩ | ⟨d, -, -, hd, -⟩ <;> omega

/-- A mutation of an accepted step: its pre-state in the state under the pre-root, its post-state
in the state under the post-root. -/
theorem mutation_applied {s : Step U} {δ : Deps U} (hN : narrow s δ) {m : Mutation U}
    (hm : m ∈ s.w.muts) {σ σ' : State U} (h1 : M.commit σ = s.w.preRoot)
    (h2 : M.commit σ' = s.w.postRoot) : σ m.key = m.pre ∧ σ' m.key = m.post := by
  obtain ⟨σ0, hpre, hopen, hpost⟩ := M.F3_step s δ hN
  have e1 : σ = σ0 := M.commit_injective _ _ (h1.trans hpre.symm)
  have e2 : σ' = applyMuts σ0 s.w.muts := M.commit_injective _ _ (h2.trans hpost.symm)
  subst e1 e2
  exact ⟨hopen m hm, applyMuts_mem _ _ (M.F3_keys s δ hN) hm⟩

/-- Accepted steps at one position of one register have the same pre-root, witness and
operation. -/
theorem fork_exclusion_aux : ∀ q (s s' : Step U), Accepted narrow s → Accepted narrow s' →
    s.reg = s'.reg → s.pos = q → s'.pos = q → s.w = s'.w ∧ s.op = s'.op := by
  intro q
  induction q with
  | zero => intro s _ hs _ _ hq _; have := one_le_pos M hs; omega
  | succ n ih =>
    intro s s' hs hs' hreg hq hq'
    obtain ⟨δ, hN, hPar, -⟩ := hs.view
    obtain ⟨δ', hN', hPar', -⟩ := hs'.view
    have hpre : s.w.preRoot = s'.w.preRoot := by
      rcases M.F2_chain s δ hN with ⟨h1, hr⟩ | ⟨d, hd, hdr, hdp, hdpost⟩ <;>
      rcases M.F2_chain s' δ' hN' with ⟨h1', hr'⟩ | ⟨d', hd', hdr', hdp', hdpost'⟩
      · rw [hr, hr']
      · have := one_le_pos M (hPar' d' hd'); omega
      · have := one_le_pos M (hPar d hd); omega
      · have := ih d d' (hPar d hd) (hPar' d' hd') (by rw [hdr, hdr', hreg]) (by omega) (by omega)
        rw [← hdpost, ← hdpost', this.1]
    have hc := M.final_unique _ _ _ (M.F1_final s δ hN)
      (by rw [hreg, hq, ← hq', hpre]; exact M.F1_final s' δ' hN')
    exact M.claim_binds s δ s' δ' hN hN' hc

/-- **I2 Fork exclusion.** For every register and position, `A_Narrow` holds at most one step:
any two have the same witness and operation (what the Final claim binds, `claim_binds`). -/
theorem I2_fork_exclusion {s s' : Step U} (hs : Accepted narrow s) (hs' : Accepted narrow s')
    (hreg : s.reg = s'.reg) (hpos : s.pos = s'.pos) : s.w = s'.w ∧ s.op = s'.op :=
  fork_exclusion_aux M s.pos s s' hs hs' hreg rfl hpos.symm

/-- I2 as literal equality of steps, for a claim that binds the whole step. -/
theorem I2_steps
    (hinj : ∀ s δ s' δ', narrow s δ → narrow s' δ' → s.claim = s'.claim → s = s') {s s' : Step U}
    (hs : Accepted narrow s) (hs' : Accepted narrow s') (hreg : s.reg = s'.reg)
    (hpos : s.pos = s'.pos) : s = s' := by
  obtain ⟨δ, hN, -⟩ := hs.view
  obtain ⟨δ', hN', -⟩ := hs'.view
  have hw := (I2_fork_exclusion M hs hs' hreg hpos).1
  apply hinj s δ s' δ' hN hN'
  apply M.final_unique _ _ _ (M.F1_final s δ hN)
  rw [hreg, hpos, hw]; exact M.F1_final s' δ' hN'

/-- **I3 Debit authorization.** Every accepted step carries a successor signature under the key
proven for its register from authority evidence, over its operation digest. -/
theorem I3_debit_authorization {s : Step U} (hs : Accepted narrow s) :
    M.ProvenKey s.reg s.authEv s.ak ∧
      M.SigOk s.ak s.reg.1 s.reg.2 s.succ (M.opDigest s.op) s.succSig ∧
      s.w.opDigest = M.opDigest s.op := by
  obtain ⟨δ, hN, -⟩ := hs.view
  obtain ⟨h1, h2, h3⟩ := M.F4_auth s δ hN
  exact ⟨h1, h3 ▸ h2, h3⟩

/-- **I5 Recipient binding.** If `src(k) = (G, D, p, i)`, the operation of the accepted step at
`(G, D, p)` is an online transfer naming as recipient exactly the register holding `k`. -/
theorem I5_recipient_binding {s : Step U} {j : Nat} {c : Source U} {desc : PeerDebit U}
    (hs : Accepted narrow s) (hc : s.w.sources[j]? = some c) (hk : c.kind = .peerDebit desc)
    {d : Step U} (hd : Accepted narrow d) (hdr : d.reg = (desc.G, desc.D))
    (hdp : d.pos = desc.p) : ∃ t x, d.op = .transfer true s.reg t x := by
  obtain ⟨δ, hN, -, hPay⟩ := hs.view
  obtain ⟨d0, -, t, x, hd0, hd0r, hd0p, -, -, hop⟩ := M.F5_eligible s δ j c desc hN hc hk
  have := (I2_fork_exclusion M (hPay j d0 hd0) hd (hd0r.trans hdr.symm) (hd0p.trans hdp.symm)).2
  exact ⟨t, x, this ▸ hop⟩

/-- **I1 Conservation.** Every peer credit is funded by a debit: the step at `(G, D, p)` is in
`A_Narrow`, its mutation `i` lowers that register's balance of `t` by `x` in its state, and the
credit raises the consumer's balance of `t` by exactly `x`. -/
theorem I1_conservation {s : Step U} {j : Nat} {c : Source U} {desc : PeerDebit U}
    (hs : Accepted narrow s) (hc : s.w.sources[j]? = some c) (hk : c.kind = .peerDebit desc) :
    ∃ d m mc t x, Accepted narrow d ∧ d.reg = (desc.G, desc.D) ∧ d.pos = desc.p ∧
      d.w.muts[desc.i]? = some m ∧ Debits m t x ∧
      s.w.muts[c.credit]? = some mc ∧ Credits mc t x ∧
      (∀ σ σ', M.commit σ = d.w.preRoot → M.commit σ' = d.w.postRoot →
        σ m.key = m.pre ∧ σ' m.key = m.post) ∧
      (∀ σ σ', M.commit σ = s.w.preRoot → M.commit σ' = s.w.postRoot →
        σ mc.key = mc.pre ∧ σ' mc.key = mc.post) := by
  obtain ⟨δ, hN, -, hPay⟩ := hs.view
  obtain ⟨d, m, t, x, hd, hdr, hdp, hm, hdeb, -⟩ := M.F5_eligible s δ j c desc hN hc hk
  obtain ⟨mc, hmc, hcred⟩ := M.F6_funding s δ j c desc d m t x hN hc hk hd hm hdeb
  have hdA := hPay j d hd
  obtain ⟨δd, hNd, -⟩ := hdA.view
  exact ⟨d, m, mc, t, x, hdA, hdr, hdp, hm, hdeb, hmc, hcred,
    fun _ _ h1 h2 => mutation_applied M hNd (List.mem_of_getElem? hm) h1 h2,
    fun _ _ h1 h2 => mutation_applied M hN (List.mem_of_getElem? hmc) h1 h2⟩

/-- Write-once (F8, F9, F2, F3): once an accepted step at position `q1` writes a consumed-source
leaf, every accepted step of the register at a position `q1 + n` has it, unchanged, in its
post-state. -/
theorem consumed_persists {s1 : Step U} (h1 : Accepted narrow s1) {sid : U.SrcId}
    {o : U.Digest} {m1 : Mutation U} (hm1 : m1 ∈ s1.w.muts) (hk1 : m1.key = M.ckey sid)
    (hp1 : m1.post = some (.consumed sid o)) :
    ∀ n (s : Step U), Accepted narrow s → s.reg = s1.reg → s.pos = s1.pos + n →
      ∀ σ', M.commit σ' = s.w.postRoot → σ' (M.ckey sid) = some (.consumed sid o) := by
  intro n
  induction n with
  | zero =>
    intro s hs hreg hpos σ' hσ'
    have hw := (I2_fork_exclusion M hs h1 hreg hpos).1
    obtain ⟨δ1, hN1, -⟩ := h1.view
    obtain ⟨σ0, hpre, -, -⟩ := M.F3_step s1 δ1 hN1
    rw [← hk1, ← hp1]
    exact (mutation_applied M hN1 hm1 hpre (hw ▸ hσ')).2
  | succ n ih =>
    intro s hs hreg hpos σ' hσ'
    obtain ⟨δ, hN, hPar, -⟩ := hs.view
    rcases M.F2_chain s δ hN with ⟨h, -⟩ | ⟨d, hd, hdr, hdp, hdpost⟩
    · have := one_le_pos M h1; omega
    · obtain ⟨σ, hpre, hopen, hpost⟩ := M.F3_step s δ hN
      have hσ : σ (M.ckey sid) = some (.consumed sid o) :=
        ih d (hPar d hd) (hdr.trans hreg) (by omega) σ (hpre.trans hdpost.symm)
      have hun : ∀ m ∈ s.w.muts, m.key ≠ M.ckey sid := by
        intro m hm hmk
        exact M.F9_write_once s δ hN m hm sid o ((hopen m hm).symm.trans (hmk ▸ hσ))
      rw [M.commit_injective _ _ (hσ'.trans hpost.symm), applyMuts_untouched _ _ _ hun, hσ]

/-- A consumed-source leaf written at position `q1` blocks a write of the same leaf from absent
at any later accepted position of the register. -/
theorem consumed_blocks {s1 s2 : Step U} (h1 : Accepted narrow s1) (h2 : Accepted narrow s2)
    (hreg : s2.reg = s1.reg) (hlt : s1.pos < s2.pos) {sid : U.SrcId} {o : U.Digest}
    {m1 : Mutation U} (hm1 : m1 ∈ s1.w.muts) (hk1 : m1.key = M.ckey sid)
    (hp1 : m1.post = some (.consumed sid o)) {m2 : Mutation U} (hm2 : m2 ∈ s2.w.muts)
    (hk2 : m2.key = M.ckey sid) (hpre2 : m2.pre = none) : False := by
  obtain ⟨δ, hN, hPar, -⟩ := h2.view
  rcases M.F2_chain s2 δ hN with ⟨h, -⟩ | ⟨d, hd, hdr, hdp, hdpost⟩
  · have := one_le_pos M h1; omega
  · obtain ⟨σ, hpre, hopen, -⟩ := M.F3_step s2 δ hN
    have hσ := consumed_persists M h1 hm1 hk1 hp1 (d.pos - s1.pos) d (hPar d hd)
      (hdr.trans hreg) (by omega) σ (hpre.trans hdpost.symm)
    have := hopen m2 hm2
    rw [hk2, hσ, hpre2] at this
    cases this

/-- One credit source's consumed-source leaf, from F8 at an index. -/
theorem consumes_at {s : Step U} {δ : Deps U} (hN : narrow s δ) {j : Nat} {c : Source U}
    {desc : PeerDebit U} (hc : s.w.sources[j]? = some c) (hk : c.kind = .peerDebit desc) :
    ∃ m ∈ s.w.muts, m.key = M.ckey (M.sourceId c) ∧ m.pre = none ∧
      ∃ o, m.post = some (.consumed (M.sourceId c) o) :=
  (M.F8_consume s δ hN).2 c (List.mem_of_getElem? hc) desc hk

/-- **I4 Non-reuse.** `k ↦ src(k)` is injective over the peer credits of `A_Narrow`: two peer
credits with one `(G, D, p, i)` (whatever their acceptance addresses) are the same credit source
index of steps at one register and position, which by I2 have one witness and operation. -/
theorem I4_non_reuse {s1 s2 : Step U} {j1 j2 : Nat} {c1 c2 : Source U}
    {desc1 desc2 : PeerDebit U} (h1 : Accepted narrow s1) (h2 : Accepted narrow s2)
    (hc1 : s1.w.sources[j1]? = some c1) (hc2 : s2.w.sources[j2]? = some c2)
    (hk1 : c1.kind = .peerDebit desc1) (hk2 : c2.kind = .peerDebit desc2)
    (hsrc : desc1.src = desc2.src) :
    s1.reg = s2.reg ∧ s1.pos = s2.pos ∧ j1 = j2 := by
  obtain ⟨δ1, hN1, -, hPay1⟩ := h1.view
  obtain ⟨δ2, hN2, -, hPay2⟩ := h2.view
  simp only [PeerDebit.src, Prod.mk.injEq] at hsrc
  obtain ⟨hG, hD, hp, hi⟩ := hsrc
  -- F7: one source id.
  have hsid : M.sourceId c1 = M.sourceId c2 := by
    rw [M.F7_source_id s1 δ1 c1 desc1 hN1 (List.mem_of_getElem? hc1) hk1,
      M.F7_source_id s2 δ2 c2 desc2 hN2 (List.mem_of_getElem? hc2) hk2, hG, hD, hp, hi]
  -- I5 and I2: one register.
  obtain ⟨d1, -, t1, x1, hd1, hd1r, hd1p, -, -, hop1⟩ := M.F5_eligible s1 δ1 j1 c1 desc1 hN1 hc1 hk1
  obtain ⟨d2, -, t2, x2, hd2, hd2r, hd2p, -, -, hop2⟩ := M.F5_eligible s2 δ2 j2 c2 desc2 hN2 hc2 hk2
  have hop := (I2_fork_exclusion M (hPay1 j1 d1 hd1) (hPay2 j2 d2 hd2)
    (by rw [hd1r, hd2r, hG, hD]) (by rw [hd1p, hd2p, hp])).2
  rw [hop1, hop2] at hop
  have hreg : s1.reg = s2.reg := (Op.transfer.inj hop).2.1
  obtain ⟨m1, hm1, hmk1, hmpre1, o1, hmpost1⟩ := consumes_at M hN1 hc1 hk1
  obtain ⟨m2, hm2, hmk2, hmpre2, o2, hmpost2⟩ := consumes_at M hN2 hc2 hk2
  rcases Nat.lt_trichotomy s1.pos s2.pos with hlt | heq | hgt
  · exact (consumed_blocks M h1 h2 hreg.symm hlt hm1 hmk1 hmpost1 hm2 (hmk2.trans (hsid ▸ rfl))
      hmpre2).elim
  · refine ⟨hreg, heq, ?_⟩
    have hw := (I2_fork_exclusion M h1 h2 hreg heq).1
    rw [← hw] at hc2
    exact nodup_map_index (M.F8_consume s1 δ1 hN1).1 hc1 hc2 hsid
  · exact (consumed_blocks M h2 h1 hreg hgt hm2 hmk2 hmpost2 hm1 (hmk1.trans (hsid ▸ rfl))
      hmpre1).elim

end

/-! ## (c) The same invariants over `A_Core`, for any bundle predicate -/

section
variable (M : CoreModel U narrow) (bundle : Step U → Deps U → Prop)
include M

/-- I1 over `A_Core`, with the funding step in `A_Core` (Core's own predicate checks it). -/
theorem I1_conservation_core {s : Step U} {j : Nat} {c : Source U} {desc : PeerDebit U}
    (hs : Accepted (Core narrow bundle) s) (hc : s.w.sources[j]? = some c)
    (hk : c.kind = .peerDebit desc) :
    ∃ d m mc t x, Accepted (Core narrow bundle) d ∧ d.reg = (desc.G, desc.D) ∧ d.pos = desc.p ∧
      d.w.muts[desc.i]? = some m ∧ Debits m t x ∧
      s.w.muts[c.credit]? = some mc ∧ Credits mc t x ∧
      (∀ σ σ', M.commit σ = d.w.preRoot → M.commit σ' = d.w.postRoot →
        σ m.key = m.pre ∧ σ' m.key = m.post) ∧
      (∀ σ σ', M.commit σ = s.w.preRoot → M.commit σ' = s.w.postRoot →
        σ mc.key = mc.pre ∧ σ' mc.key = mc.post) := by
  obtain ⟨δ, ⟨hN, -⟩, -, hPay⟩ := hs.view
  obtain ⟨d, m, t, x, hd, hdr, hdp, hm, hdeb, -⟩ := M.F5_eligible s δ j c desc hN hc hk
  obtain ⟨mc, hmc, hcred⟩ := M.F6_funding s δ j c desc d m t x hN hc hk hd hm hdeb
  have hdA := hPay j d hd
  obtain ⟨δd, ⟨hNd, -⟩, -⟩ := hdA.view
  exact ⟨d, m, mc, t, x, hdA, hdr, hdp, hm, hdeb, hmc, hcred,
    fun _ _ h1 h2 => mutation_applied M hNd (List.mem_of_getElem? hm) h1 h2,
    fun _ _ h1 h2 => mutation_applied M hN (List.mem_of_getElem? hmc) h1 h2⟩

theorem I2_fork_exclusion_core {s s' : Step U} (hs : Accepted (Core narrow bundle) s)
    (hs' : Accepted (Core narrow bundle) s') (hreg : s.reg = s'.reg) (hpos : s.pos = s'.pos) :
    s.w = s'.w ∧ s.op = s'.op :=
  I2_fork_exclusion M (core_subset_narrow bundle hs) (core_subset_narrow bundle hs') hreg hpos

theorem I3_debit_authorization_core {s : Step U} (hs : Accepted (Core narrow bundle) s) :
    M.ProvenKey s.reg s.authEv s.ak ∧
      M.SigOk s.ak s.reg.1 s.reg.2 s.succ (M.opDigest s.op) s.succSig ∧
      s.w.opDigest = M.opDigest s.op :=
  I3_debit_authorization M (core_subset_narrow bundle hs)

theorem I4_non_reuse_core {s1 s2 : Step U} {j1 j2 : Nat} {c1 c2 : Source U}
    {desc1 desc2 : PeerDebit U} (h1 : Accepted (Core narrow bundle) s1)
    (h2 : Accepted (Core narrow bundle) s2)
    (hc1 : s1.w.sources[j1]? = some c1) (hc2 : s2.w.sources[j2]? = some c2)
    (hk1 : c1.kind = .peerDebit desc1) (hk2 : c2.kind = .peerDebit desc2)
    (hsrc : desc1.src = desc2.src) :
    s1.reg = s2.reg ∧ s1.pos = s2.pos ∧ j1 = j2 :=
  I4_non_reuse M (core_subset_narrow bundle h1) (core_subset_narrow bundle h2) hc1 hc2 hk1 hk2
    hsrc

theorem I5_recipient_binding_core {s : Step U} {j : Nat} {c : Source U} {desc : PeerDebit U}
    (hs : Accepted (Core narrow bundle) s) (hc : s.w.sources[j]? = some c)
    (hk : c.kind = .peerDebit desc) {d : Step U} (hd : Accepted (Core narrow bundle) d)
    (hdr : d.reg = (desc.G, desc.D)) (hdp : d.pos = desc.p) :
    ∃ t x, d.op = .transfer true s.reg t x :=
  I5_recipient_binding M (core_subset_narrow bundle hs) hc hk (core_subset_narrow bundle hd)
    hdr hdp

end

end EconomicSafety

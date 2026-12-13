import LeanVM.Protocol.Verifier
import LeanVM.Protocol.WithHashBridge

/-!
# The compiled verifier: the Fiat-Shamir sponge against the pinned one's, and garbage rejected

`verify` is the compiled reading of `leanVmVerifierProgram` with Keccak-256 and Keccak-f[1600]. The
honest proofs are the fixtures `tests/fixtures/verifier/*` (accepted by the compiled verifier
`leanvm-verify`, `scripts/fuzz-verifier.py`); this file checks the compiled reading where the
pinned verifier can be run without a proof, on the scalar stream `stream rate n`: the nine announced
sizes (memory `2^16`, the row counts `4, 2, 2, 4, 4, 8, 5`, the rate exponent), two root halves, then
`n` scalars `fe(10 + k)`.

**The research build's re-pins.** The two sponge guards marked "the Lean definitions' own value"
changed with the research build (the `BLAKE3` table's row count, the tag `leanvm-b4`): their expected
values are what the Lean definitions evaluate to (`#eval` of their left sides), not the Rust
verifier's, whose driver is not in the repository; they pin the Lean against itself until a driver
at the research build's pin is run again. The stack root's shape is unchanged.

* The seed and the sponge: the first two steps of the program (`readAnnouncedSizes`, `commitStack`)
  and five challenges, in the compiled reading, give the challenges and the sponge state the
  verifier's `Transcript` gives on the same stream after `next_scalars(8)`, `Digest::from_halves`
  of `next_scalars(2)` and `samples(5)` (the verifier; a
  driver of the port's scratch ran it at `afe891a73`, and nothing these steps read changed since). This binds the IV's preimage (the version tag, then the
  bytecode), the seed permutation of the IV and the public input, the duplex absorbs with their
  domain tags, the squeezes, the order of the reads, and the stack root's shape.
* Garbage proofs run to a rejection: the empty proof and the stream cut after the root (the
  verifier: `proof stream exhausted`), a hundred scalars after it (the verifier: `invalid grinding
  nonce`, the stack's out-of-domain grind), and a rate exponent of `5` (`invalid PCS inverse
  rate`).
-/

namespace LeanVMTests.Protocol.Verifier.Compiled

open LeanVM.Parameters LeanVM.Semantics LeanVM.Protocol LeanVM.Protocol.Verifier
open LeanVM.Protocol.Compile LeanVM.Protocol.KeccakHash

/-- The driver's 64-bit word generator. -/
def fw (k lane : ℕ) : ℕ :=
  ((k + 1) * 0x9E3779B97F4A7C15 + lane * 0xD1B54A32D192ED03 + 0x632BE59BD9B4E019) % 2 ^ 64

/-- An `E` element from its two limbs. -/
def e (c0 c1 : ℕ) : E := E.ofLimbs (K.ofBits c0) (K.ofBits c1)

/-- The driver's `fe(k)`. -/
def fe (i : ℕ) : E := e (fw i 0) (fw i 1)

/-- The bytecode: 32 words. -/
def sampleBytecode : List K := (List.range 32).map fun i ↦ K.ofBits (fw i 9)

/-- The public input: the 32 bytes `fw(i, 10) mod 256`. -/
def samplePublicInput : Digest :=
  digestOfBytes ((List.range 32).map fun i ↦ (fw i 10 % 256).toUInt8)

/-- The sample row counts: `xor, mul, set, deref, jump, keccak, blake3`. -/
def sampleRows : List ℕ := [4, 2, 2, 4, 4, 8, 5]

/-- The sizes, the root halves, then `n` scalars. -/
def stream (rate n : ℕ) : List E :=
  [eOfNat 16] ++ sampleRows.map eOfNat ++ [eOfNat rate] ++
    [e (fw 8 0) (fw 8 1), e (fw 9 0) (fw 9 1)] ++ (List.range n).map fun k ↦ fe (10 + k)

/-- The first two steps of the program, then five challenges. -/
def prefixProgram : VerifierProgram (List E) := do
  let (layout, rate) ← readAnnouncedSizes sampleBytecode
  commitStack layout.stackLog rate
  VerifierProgram.sampleChallenges 5

/-- The compiled reading of `prefixProgram` on a stream, from the deployed seed. -/
def prefixRun (s : List E) : Option (List E × VerifierProgramState) :=
  Id.run (Compile.run (m := Id) keccakF1600 prefixProgram
    ⟨⟨seed sampleBytecode samplePublicInput, [], none⟩, s, [], []⟩)

/-! ## The sponge agrees with the pinned verifier's -/

-- the Lean definitions' own value (research build), see the module note
#guard ((prefixRun (stream 4 0)).map (·.1)) =
    some [(e 0xf299bc2535a4f621 0x41835a6b32a0f4a5), (e 0xfdf665fd7e8f9ad4 0x55382c4f76d01124),
     (e 0xe62d144a39f48b72 0x35c0b2498624849e), (e 0x4771cdf6934154fa 0xcf9db13ce90a91d4),
     (e 0x97288c6b883a4f70 0x96087bcdfb98fbfb)]

-- the Lean definitions' own value (research build), see the module note
#guard ((prefixRun (stream 4 0)).map fun r ↦ (r.2.sponge.state.toList, r.2.sponge.pending.length)) =
    some ([0x97288c6b883a4f70, 0x96087bcdfb98fbfb, 0x2454dd7776189525, 0xfeef8019deb4dfd4,
     0x4b547e21abb91a5e, 0x110b37a9a3425549, 0xa4f4c1b6ca393bed, 0x5b7e9cb45d56187a,
     0x25a9e300504a9655, 0xe3f6c933db12f681, 0x98cadc2524ba95ab, 0x9efb89d5302159b4,
     0x8882815cc6b7e86f, 0x5f329f91dcd5f217, 0x7667a845fe2bd130, 0xf41e2bc60b54c439,
     0x2f06b64653986e70, 0xa022c3ba2042732a, 0x992b183f68f53165, 0xe2d75d5241e939cf,
     0xccb77c0b6b98b8e1, 0xa6220bd9ca953adf, 0xfbbe6799aecb20d5, 0x7047277b13e7b6cc,
     0x2b82a4a55deea136], 0)

/- The stack root is commitment `0`, of `2^(18 - 6 + 4)` leaves of `2^6` words. -/
#guard ((prefixRun (stream 4 0)).map fun r ↦ r.2.roots.map fun c ↦ (c.2.1, c.2.2)) =
    some [(16, 64)]

/-! ## Garbage is rejected -/

#guard verify sampleBytecode samplePublicInput ⟨[], []⟩ = false
#guard verify sampleBytecode samplePublicInput ⟨stream 4 0, []⟩ = false
#guard verify sampleBytecode samplePublicInput ⟨stream 4 100, []⟩ = false
#guard verify sampleBytecode samplePublicInput ⟨stream 5 100, []⟩ = false

/-- The deployed verifier is the one over a permutation, at `Id` and Keccak-f[1600]. -/
example (π : Proof) :
    Id.run (verifyWith (m := Id) keccakF1600 sampleBytecode samplePublicInput π) =
      verify sampleBytecode samplePublicInput π := by
  rw [verifyWith_eq_withHash, keccak256With_keccakF1600]
  rfl

end LeanVMTests.Protocol.Verifier.Compiled

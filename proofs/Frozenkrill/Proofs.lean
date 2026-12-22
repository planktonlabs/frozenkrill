import Std

namespace Frozenkrill

-- Script and transaction identifiers are equality tokens. No injectivity is assumed.
abbrev Script := Nat
structure Commitments where
  p2sh : Script → Script
  p2wsh : Script → Script
  -- Whether a script is a Taproot output (`OP_1 <32 bytes>`).
  taproot : Script → Bool

structure Output where
  sats : Nat
  script : Script
  deriving DecidableEq

structure OutPoint where
  txid : Nat
  vout : Nat
  deriving DecidableEq

structure Previous where
  txid : Nat
  outputs : List Output

structure Input where
  previous : Option Previous
  witness : Option Output := none
  redeemScript : Option Script := none
  witnessScript : Option Script := none
  sighash : Option Nat := none

structure Psbt where
  points : List OutPoint
  inputs : List Input
  outputs : List Output

def commitsAll (i : Input) : Bool :=
  i.sighash.isNone || i.sighash == some 0 || i.sighash == some 1

def scriptsMatch (c : Commitments) (i : Input) (o : Output) : Bool :=
  i.redeemScript.all (fun r => o.script == c.p2sh r) &&
  i.witnessScript.all fun w =>
    let program := c.p2wsh w
    match i.redeemScript with
    | some r => r == program
    | none => o.script == program || o.script == c.p2sh program

def lookup (pair : OutPoint × Input) : Option Output :=
  pair.2.previous.bind fun tx => tx.outputs[pair.1.vout]?

def valid (c : Commitments) (pair : OutPoint × Input) : Bool :=
  let (p, i) := pair
  commitsAll i && i.previous.any (fun tx => tx.txid == p.txid) &&
    (lookup pair).any fun o => i.witness.all (· == o) && scriptsMatch c i o

def pairs (p : Psbt) := p.points.zip p.inputs
def spent (p : Psbt) := ((pairs p).filterMap lookup |>.map Output.sats).sum
def sent (p : Psbt) := (p.outputs.map Output.sats).sum

-- With nonnegative summands, the final bound also bounds every prefix sum.
def admit (c : Commitments) (p : Psbt) : Option Nat :=
  if p.outputs ≠ [] ∧ p.inputs.length = p.points.length ∧ p.points.Nodup ∧
     (pairs p).all (valid c) ∧ spent p < 2^64 ∧ sent p < 2^64 ∧ sent p ≤ spent p
  then some (spent p - sent p)
  else none

-- Signing also refuses DEFAULT (0x00) unless the input spends a Taproot output.
def defaultOnTaproot (c : Commitments) (pair : OutPoint × Input) : Bool :=
  pair.2.sighash != some 0 || (lookup pair).any (c.taproot ·.script)

def admitForSigning (c : Commitments) (p : Psbt) : Option Nat :=
  if (pairs p).all (defaultOnTaproot c) then admit c p else none

namespace Proofs

theorem psbt_signing_guard_sound {c : Commitments} {p : Psbt} {fee : Nat}
    (ok : admit c p = some fee) :
    0 < p.outputs.length ∧ p.inputs.length = p.points.length ∧ p.points.Nodup ∧
    (∀ point i, (point, i) ∈ pairs p →
      commitsAll i ∧ ∃ tx o, i.previous = some tx ∧ tx.txid = point.txid ∧
        tx.outputs[point.vout]? = some o ∧ (i.witness = none ∨ i.witness = some o) ∧
        scriptsMatch c i o) ∧
    spent p < 2^64 ∧ sent p + fee = spent p := by
  unfold admit at ok
  split at ok
  · rename_i h
    obtain ⟨out, len, unique, checks, bound, _, le⟩ := h
    refine ⟨List.length_pos_iff.mpr out, len, unique, ?_, bound, ?_⟩
    · intro point i mem
      have check := List.all_eq_true.mp checks _ mem
      cases prev : i.previous with
      | none => simp [valid, prev] at check
      | some tx =>
        cases got : tx.outputs[point.vout]? with
        | none => simp [valid, lookup, prev, got] at check
        | some o =>
          simp [valid, lookup, prev, got] at check
          refine ⟨check.1.1, tx, o, rfl, check.1.2, got, ?_, check.2.2⟩
          cases w : i.witness <;> simp_all
    · have := Option.some.inj ok
      omega
  · contradiction

-- Signing admits exactly what the guard admits when every DEFAULT input spends Taproot.
theorem psbt_signing_rule_exact {c : Commitments} {p : Psbt} {fee : Nat} :
    admitForSigning c p = some fee ↔
      admit c p = some fee ∧ ∀ point i, (point, i) ∈ pairs p → i.sighash = some 0 →
        ∃ o, lookup (point, i) = some o ∧ c.taproot o.script := by
  have rule : (pairs p).all (defaultOnTaproot c) ↔ ∀ point i, (point, i) ∈ pairs p →
      i.sighash = some 0 → ∃ o, lookup (point, i) = some o ∧ c.taproot o.script := by
    simp only [List.all_eq_true]
    constructor
    · intro h point i mem zero
      simpa [defaultOnTaproot, zero, Option.any_eq_true] using h (point, i) mem
    · intro h ⟨point, i⟩ mem
      by_cases zero : i.sighash = some 0
      · obtain ⟨o, found, taproot⟩ := h point i mem zero
        simp [defaultOnTaproot, found, taproot]
      · simp [defaultOnTaproot, zero]
  unfold admitForSigning
  split
  · rename_i h
    exact ⟨fun ok => ⟨ok, rule.mp h⟩, fun ⟨ok, _⟩ => ok⟩
  · rename_i h
    exact ⟨fun ok => (nomatch ok), fun ⟨_, all⟩ => absurd (rule.mpr all) h⟩

-- So a signing admission has every guard property and spends Taproot under DEFAULT.
theorem psbt_signing_rule_sound {c : Commitments} {p : Psbt} {fee : Nat}
    (ok : admitForSigning c p = some fee) :
    admit c p = some fee ∧ ∀ point i, (point, i) ∈ pairs p → i.sighash = some 0 →
      ∃ tx o, i.previous = some tx ∧ tx.outputs[point.vout]? = some o ∧ c.taproot o.script := by
  obtain ⟨admitted, rule⟩ := psbt_signing_rule_exact.mp ok
  refine ⟨admitted, fun point i mem zero => ?_⟩
  obtain ⟨o, found, taproot⟩ := rule point i mem zero
  cases prev : i.previous with
  | none => simp [lookup, prev] at found
  | some tx => exact ⟨tx, o, rfl, by simpa [lookup, prev] using found, taproot⟩

-- Candidates can include arbitrary guesses supplied by the coordinator.
def findChangeIndexes (derive : Nat → Script) (outputs : List Output)
    (hints : List (List Nat)) : List (Option Nat) :=
  outputs.zipIdx.map fun (o, pos) =>
    let candidates := List.range 100 ++ ((hints[pos]?).getD []).take 15
    candidates.find? fun k => derive k == o.script

theorem change_label_never_spoofed {derive : Nat → Script} {outputs : List Output}
    {hints : List (List Nat)} {pos k : Nat}
    (label : (findChangeIndexes derive outputs hints)[pos]? = some (some k)) :
    ∃ o, outputs[pos]? = some o ∧ derive k = o.script := by
  simp only [findChangeIndexes, List.getElem?_map, List.getElem?_zipIdx] at label
  cases h : outputs[pos]? with
  | none => simp [h] at label
  | some o =>
    refine ⟨o, rfl, ?_⟩
    simp only [h, Option.map_some, Option.some.injEq] at label
    have matchScript := List.find?_some label
    exact eq_of_beq matchScript

-- Both singlesig commands pass the selected wallet to the same signing routine.
def signSession {Wallet Password Result : Type} (change : Wallet → Password → Wallet)
    (sign : Wallet → Psbt → Result) (opened : Wallet) (p : Psbt)
    (useReal : Bool) (real : Option Password) :=
  let selected := if useReal then real.map (change opened) else none
  sign (selected.getD opened) p

theorem decoy_signing_independent_of_real_passphrase {Wallet Password Result : Type}
    (change : Wallet → Password → Wallet) (sign : Wallet → Psbt → Result)
    (opened : Wallet) (p : Psbt) (a b : Option Password) :
    signSession change sign opened p false a = signSession change sign opened p false b := by
  rfl

end Proofs
end Frozenkrill

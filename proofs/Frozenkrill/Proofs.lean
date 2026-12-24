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
  previous : Option Previous := none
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

-- The spent output, from the full previous transaction if there is one. Otherwise it is only what
-- the witness UTXO claims.
def lookup (pair : OutPoint × Input) : Option Output :=
  match pair.2.previous with
  | some tx => tx.outputs[pair.1.vout]?
  | none => pair.2.witness

def valid (c : Commitments) (pair : OutPoint × Input) : Bool :=
  let (p, i) := pair
  commitsAll i && i.previous.all (fun tx => tx.txid == p.txid) &&
    (lookup pair).any fun o => i.witness.all (· == o) && scriptsMatch c i o

def spendsTaproot (c : Commitments) (pair : OutPoint × Input) : Bool :=
  (lookup pair).any (c.taproot ·.script)

def pairs (p : Psbt) := p.points.zip p.inputs

-- A Taproot signature commits to the amounts and scripts of all inputs, so claims are enough
-- when every input spends Taproot. Otherwise every input needs its full previous transaction.
def proven (c : Commitments) (p : Psbt) : Bool :=
  (pairs p).all (·.2.previous.isSome) || (pairs p).all (spendsTaproot c)

def spent (p : Psbt) := ((pairs p).filterMap lookup |>.map Output.sats).sum
def sent (p : Psbt) := (p.outputs.map Output.sats).sum

-- With nonnegative summands, the final bound also bounds every prefix sum.
def admit (c : Commitments) (p : Psbt) : Option Nat :=
  if p.outputs ≠ [] ∧ p.inputs.length = p.points.length ∧ p.points.Nodup ∧
     (pairs p).all (valid c) ∧ proven c p ∧ spent p < 2^64 ∧ sent p < 2^64 ∧ sent p ≤ spent p
  then some (spent p - sent p)
  else none

-- Signing also refuses DEFAULT (0x00) unless the input spends a Taproot output.
def defaultOnTaproot (c : Commitments) (pair : OutPoint × Input) : Bool :=
  pair.2.sighash != some 0 || spendsTaproot c pair

def admitForSigning (c : Commitments) (p : Psbt) : Option Nat :=
  if (pairs p).all (defaultOnTaproot c) then admit c p else none

namespace Proofs

-- The output `o` is the one at the spent index of the full previous transaction with the right ID.
def Verified (point : OutPoint) (i : Input) (o : Output) : Prop :=
  ∃ tx, i.previous = some tx ∧ tx.txid = point.txid ∧ tx.outputs[point.vout]? = some o

theorem psbt_signing_guard_sound {c : Commitments} {p : Psbt} {fee : Nat}
    (ok : admit c p = some fee) :
    0 < p.outputs.length ∧ p.inputs.length = p.points.length ∧ p.points.Nodup ∧
    (∀ point i, (point, i) ∈ pairs p →
      commitsAll i ∧ ∃ o, lookup (point, i) = some o ∧
        (Verified point i o ∨ i.previous = none ∧ i.witness = some o ∧ c.taproot o.script) ∧
        (i.witness = none ∨ i.witness = some o) ∧ scriptsMatch c i o) ∧
    spent p < 2^64 ∧ sent p + fee = spent p := by
  unfold admit at ok
  split at ok
  · rename_i h
    obtain ⟨out, len, unique, checks, proof, bound, _, le⟩ := h
    refine ⟨List.length_pos_iff.mpr out, len, unique, ?_, bound, ?_⟩
    · intro point i mem
      have check := List.all_eq_true.mp checks _ mem
      cases prev : i.previous with
      | none =>
        cases claimed : i.witness with
        | none => simp [valid, lookup, prev, claimed] at check
        | some o =>
          simp [valid, lookup, prev, claimed] at check
          have taproot : c.taproot o.script := by
            simp only [proven, Bool.or_eq_true, List.all_eq_true] at proof
            rcases proof with full | taproot
            · simpa [prev] using full _ mem
            · simpa [spendsTaproot, lookup, prev, claimed] using taproot _ mem
          exact ⟨check.1, o, by simp [lookup, prev, claimed], .inr ⟨rfl, rfl, taproot⟩,
            .inr rfl, check.2⟩
      | some tx =>
        cases got : tx.outputs[point.vout]? with
        | none => simp [valid, lookup, prev, got] at check
        | some o =>
          simp [valid, lookup, prev, got] at check
          refine ⟨check.1.1, o, by simp [lookup, prev, got], .inl ⟨tx, prev, check.1.2, got⟩, ?_,
            check.2.2⟩
          cases w : i.witness <;> simp_all
    · have := Option.some.inj ok
      omega
  · contradiction

-- One input that spends anything but Taproot, and every input is verified, Taproot ones included.
theorem psbt_mixed_inputs_all_verified {c : Commitments} {p : Psbt} {fee : Nat}
    (ok : admit c p = some fee)
    (mixed : ∃ pair ∈ pairs p, ∃ o, lookup pair = some o ∧ c.taproot o.script = false) :
    ∀ point i, (point, i) ∈ pairs p → ∃ o, Verified point i o ∧ lookup (point, i) = some o := by
  intro point i mem
  obtain ⟨_, _, _, sound, _⟩ := psbt_signing_guard_sound ok
  obtain ⟨_, o, found, verified, _⟩ := sound point i mem
  refine ⟨o, ?_, found⟩
  have proof : proven c p := by
    unfold admit at ok
    split at ok
    · rename_i h
      exact h.2.2.2.2.1
    · contradiction
  simp only [proven, Bool.or_eq_true, List.all_eq_true] at proof
  rcases proof with full | taproot
  · rcases verified with verified | ⟨missing, _⟩
    · exact verified
    · simpa [missing] using full _ mem
  · obtain ⟨pair, member, other, spends, notTaproot⟩ := mixed
    simpa [spendsTaproot, spends, notTaproot] using taproot _ member

-- What BIP 341 makes each Taproot signature commit to under DEFAULT or ALL: every outpoint, the
-- amount and script of every spent output, and every output. The hash itself is left out.
def taprootMessage (p : Psbt) (spentOutputs : List Output) :=
  (p.points, spentOutputs, p.outputs)

-- So if a signature made for the claimed outputs is valid for the real ones, no claim was a lie
-- and the fee shown in the review is the fee paid.
theorem taproot_signature_binds_reviewed_fee {c : Commitments} {p : Psbt} {fee : Nat}
    {real : List Output} (ok : admit c p = some fee)
    (valid : taprootMessage p ((pairs p).filterMap lookup) = taprootMessage p real) :
    sent p + fee = (real.map Output.sats).sum := by
  obtain ⟨_, _, _, _, _, balance⟩ := psbt_signing_guard_sound ok
  have same : (pairs p).filterMap lookup = real := congrArg (·.2.1) valid
  simpa [spent, same] using balance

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
      simpa [defaultOnTaproot, spendsTaproot, zero, Option.any_eq_true] using h (point, i) mem
    · intro h ⟨point, i⟩ mem
      by_cases zero : i.sighash = some 0
      · obtain ⟨o, found, taproot⟩ := h point i mem zero
        simp [defaultOnTaproot, spendsTaproot, found, taproot]
      · simp [defaultOnTaproot, zero]
  unfold admitForSigning
  split
  · rename_i h
    exact ⟨fun ok => ⟨ok, rule.mp h⟩, fun ⟨ok, _⟩ => ok⟩
  · rename_i h
    exact ⟨fun ok => (nomatch ok), fun ⟨_, all⟩ => absurd (rule.mpr all) h⟩

-- So a signing admission has every guard property and spends Taproot under DEFAULT, verified or in
-- a transaction that spends nothing else.
theorem psbt_signing_rule_sound {c : Commitments} {p : Psbt} {fee : Nat}
    (ok : admitForSigning c p = some fee) :
    admit c p = some fee ∧ ∀ point i, (point, i) ∈ pairs p → i.sighash = some 0 →
      ∃ o, c.taproot o.script ∧ (Verified point i o ∨
        i.previous = none ∧ i.witness = some o ∧ (pairs p).all (spendsTaproot c)) := by
  obtain ⟨admitted, rule⟩ := psbt_signing_rule_exact.mp ok
  refine ⟨admitted, fun point i mem zero => ?_⟩
  obtain ⟨o, found, taproot⟩ := rule point i mem zero
  refine ⟨o, taproot, ?_⟩
  obtain ⟨_, _, _, sound, _⟩ := psbt_signing_guard_sound admitted
  obtain ⟨_, o', found', verified, _⟩ := sound point i mem
  obtain rfl : o = o' := Option.some.inj (found.symm.trans found')
  rcases verified with verified | ⟨missing, claimed, _⟩
  · exact .inl verified
  · refine .inr ⟨missing, claimed, Bool.not_eq_false _ |>.mp fun notAll => ?_⟩
    obtain ⟨pair, member, other⟩ := List.all_eq_false.mp notAll
    obtain ⟨_, q, spends, _⟩ := sound pair.1 pair.2 member
    obtain ⟨_, ⟨tx, full, _⟩, _⟩ := psbt_mixed_inputs_all_verified admitted
      ⟨pair, member, q, spends, by simpa [spendsTaproot, spends] using other⟩ point i mem
    simp [missing] at full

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

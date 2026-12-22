import Frozenkrill.Proofs

namespace Frozenkrill.V2

-- After decoding and checking individual fields, before choosing a locktime.
abbrev Bytes := List UInt8
abbrev OpaquePairs := List (Bytes × Bytes)
abbrev Signatures := Bytes → Option Bytes

structure Spend where
  point : OutPoint
  sequence : UInt32
  height : Option Nat
  time : Option Nat

structure InputMap where
  spend : Spend
  opaquePairs : OpaquePairs
  partialSigs : Signatures

structure State where
  version : UInt32
  fallback : Nat
  flags : Option UInt8
  globalPairs : OpaquePairs
  inputs : List InputMap
  outputs : List (Output × OpaquePairs)

structure Unsigned where
  version : UInt32
  lockTime : Nat
  inputs : List (OutPoint × UInt32)
  outputs : List Output

def accumulate (acc : Option Nat × Option Nat) (s : Spend) : Option Nat × Option Nat :=
  if s.height.isNone && s.time.isNone then acc
  else (acc.1.bind fun h => s.height.map (max h),
        acc.2.bind fun t => s.time.map (max t))

def unsigned (st : State) : Option Unsigned := do
  let spends := st.inputs.map InputMap.spend
  let (height, time) := spends.foldl accumulate (some 0, some 0)
  let lock ← height <|> time
  return ⟨st.version, if lock == 0 then st.fallback else lock,
          spends.map (fun s => (s.point, s.sequence)), st.outputs.map Prod.fst⟩

def opaqueFields (st : State) :=
  (st.globalPairs, st.inputs.map InputMap.opaquePairs, st.outputs.map Prod.snd)

-- Partial signatures are compared by parsed value, ignoring encoding differences.
def recordInputs : List InputMap → List Signatures → List InputMap
  | i :: rest, sigs :: more =>
    { i with partialSigs := fun key => sigs key <|> i.partialSigs key } :: recordInputs rest more
  | inputs, _ => inputs

def recordSignatures (st : State) (sigs : List Signatures) : State :=
  { st with flags := st.flags.map (· &&& 0xfc), inputs := recordInputs st.inputs sigs }

private theorem unchanged (inputs : List InputMap) (sigs : List Signatures) :
    (recordInputs inputs sigs).map InputMap.spend = inputs.map InputMap.spend ∧
    (recordInputs inputs sigs).map InputMap.opaquePairs = inputs.map InputMap.opaquePairs := by
  induction inputs generalizing sigs with
  | nil => cases sigs <;> simp [recordInputs]
  | cons i rest ih =>
    cases sigs with
    | nil => simp [recordInputs]
    | cons _ more => simp [recordInputs, (ih more).1, (ih more).2]

theorem psbt_v2_sign_preserves_tx_and_locks_modifiable
    (st : State) (sigs : List Signatures) (tx : Unsigned) (ok : unsigned st = some tx) :
    let after := recordSignatures st sigs
    unsigned after = some tx ∧ opaqueFields after = opaqueFields st ∧
    after.flags = st.flags.map (· &&& 0xfc) ∧
    ∀ f, after.flags = some f → f &&& 3 = 0 := by
  have h := unchanged st.inputs sigs
  refine ⟨?_, ?_, rfl, ?_⟩
  · simpa only [unsigned, recordSignatures, h.1] using ok
  · simp [opaqueFields, recordSignatures, h.2]
  · intro f flag
    obtain ⟨a, _, rfl⟩ := Option.map_eq_some_iff.mp flag
    rw [UInt8.and_assoc, show (0xfc : UInt8) &&& 3 = 0 by decide, UInt8.and_zero]

end Frozenkrill.V2

import Frozenkrill.V2
import Lean.Data.Json

-- Verdicts for randomized signing requests. The Rust fuzz test builds a real PSBT from each
-- case and compares its own decisions with these.
namespace Frozenkrill.Fuzz
open Lean

-- Script n is a base script when n = 3k (P2WPKH for even k, Taproot for odd k), the P2SH of
-- script s when n = 3s + 1, or the P2WSH of script s when n = 3s + 2. Rust builds the same
-- scripts, so equal numbers mean equal scripts there as long as the hashes don't collide.
def commitments : Commitments where
  p2sh s := 3 * s + 1
  p2wsh s := 3 * s + 2
  taproot n := n % 3 == 0 && n / 3 % 2 == 1

structure Coin where
  sats : Nat
  script : Nat
  deriving FromJson, ToJson

structure Tx where
  outputs : List Coin
  deriving FromJson, ToJson

-- `tx` indexes the case's previous transactions; past the end it names an unknown one.
structure Point where
  tx : Nat
  vout : Nat
  deriving FromJson, ToJson

-- `previous` indexes the case's previous transactions. Version 2 encodings carry the
-- required locktimes `height` and `time`.
structure InputMap where
  previous : Option Nat
  witness : Option Coin
  redeem : Option Nat
  witnessScript : Option Nat
  sighash : Option Nat
  height : Option Nat
  time : Option Nat
  deriving FromJson, ToJson

structure Case where
  txs : List Tx
  points : List Point
  inputs : List InputMap
  outputs : List Coin
  fallback : Nat
  flags : Option Nat
  deriving FromJson, ToJson

-- The guard's fee, the fee if signing is allowed, the version 2 locktime (none: decoding
-- refuses) and the modifiable flags after signing.
structure Verdict where
  review : Option Nat
  signing : Option Nat
  lock : Option Nat
  locked : Option Nat
  deriving FromJson, ToJson

def output (c : Coin) : Output := ⟨c.sats, c.script⟩

-- Previous transaction n has ID n.
def Case.psbt (k : Case) : Psbt where
  points := k.points.map fun p => ⟨p.tx, p.vout⟩
  inputs := k.inputs.map fun i => {
    previous := i.previous.bind fun n => k.txs[n]?.map fun tx => ⟨n, tx.outputs.map output⟩
    witness := i.witness.map output
    redeemScript := i.redeem
    witnessScript := i.witnessScript
    sighash := i.sighash }
  outputs := k.outputs.map output

-- Version 2 decoding checks each locktime's range and that output amounts are nonnegative
-- signed 64-bit values, then picks the locktime with `V2.unsigned`.
def Case.lock (k : Case) : Option Nat :=
  let height := fun h => decide (1 ≤ h ∧ h < 500000000)
  let time := fun t => decide (500000000 ≤ t)
  if k.inputs.all (fun i => i.height.all height && i.time.all time) &&
      k.outputs.all (fun o => decide (o.sats < 2^63)) then
    let spend := fun ((p, i) : Point × InputMap) =>
      V2.InputMap.mk ⟨⟨p.tx, p.vout⟩, 0xffffffff, i.height, i.time⟩ [] (fun _ => none)
    let st : V2.State := ⟨2, k.fallback, none, [], (k.points.zip k.inputs).map spend, []⟩
    (V2.unsigned st).map V2.Unsigned.lockTime
  else none

def Case.verdict (k : Case) : Verdict :=
  let st : V2.State := ⟨2, 0, k.flags.map Nat.toUInt8, [], [], []⟩
  { review := admit commitments k.psbt
    signing := admitForSigning commitments k.psbt
    lock := k.lock
    locked := (V2.recordSignatures st []).flags.map UInt8.toNat }

def answer (j : Json) : Except String Json := do
  let k : Case ← fromJson? j
  return toJson k.verdict

-- Recomputes the verdict of a named regression case.
def replay (j : Json) : Except String Json := do
  let name : String ← j.getObjValAs? String "name"
  let k : Case ← j.getObjValAs? Case "case"
  return Json.mkObj [("name", name), ("case", toJson k), ("verdict", toJson k.verdict)]

-- One JSON value per line in, one per line out, until the end of the input.
partial def serve (f : Json → Except String Json) : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let line ← stdin.getLine
  if line.isEmpty then return
  match Json.parse line >>= f with
  | .ok out => stdout.putStrLn out.compress
  | .error e => stdout.putStrLn (Json.mkObj [("error", e)]).compress
  stdout.flush
  serve f

end Frozenkrill.Fuzz

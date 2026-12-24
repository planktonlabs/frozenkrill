import Frozenkrill.Fuzz
import Lean.Data.Json

open Frozenkrill Lean

-- Values are script identifiers, with disjoint ranges for each wrapper. Script 20 is Taproot.
def commitments : Commitments := ⟨(· + 100), (· + 10), (· == 20)⟩

structure GuardCase where
  first : Nat
  second : Nat
  payments : List Nat
  sighash : Option Nat
  fault : String
  fee : Option Nat := none
  deriving ToJson

def request (v : GuardCase) : Psbt := Id.run do
  let a : Output := ⟨v.first, 2⟩
  let native := v.fault == "native" || v.fault == "unwrapped"
  let b : Output := ⟨v.second, if native then 11 else 111⟩
  let i : Input := { previous := some ⟨0, [a]⟩, witness := some a }
  let j : Input := {
    previous := some ⟨1, [b]⟩
    witness := some b
    sighash := v.sighash
    witnessScript := some 1
    redeemScript := some 11 }
  let p : Psbt := ⟨[⟨0,0⟩, ⟨1,0⟩], [i, j], v.payments.map (⟨·, 3⟩)⟩
  let replace := fun x => { p with inputs := [i, x] }
  let first : Input := { witness := some ⟨v.first, 20⟩ }
  let second : Input := { witness := some ⟨v.second, 20⟩, sighash := v.sighash }
  return match v.fault with
  | "missing" => replace { j with previous := none }
  | "txid" => { p with points := [⟨0,0⟩, ⟨2,0⟩] }
  | "vout" => { p with points := [⟨0,0⟩, ⟨1,1⟩] }
  | "duplicate" => { p with points := [⟨0,0⟩, ⟨0,0⟩], inputs := [i, i] }
  | "amount" => replace { j with witness := some { b with sats := v.second - 1 } }
  | "script" => replace { j with witness := some { b with script := 4 } }
  | "redeem" => replace { j with redeemScript := some 12 }
  | "witness" => replace { j with witnessScript := some 2 }
  | "native" | "implicit" => replace { j with redeemScript := none }
  | "bareWitness" => replace { j with redeemScript := none, witnessScript := some 2 }
  | "noWitness" => replace { j with witness := none }
  | "short" => { p with inputs := [i] }
  -- Inputs without full previous transactions: both Taproot, one Taproot, both with one
  -- transaction supplied, and one with neither a transaction nor a witness UTXO.
  | "taproot" => { p with inputs := [first, second] }
  | "taprootMixed" => { p with inputs := [first, j] }
  | "taprootPartial" =>
    { p with inputs := [{ first with previous := some ⟨0, [⟨v.first, 20⟩]⟩ }, second] }
  | "taprootUnknown" => { p with inputs := [first, { second with witness := none }] }
  | _ => p

def exampleJson (v : GuardCase) : String :=
  let result := { v with fee := admit commitments (request v) }
  (toJson result).compress

structure Requirements where
  height : Option Nat
  time : Option Nat
  deriving ToJson

def v2Cases : List Json := Id.run do
  let mut cases := []
  let mut flags : UInt8 := 0xf0
  let options : List Requirements :=
    [⟨none, none⟩, ⟨some 42, none⟩, ⟨none, some 500000001⟩, ⟨some 43, some 500000002⟩]
  for a in options do
    for b in options do
      let input := fun (n : Nat) (r : Requirements) =>
        V2.InputMap.mk ⟨⟨n, 0⟩, 0xffffffff, r.height, r.time⟩ [] (fun _ => none)
      let st : V2.State := ⟨2, 99, some flags, [], [input 0 a, input 1 b], [(⟨90000000, 3⟩, [])]⟩
      let after := V2.recordSignatures st [fun _ => some [1], fun _ => some [2]]
      cases := Json.mkObj [
        ("requirements", toJson [a,b]), ("flags", toJson flags.toNat),
        ("lock", toJson ((V2.unsigned after).map V2.Unsigned.lockTime)),
        ("locked", toJson (after.flags.map UInt8.toNat))] :: cases
      flags := flags + 1
  return cases.reverse

def main (args : List String) : IO Unit := do
  if args == ["v2"] then
    IO.println (toJson v2Cases).pretty
    return
  if args == ["fuzz"] then
    Fuzz.serve Fuzz.answer
    return
  if args == ["replay"] then
    Fuzz.serve Fuzz.replay
    return
  -- Each fault alone (sighash omitted) isolates one check of the guard.
  let faults := ["none", "missing", "txid", "vout", "duplicate", "amount", "script",
                 "redeem", "unwrapped", "witness", "bareWitness", "native", "implicit",
                 "noWitness", "short", "taproot", "taprootMixed", "taprootPartial",
                 "taprootUnknown"]
  let modes := [none, some 0, some 1, some 2, some 3, some 129, some 130, some 131]
  let (a, b) := (1037, 511)
  let mut cases := #[]
  for fault in faults do
    for mode in modes do
      -- The first coin alone covers these payments, so dropping the second map is caught.
      cases := cases.push (exampleJson ⟨a, b, [1000, 1], mode, fault, none⟩)
  for payments in [[], [0], [a+b], [a+b+1], [2^63-1, 2^63-1, 2]] do
    cases := cases.push (exampleJson ⟨a, b, payments, none, "none", none⟩)
  -- Inputs at and past the 64-bit limit, then outputs past it with inputs at it.
  -- Version 2 output amounts are signed, so each output stays below 2^63.
  for (second, payments) in [(1, [0]), (2, [0]), (1, [2^63-1, 2^63-1, 2])] do
    cases := cases.push (exampleJson ⟨2^64-2, second, payments, none, "none", none⟩)
  IO.println ("[\n" ++ String.intercalate ",\n" cases.toList ++ "\n]")

import Frozenkrill.V2
import Lean.Data.Json

open Frozenkrill Lean

-- Values are script identifiers, with disjoint ranges for each wrapper.
def commitments : Commitments := ⟨(· + 100), (· + 10)⟩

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
  let b : Output := ⟨v.second, if v.fault == "native" then 11 else 111⟩
  let i : Input := { previous := some ⟨0, [a]⟩, witness := some a }
  let j : Input := {
    previous := some ⟨1, [b]⟩
    witness := some b
    sighash := v.sighash
    witnessScript := some 1
    redeemScript := some 11 }
  let p : Psbt := ⟨[⟨0,0⟩, ⟨1,0⟩], [i, j], v.payments.map (⟨·, 3⟩)⟩
  let replace := fun x => { p with inputs := [i, x] }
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
  | "noWitness" => replace { j with witness := none }
  | "short" => { p with inputs := [i] }
  | _ => p

def exampleJson (v : GuardCase) : String :=
  let result := { v with fee := admit commitments (request v) }
  (toJson result).compress

def main : IO Unit := do
  let faults := ["none", "missing", "txid", "vout", "duplicate", "amount", "script",
                 "redeem", "witness", "native", "implicit", "noWitness", "short"]
  let modes := [none, some 0, some 1, some 2, some 3, some 129, some 130, some 131]
  let mut cases := #[]
  for n in [:32] do
    let a := 1000 + n * 37
    let b := 500 + n * 11
    for fault in faults do
      for mode in modes do
        cases := cases.push (exampleJson ⟨a, b, [a, n], mode, fault, none⟩)
    for payments in [[], [0], [a+b], [a+b+1], [2^63-1, 2^63-1, 2]] do
      cases := cases.push (exampleJson ⟨a, b, payments, none, "none", none⟩)
  for b in [1, 2] do
    cases := cases.push (exampleJson ⟨2^64-2, b, [0], none, "none", none⟩)
  IO.println ("[\n" ++ String.intercalate ",\n" cases.toList ++ "\n]")

use super::{foreign_script, foreign_taproot, spend, v2_for};
use bitcoin::{Amount, OutPoint, Psbt, ScriptBuf, psbt::PsbtSighashType};
use frozenkrill_core::psbt::{SigningPsbt, ensure_sighash_all, verified_fee};

#[derive(serde::Deserialize, Debug)]
struct Case {
    first: u64,
    second: u64,
    payments: Vec<u64>,
    sighash: Option<u32>,
    fault: String,
    fee: Option<u64>,
}

impl Case {
    fn request(&self) -> anyhow::Result<Psbt> {
        let witness = ScriptBuf::from_bytes(vec![0x51]);
        let program = witness.to_p2wsh();
        let taproot = self.fault.starts_with("taproot");
        let script = match self.fault.as_str() {
            "native" | "unwrapped" => program.clone(),
            "taproot" | "taprootPartial" | "taprootUnknown" => foreign_taproot(),
            _ => program.to_p2sh(),
        };
        let first = if taproot {
            foreign_taproot()
        } else {
            foreign_script(2)
        };
        let mut p = spend(
            vec![(first, self.first), (script.clone(), self.second)],
            self.payments
                .iter()
                .map(|&v| (foreign_script(3), v))
                .collect(),
        )?;
        if taproot && self.fault != "taprootPartial" {
            p.inputs[0].non_witness_utxo = None;
        }
        let i = &mut p.inputs[1];
        i.sighash_type = self.sighash.map(PsbtSighashType::from_u32);
        if !script.is_p2tr() {
            i.witness_script = Some(witness);
            i.redeem_script = Some(program);
        }
        let tx = &mut p.unsigned_tx.input;
        match self.fault.as_str() {
            "none" | "unwrapped" | "taprootMixed" => {}
            "missing" | "taproot" | "taprootPartial" => i.non_witness_utxo = None,
            "taprootUnknown" => {
                i.non_witness_utxo = None;
                i.witness_utxo = None;
            }
            "txid" => tx[1].previous_output.txid = OutPoint::null().txid,
            "vout" => tx[1].previous_output.vout = 1,
            "duplicate" => {
                tx[1] = tx[0].clone();
                p.inputs[1] = p.inputs[0].clone();
            }
            "amount" => i.witness_utxo.as_mut().unwrap().value = Amount::from_sat(self.second - 1),
            "script" => i.witness_utxo.as_mut().unwrap().script_pubkey = foreign_script(4),
            "redeem" => i.redeem_script = Some(foreign_script(2).to_p2wsh()),
            "witness" => i.witness_script = Some(foreign_script(2)),
            "native" | "implicit" => i.redeem_script = None,
            "bareWitness" => {
                i.redeem_script = None;
                i.witness_script = Some(foreign_script(2));
            }
            "noWitness" => i.witness_utxo = None,
            "short" => p.inputs.truncate(1),
            other => panic!("unknown mutation {other}"),
        }
        Ok(p)
    }

    fn check(&self, p: &Psbt) {
        let fee = ensure_sighash_all(p).and_then(|()| verified_fee(p));
        assert_eq!(fee.ok().map(Amount::to_sat), self.fee, "{self:?}");
    }
}

#[test]
fn signing_guard_matches_oracle() -> anyhow::Result<()> {
    let cases: Vec<Case> = serde_json::from_str(include_str!("../data/guard.json"))?;
    assert_eq!(cases.len(), 160);
    for case in cases {
        let p = case.request()?;
        if case.fault == "short" {
            // Map counts are implicit on the wire. Test the in-memory API directly.
            case.check(&p);
            continue;
        }
        for (version, bytes) in [(0, p.serialize()), (2, v2_for(&p, 0xff)?)] {
            let parsed = SigningPsbt::from_bytes(&bytes)?;
            assert_eq!(parsed.version(), version, "{case:?}");
            case.check(parsed.as_psbt());
        }
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct Requirements {
    height: Option<u32>,
    time: Option<u32>,
}

#[derive(serde::Deserialize)]
struct V2Case {
    requirements: [Requirements; 2],
    flags: u8,
    lock: Option<u32>,
    locked: u8,
}

#[test]
fn signed_v2_matches_oracle() -> anyhow::Result<()> {
    use super::{Key, LockTime, SEEDS, get_secp, two_coins, wallet};
    use bitcoin::consensus::Decodable;

    let secp = get_secp(&mut rand::rng());
    let signer = wallet(SEEDS[0], &secp)?;
    let cases: Vec<V2Case> = serde_json::from_str(include_str!("../data/v2.json"))?;
    assert_eq!(cases.len(), 16);
    let key = |type_value| Key {
        type_value,
        key: vec![],
    };
    for case in cases {
        let mut p = two_coins(&signer, &secp)?;
        p.unsigned_tx.lock_time = LockTime::from_consensus(99);
        p.unknown.insert(key(0x77), vec![1]);
        p.outputs[0].unknown.insert(key(0x77), vec![2]);
        for (input, req) in p.inputs.iter_mut().zip(case.requirements) {
            input.unknown.insert(key(0x77), vec![3]);
            for (ty, value) in [(0x11, req.time), (0x12, req.height)] {
                if let Some(n) = value {
                    input.unknown.insert(key(ty), n.to_le_bytes().to_vec());
                }
            }
        }
        let decoded = SigningPsbt::from_bytes(&v2_for(&p, case.flags)?);
        let Some(lock) = case.lock else {
            assert!(decoded.is_err());
            continue;
        };
        let mut request = decoded?;
        p.unsigned_tx.lock_time = LockTime::from_consensus(lock);
        assert_eq!(request.as_psbt().unsigned_tx, p.unsigned_tx);
        assert_eq!(request.sign(&signer, &secp)?, 2);
        let signed = request.serialize();
        let mut global = &signed[5..];
        loop {
            let k = Vec::<u8>::consensus_decode(&mut global)?;
            assert!(!k.is_empty(), "missing modifiable flags");
            let v = Vec::<u8>::consensus_decode(&mut global)?;
            if k == [6] {
                assert_eq!(v, [case.locked]);
                break;
            }
        }
        let reread = SigningPsbt::from_bytes(&signed)?;
        assert_eq!(reread.version(), 2);
        let actual = reread.as_psbt();
        assert_eq!(actual.unsigned_tx, p.unsigned_tx);
        assert_eq!(actual.unknown, p.unknown);
        assert_eq!(actual.outputs[0].unknown, p.outputs[0].unknown);
        for input in &actual.inputs {
            assert_eq!(input.unknown[&key(0x77)], [3]);
            assert_eq!(input.partial_sigs.len(), 1);
        }
    }
    Ok(())
}

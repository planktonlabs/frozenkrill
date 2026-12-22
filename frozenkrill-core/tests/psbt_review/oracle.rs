use super::{foreign_script, spend, v2_for};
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
        let script = if self.fault == "native" {
            program.clone()
        } else {
            program.to_p2sh()
        };
        let mut p = spend(
            vec![(foreign_script(2), self.first), (script, self.second)],
            self.payments
                .iter()
                .map(|&v| (foreign_script(3), v))
                .collect(),
        )?;
        let i = &mut p.inputs[1];
        i.sighash_type = self.sighash.map(PsbtSighashType::from_u32);
        i.witness_script = Some(witness);
        i.redeem_script = Some(program);
        let tx = &mut p.unsigned_tx.input;
        match self.fault.as_str() {
            "none" => {}
            "missing" => i.non_witness_utxo = None,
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
    assert_eq!(cases.len(), 3490);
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

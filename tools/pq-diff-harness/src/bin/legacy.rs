// Differential harness for legacy transparent scripts: each stdin line is
// "<scriptSig hex> <scriptPubKey hex> <tx lock time> <input is final 0/1> <v5|v7> <sighash hex>"; prints zcash_script
// 0.7.0's verdict as Zebra runs it: flags P2SH | CHECKLOCKTIMEVERIFY, plus SigHashAllOnly for v7. The sighash callback
// returns the given digest for every hash type ZIP 244 defines (0x01-0x03, 0x81-0x83) and none otherwise; under v7 the
// evaluator itself requires SIGHASH_ALL.
use std::io::{self, BufRead, Write};
use zcash_script::{interpreter::{CallbackTransactionSignatureChecker, Flags}, script, signature::HashType};

fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

fn main() {
    let out = io::stdout();
    let mut out = out.lock();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let p: Vec<&str> = line.split(' ').collect();
        let sig = unhex(p[0]);
        let spk = unhex(p[1]);
        let lock_time: i64 = p[2].parse().unwrap();
        let is_final = p[3] == "1";
        let v7 = p[4] == "v7";
        let digest: [u8; 32] = unhex(p[5]).try_into().unwrap();
        let sighash = move |_: &script::Code, ht: &HashType| -> Option<[u8; 32]> {
            matches!(ht.raw_bits(), 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83).then_some(digest)
        };
        let checker = CallbackTransactionSignatureChecker { sighash: &sighash, lock_time, is_final };
        let flags = if v7 { Flags::P2SH | Flags::CHECKLOCKTIMEVERIFY | Flags::SigHashAllOnly } else { Flags::P2SH | Flags::CHECKLOCKTIMEVERIFY };
        let verdict = match script::Raw::from_raw_parts(sig, spk).eval(flags, &checker) {
            Ok(true) => "valid".to_string(),
            Ok(false) => "false".to_string(),
            Err((c, e)) => format!("err {:?} {:?}", c, e),
        };
        writeln!(out, "{}", verdict).unwrap();
    }
}

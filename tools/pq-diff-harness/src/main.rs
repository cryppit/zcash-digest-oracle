// Differential harness: each stdin line is "<input script hex> <tx lock time> <input is final 0/1>"; prints one line per
// spend with zcash_script 0.7.0's PQ verdict, using the stand-in scheme of its own tests (a signature is valid when every
// byte equals the key's first byte) at Bonsai's sizes, and the coin committing to the body the input reveals.
use std::io::{self, BufRead, Write};
use std::num::NonZeroUsize;
use zcash_script::{interpreter, pq};

struct StandIn { lock_time: i64, is_final: bool }
impl pq::SignatureChecker for StandIn {
    fn check_signature(&self, signature: &[u8], public_key: &[u8]) -> Result<bool, interpreter::Error> {
        Ok(signature.iter().all(|b| *b == public_key[0]))
    }
    fn check_lock_time(&self, lock_time: i64) -> bool {
        const T: i64 = 500_000_000;
        !((self.lock_time < T && lock_time >= T) || (self.lock_time >= T && lock_time < T) || lock_time > self.lock_time || self.is_final)
    }
}

fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

fn main() {
    let sizes = pq::SchemeSizes { public_key_bytes: 40, signature_bytes: NonZeroUsize::new(7812).unwrap() };
    let out = io::stdout();
    let mut out = out.lock();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut parts = line.split(' ');
        let input = unhex(parts.next().unwrap_or(""));
        let lock_time: i64 = parts.next().unwrap_or("0").parse().unwrap();
        let is_final = parts.next().unwrap_or("1") == "1";
        let checker = StandIn { lock_time, is_final };
        let verdict = match pq::SpendingInput::scan(&input) {
            Err(e) => format!("err {:?}", e),
            Ok(spend) => {
                let commitment = pq::script_commitment(spend.body());
                match pq::eval_script(&spend, &commitment, sizes, &checker) {
                    Ok(true) => "valid".to_string(),
                    Ok(false) => "false".to_string(),
                    Err(e) => format!("err {:?}", e),
                }
            }
        };
        writeln!(out, "{}", verdict).unwrap();
    }
}

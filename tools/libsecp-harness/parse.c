/* Reads one hex public key per line; prints "1 <uncompressed hex>" if libsecp256k1 parses it, else "0".
   A line "V <64-byte compact sig hex> <32-byte msg hex> <pubkey hex>" prints ecdsa_verify (after normalize_s).
   Build against the libsecp256k1 vendored in secp256k1-sys 0.14.1 (L = secp256k1-sys-0.14.1/depend/secp256k1), with
   -I$L/include -I$L/src -DECMULT_WINDOW_SIZE=15 -DCOMB_BLOCKS=11 -DCOMB_TEETH=6, each secp256k1_* name used here
   -D'd to its rustsecp256k1_v0_14_* symbol, and $L/src/{secp256k1,precomputed_ecmult,precomputed_ecmult_gen}.c.
   Then: node tools/libsecp-harness/cases.ts | ./parse */
#include <stdio.h>
#include <string.h>
#include "secp256k1.h"
static int unhex(const char *s, unsigned char *out, size_t max) {
  size_t n = strlen(s); if (n % 2 || n / 2 > max) return -1;
  for (size_t i = 0; i < n / 2; i++) { unsigned v; if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1; out[i] = (unsigned char)v; }
  return (int)(n / 2);
}
int main(void) {
  char line[1024]; unsigned char in[256], out[65];
  while (fgets(line, sizeof line, stdin)) {
    line[strcspn(line, "\r\n")] = 0;
    secp256k1_pubkey pk;
    if (line[0] == 'V') {
      char a[200], b[100], c[200]; unsigned char sig[64], msg[32];
      sscanf(line + 2, "%199s %99s %199s", a, b, c);
      unhex(a, sig, 64); unhex(b, msg, 32); int n = unhex(c, in, sizeof in);
      secp256k1_ecdsa_signature s;
      int ok = n > 0 && secp256k1_ec_pubkey_parse(secp256k1_context_static, &pk, in, (size_t)n)
        && secp256k1_ecdsa_signature_parse_compact(secp256k1_context_static, &s, sig);
      if (ok) { secp256k1_ecdsa_signature_normalize(secp256k1_context_static, &s, &s);
        ok = secp256k1_ecdsa_verify(secp256k1_context_static, &s, msg, &pk); }
      printf("%d\n", ok); continue;
    }
    int n = unhex(line, in, sizeof in);
    if (n <= 0 || !secp256k1_ec_pubkey_parse(secp256k1_context_static, &pk, in, (size_t)n)) { printf("0\n"); continue; }
    size_t len = 65; secp256k1_ec_pubkey_serialize(secp256k1_context_static, out, &len, &pk, SECP256K1_EC_UNCOMPRESSED);
    printf("1 "); for (size_t i = 0; i < len; i++) printf("%02x", out[i]); printf("\n");
  }
  return 0;
}

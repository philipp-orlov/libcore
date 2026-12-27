#!/usr/bin/env bash
# Downloads the Wycheproof test vectors and the ML-KEM vectors of the NIST ACVP server that crypt_test_wycheproof reads. Usage: fetch_wycheproof.sh <directory>
# Then configure libcore with -DCRYPT_WYCHEPROOF_DIR=<directory>. The vectors are not part of this repository.
set -eu
commit=c0cfeee0654850a5f407628a00381e6e685227cd  # C2SP/wycheproof, 2026-12-12
files="x25519_test ed25519_test chacha20_poly1305_test xchacha20_poly1305_test hkdf_sha256_test hmac_sha1_test hmac_sha256_test hmac_sha512_test aes_gcm_test
ecdsa_secp256r1_sha256_test ecdsa_secp256r1_sha256_p1363_test
rsa_signature_2048_sha256_test rsa_signature_2048_sha512_test rsa_signature_3072_sha256_test
rsa_signature_3072_sha512_test rsa_signature_4096_sha256_test rsa_signature_4096_sha512_test
rsa_signature_8192_sha256_test rsa_signature_8192_sha512_test
ecdsa_secp384r1_sha384_test ecdsa_secp384r1_sha384_p1363_test ecdsa_secp521r1_sha512_test ecdsa_secp521r1_sha512_p1363_test
mlkem_768_test mlkem_768_encaps_test mlkem_768_keygen_seed_test mlkem_768_semi_expanded_decaps_test"
mkdir -p "$1"
for name in $files; do
  [ -s "$1/$name.json" ] || curl -fsSL --retry 6 --retry-all-errors --remove-on-error -o "$1/$name.json" \
    "https://raw.githubusercontent.com/C2SP/wycheproof/$commit/testvectors_v1/$name.json"
done
# The vectors of FIPS 203: usnistgov/ACVP-Server.
acvp=https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files
[ -s "$1/acvp_mlkem_keygen.json" ] || curl -fsSL --retry 6 --retry-all-errors --remove-on-error -o "$1/acvp_mlkem_keygen.json" "$acvp/ML-KEM-keyGen-FIPS203/internalProjection.json"
[ -s "$1/acvp_mlkem_encapdecap.json" ] || curl -fsSL --retry 6 --retry-all-errors --remove-on-error -o "$1/acvp_mlkem_encapdecap.json" \
  "$acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json"

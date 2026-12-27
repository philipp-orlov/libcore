# libcrypt

libcrypt has the cryptographic primitives of the SSH client of trex, in portable C++17. It uses no third-party code.
The namespace is `crypto`, because `<unistd.h>` declares the function `crypt()`.

WARNING: Do not release libcrypt before a person with cryptography experience reviews it. Tests do not find all
side-channel defects.

## Contents

| Header | Content | Definition |
|---|---|---|
| `crypt/random.hpp` | `randomBytes`, `secureClear`, `equalConstantTime` | system |
| `crypt/x25519.hpp` | X25519 with the Montgomery ladder | RFC 7748 |
| `crypt/ed25519.hpp` | Ed25519 key from a seed, sign, strict verify | RFC 8032 |
| `crypt/chacha.hpp` | ChaCha20, Poly1305, the AEAD (with AVX2 or AVX-512 where the processor has them), XChaCha20-Poly1305, `chacha20-poly1305@openssh.com` | RFC 8439, draft-irtf-cfrg-xchacha, OpenSSH PROTOCOL.chacha20poly1305 |
| `crypt/hkdf.hpp` | HKDF over the hashes of libhash, and the chained form that Noise protocols use | RFC 5869 |
| `crypt/nacl_box.hpp` | `crypto_box` of NaCl: X25519, XSalsa20, Poly1305 | NaCl |
| `crypt/hmac.hpp` | HMAC over `hash::Sha1`, `hash::Sha256`, `hash::Sha512` | RFC 2104 |
| `crypt/aes.hpp` | AES-128 and AES-256 in CTR, CBC (no padding) and GCM, with processor instructions only. `aesAvailable()` tells if the processor has them. | FIPS 197, SP 800-38A, SP 800-38D |
| `crypt/bignum.hpp` | `BigModulus`: arithmetic modulo an odd number of up to 8192 bits, for public values only | — |
| `crypt/rsa.hpp` | RSASSA-PKCS1-v1_5 verification, SHA-256 and SHA-512, 2048 to 8192 bits | RFC 8017 |
| `crypt/p256.hpp`, `crypt/p384.hpp`, `crypt/p521.hpp` | ECDSA verification: P-256 with SHA-256, P-384 with SHA-384, P-521 with SHA-512 | FIPS 186-5 |
| `crypt/mlkem.hpp` | ML-KEM-768: key generation, encapsulation, decapsulation | FIPS 203 |

`bcryptPbkdf`, the key derivation of the OpenSSH key files, is in libpass (`pass/pass.hpp`).

The library has no RSA signing and no ECDSA signing. It has no AES in software: a table AES leaks the key through
the cache.

## Rules

1. Use no secret value in a branch, in an array index or in a division. `bignum`, `rsa`, `p256`, `p384` and `p521`
   are the exception: they see only public keys and signatures, and their time depends on these values. Do not give them a
   secret.
2. Make each mask that comes from a secret with `maskFromBit` (`src/crypt_internal.hpp`). It has the value barrier.
3. Allocate no memory.
4. Clear keys and intermediate state with `secureClear`.
5. Return `false` for a bad signature, a bad tag or a bad point. Do not throw.

## Tests

| Test | How to run it |
|---|---|
| RFC and FIPS vectors | `ctest -R crypt_` |
| Wycheproof vectors, and the ML-KEM vectors of the NIST ACVP server | `libcrypt/tools/fetch_wycheproof.sh <dir>`, then configure with `-DCRYPT_WYCHEPROOF_DIR=<dir>`; the test is `crypt_wycheproof` |
| Constant time (the ctgrind method) | Install Valgrind (Linux). CMake then adds the test `crypt_consttime`. `tests/consttime.supp` has one suppression: the public matrix seed of ML-KEM. |
| Timing (the dudect method) | `libcrypt/crypt_timing [measurements]`. A \|t\| above 10 is a leak |
| Differential fuzzer against OpenSSL, and libsodium when it is there | Configure with `-DCMAKE_CXX_COMPILER=clang++ -DCRYPT_BUILD_FUZZ=ON`, then `libcrypt/fuzz_crypt_diff -max_total_time=3600` |
| Sanitizers | `-DCORE_SANITIZE=address,undefined` or `-DCORE_SANITIZE=thread` |
| No `__int128` | `-DCMAKE_CXX_FLAGS=-DCRYPT_NO_INT128` builds the 128-bit product from 64-bit numbers, as a compiler without `__int128` does |

## State of the tests (2026-12-27)

| Platform | Result |
|---|---|
| macOS arm64, Apple clang 21 | RFC vectors, Wycheproof, ASan and UBSan, TSan, no `__int128`, timing: pass |
| macOS x86-64 (Rosetta) | RFC vectors, Wycheproof: pass |
| Linux arm64, GCC 13 | RFC vectors, Wycheproof, constant time, ASan and UBSan, TSan, timing: pass |
| Linux arm64, clang 18 | RFC vectors, Wycheproof, constant time, timing, differential fuzzer: pass |
| Linux x86-64, GCC 13 and clang 18 | RFC vectors, Wycheproof without vector code, with AVX2 and with AVX-512, constant time (up to AVX2: Valgrind has no AVX-512), timing at all three, differential fuzzer against OpenSSL and libsodium: pass |
| Windows | Not run |

The assembly of `x25519`, `geScalarMul`, `geEncode` and `scReduce` was read for Apple clang (arm64, x86-64) and
GCC 13 (arm64). Each conditional branch there is a loop counter or the stack check. The assembly of clang-cl was not
read.

The assembly of `mlkem` was not read. Its constant-time test passes with GCC 13 and clang 18 on Linux arm64.

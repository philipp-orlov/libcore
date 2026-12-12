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
| `crypt/chacha.hpp` | ChaCha20, Poly1305, the AEAD, `chacha20-poly1305@openssh.com` | RFC 8439, OpenSSH PROTOCOL.chacha20poly1305 |
| `crypt/hmac.hpp` | HMAC over `hash::Sha1`, `hash::Sha256`, `hash::Sha512` | RFC 2104 |

## Rules

1. Use no secret value in a branch, in an array index or in a division.
2. Make each mask that comes from a secret with `maskFromBit` (`src/crypt_internal.hpp`). It has the value barrier.
3. Allocate no memory.
4. Clear keys and intermediate state with `secureClear`.
5. Return `false` for a bad signature, a bad tag or a bad point. Do not throw.

## Tests

| Test | How to run it |
|---|---|
| RFC vectors | `ctest -R crypt_` |
| Wycheproof vectors | `libcrypt/tools/fetch_wycheproof.sh <dir>`, then configure with `-DCRYPT_WYCHEPROOF_DIR=<dir>`; the test is `crypt_wycheproof` |
| Constant time (the ctgrind method) | Install Valgrind (Linux). CMake then adds the test `crypt_consttime` |
| Timing (the dudect method) | `libcrypt/crypt_timing [measurements]`. A \|t\| above 10 is a leak |
| Differential fuzzer against OpenSSL | Configure with `-DCMAKE_CXX_COMPILER=clang++ -DCRYPT_BUILD_FUZZ=ON`, then `libcrypt/fuzz_crypt_diff -max_total_time=3600` |
| Sanitizers | `-DCORE_SANITIZE=address,undefined` or `-DCORE_SANITIZE=thread` |
| No `__int128` | `-DCMAKE_CXX_FLAGS=-DCRYPT_NO_INT128` builds the 128-bit product from 64-bit numbers, as a compiler without `__int128` does |

## State of the tests (2026-12-12)

| Platform | Result |
|---|---|
| macOS arm64, Apple clang 21 | RFC vectors, Wycheproof, ASan and UBSan, TSan, no `__int128`, timing: pass |
| macOS x86-64 (Rosetta) | RFC vectors, Wycheproof: pass |
| Linux arm64, GCC 13 | RFC vectors, Wycheproof, constant time, ASan and UBSan, TSan, timing: pass |
| Linux arm64, clang 18 | RFC vectors, Wycheproof, constant time, timing, differential fuzzer: pass |
| Windows | Not run |

The assembly of `x25519`, `geScalarMul`, `geEncode` and `scReduce` was read for Apple clang (arm64, x86-64) and
GCC 13 (arm64). Each conditional branch there is a loop counter or the stack check. The assembly of clang-cl was not
read.

# ORIGIN: blake2b-512-sodium

- repository: https://github.com/jedisct1/libsodium
- commit: 8524e1f3129409416e66cb27c921d44fb70b4c87
- license: ISC (LICENSE verbatim)
- files: libsodium's BLAKE2b (src/libsodium/crypto_generichash/blake2b/ref: blake2b-ref.c and the portable, SSSE3,
  SSE4.1 and AVX2 compression functions with their headers), its CPU probe (src/libsodium/sodium/runtime.c),
  src/libsodium/sodium/utils.c (sodium_memzero) and the public headers (src/libsodium/include), byte-identical,
  copied from this repository's secretstream-xchacha20poly1305 upstream (same commit);
  src/libsodium/include/sodium/version.h is the repository's builds/msvc/version.h

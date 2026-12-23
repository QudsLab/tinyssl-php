# TinySSL for PHP

TinySSL (Tiny Super Secure Layer): small post-quantum TLS 1.3 and crypto library, part of [NextSSL](https://github.com/QudsLab/NextSSL).

```
composer require qudslab/tinyssl
```

```php
use QudsLab\TinySSL\TinySSL;

$digest = TinySSL::hash('sha3-512', 'abc');
[$pk, $sk] = TinySSL::call('kem_keygen', 'ml-kem-1024', null);
[$ct, $ss] = TinySSL::call('kem_encaps', 'ml-kem-1024', null, $pk);
```

PHP 8.1+ with the FFI extension (`ffi.enable=1` for web requests, or `preload`). Linux x64/arm64 (glibc 2.39 and the libstdc++ of GCC 13 or newer, e.g. Ubuntu 24.04, Debian 13), Windows
x64/arm64, macOS arm64. The native libraries are inside the package, byte-identical to those in the GitHub release
`tinyssl-v0.0.3`; `TINYSSL_LIBRARY` points to one of your own. Every C function `nextssl_<name>` of the
[C ABI](https://github.com/QudsLab/NextSSL/blob/main/docs/bindings/c-abi.md) is `TinySSL::call('<name>', ...)`.

> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.

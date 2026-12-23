<?php

declare(strict_types=1);

namespace QudsLab\TinySSL;

use FFI;

/**
 * TinySSL (Tiny Super Secure Layer): small post-quantum TLS 1.3 and crypto library (PHP).
 * Loads the native library inside this package with PHP FFI and calls its C ABI; nothing is downloaded.
 *
 *     use QudsLab\TinySSL\TinySSL;
 *     $digest = TinySSL::hash('sha3-512', 'abc');
 *     [$pk, $sk] = TinySSL::call('kem_keygen', 'ml-kem-1024', null);
 *
 * Every C function nextssl_<name> is reachable as TinySSL::call('<name>', ...): string (or null) for
 * const char*, binary string for inputs, int for scalars. Outputs come back as an array in order.
 * Early development: not audited, not for production.
 */
final class TinySSL
{
    private const ERR_BAD_OUTPUT_LEN = 10;
    /** A session step consumes its handle on the C side: 1 MiB up front, never retried. */
    private const SESSION_OUT_CAP = 1 << 20;
    private const NO_RETRY = ['root_pake_start', 'root_pake_step', 'root_threshold_start', 'root_threshold_step'];

    /** @var array{version:string,release_url:string,signatures:array<string,list<string>>}|null */
    private static ?array $abi = null;

    /** @var array<string,FFI> */
    private static array $ffi = [];

    /** @return array{version:string,release_url:string,signatures:array<string,list<string>>} */
    private static function abi(): array
    {
        if (self::$abi === null) {
            $json = file_get_contents(__DIR__ . '/abi.json');
            self::$abi = json_decode((string) $json, true, 512, JSON_THROW_ON_ERROR);
        }
        return self::$abi;
    }

    public static function version(): string
    {
        return self::abi()['version'];
    }

    public static function platformName(): string
    {
        $os = ['Linux' => 'linux', 'Darwin' => 'macos', 'Windows' => 'windows'][PHP_OS_FAMILY] ?? null;
        $m = strtolower(php_uname('m'));
        $arch = ['x86_64' => 'x64', 'amd64' => 'x64', 'aarch64' => 'arm64', 'arm64' => 'arm64'][$m] ?? null;
        $p = "$os-$arch";
        if (!in_array($p, ['linux-x64', 'linux-arm64', 'windows-x64', 'windows-arm64', 'macos-arm64'], true)) {
            throw new \RuntimeException('tinyssl ' . self::version() . ": no library for " . PHP_OS_FAMILY . "/$m");
        }
        return $p;
    }

    /** Path of the native library inside this package (TINYSSL_LIBRARY names a library of your own instead). */
    public static function libraryPath(): string
    {
        $override = getenv('TINYSSL_LIBRARY');
        if ($override !== false && $override !== '') {
            return $override;
        }
        $plat = self::platformName();
        $lib = str_starts_with($plat, 'windows') ? 'tinyssl.dll'
            : (str_starts_with($plat, 'macos') ? 'libtinyssl.dylib' : 'libtinyssl.so');
        $path = __DIR__ . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . $plat . DIRECTORY_SEPARATOR . $lib;
        if (!is_file($path)) {
            throw new \RuntimeException("tinyssl: $path is missing from the package");
        }
        return $path;
    }

    /** @var array<string,array{0:string,1:array<string,string>}> parsed nextssl.h: typedefs, name => declaration */
    private static ?array $decls = null;

    /** @return array{0:string,1:array<string,string>} */
    private static function decls(): array
    {
        if (self::$decls === null) {
            $h = preg_replace('~^//.*$~m', '', (string) file_get_contents(__DIR__ . '/nextssl.h'));
            $parts = array_filter(array_map('trim', explode(';', (string) $h)), fn ($p) => $p !== '');
            $types = '';
            $fns = [];
            foreach ($parts as $p) {
                if (preg_match('/\bnextssl_(\w+)\s*\(/', $p, $m) && !str_starts_with($p, 'typedef')) {
                    $fns[$m[1]] = $p . ';';
                } else {
                    $types .= $p . ";\n";
                }
            }
            self::$decls = [$types, $fns];
        }
        return self::$decls;
    }

    /**
     * One FFI instance per C function: a library that lacks a function then fails only when that
     * function is called, and every CData passed to a function is created by the same instance.
     */
    private static function fn(string $name): FFI
    {
        $k = $name;
        if (!isset(self::$ffi[$k])) {
            [$types, $fns] = self::decls();
            if (!isset($fns[$name])) {
                throw new \InvalidArgumentException("tinyssl: unknown function nextssl_$name");
            }
            self::$ffi[$k] = FFI::cdef($types . $fns[$name], self::libraryPath());
        }
        return self::$ffi[$k];
    }

    /**
     * Call nextssl_<name>.
     *
     * @return list<string|int> outputs in signature order
     */
    public static function call(string $name, mixed ...$args): array
    {
        $sigs = self::abi()['signatures'];
        if (!isset($sigs[$name])) {
            throw new \InvalidArgumentException("tinyssl: unknown function nextssl_$name");
        }
        $codes = $sigs[$name];
        $ffi = self::fn($name);
        $caps = null;
        for ($attempt = 0; $attempt < 2; $attempt++) {
            $argv = [];
            $outs = [];
            $keep = [];
            $ai = 0;
            $oi = 0;
            foreach ($codes as $c) {
                switch ($c) {
                    case 'S':
                        $v = $args[$ai++] ?? null;
                        if ($v === null) {
                            $argv[] = null;
                            break;
                        }
                        $s = (string) $v;
                        $buf = $ffi->new('char[' . (strlen($s) + 1) . ']', false);
                        FFI::memcpy($buf, $s . "\0", strlen($s) + 1);
                        $keep[] = $buf;
                        $argv[] = $ffi->cast('char *', $buf);
                        break;
                    case 'I':
                        $b = (string) ($args[$ai++] ?? '');
                        $in = $ffi->new('struct nextssl_in');
                        if ($b !== '') {
                            $buf = $ffi->new('uint8_t[' . strlen($b) . ']', false);
                            FFI::memcpy($buf, $b, strlen($b));
                            $keep[] = $buf;
                            $in->ptr = $ffi->cast('const uint8_t *', $buf);
                        }
                        $in->len = strlen($b);
                        $keep[] = $in;
                        $argv[] = FFI::addr($in);
                        break;
                    case 'O':
                        $cap = $caps[$oi] ?? (in_array($name, self::NO_RETRY, true) ? self::SESSION_OUT_CAP : 4096);
                        $oi++;
                        $buf = $ffi->new('uint8_t[' . max($cap, 1) . ']', false);
                        $out = $ffi->new('struct nextssl_out');
                        $out->ptr = $ffi->cast('uint8_t *', $buf);
                        $out->cap = $cap;
                        $out->len = 0;
                        $keep[] = $buf;
                        $outs[] = ['O', $out, $buf];
                        $argv[] = FFI::addr($out);
                        break;
                    case 'P64':
                    case 'P32':
                    case 'PZ':
                        $t = ['P64' => 'uint64_t', 'P32' => 'uint32_t', 'PZ' => 'size_t'][$c];
                        $p = $ffi->new($t);
                        $outs[] = [$c, $p, null];
                        $argv[] = FFI::addr($p);
                        break;
                    default:
                        $argv[] = (int) ($args[$ai++] ?? 0);
                }
            }
            if ($ai !== count($args)) {
                self::free($keep);
                throw new \ArgumentCountError("nextssl_$name: " . count($args) . " argument(s) given, $ai used");
            }
            $rc = $ffi->{'nextssl_' . $name}(...$argv);
            if ($name === 'abi_version') {
                self::free($keep);
                return [(int) $rc];
            }
            if ($rc === self::ERR_BAD_OUTPUT_LEN && $caps === null && !in_array($name, self::NO_RETRY, true)) {
                $caps = [];
                foreach ($outs as [$k, $o]) {
                    if ($k === 'O') {
                        $caps[] = max((int) $o->len, (int) $o->cap);
                    }
                }
                self::free($keep);
                continue;
            }
            if ($rc !== 0) {
                self::free($keep);
                throw new TinySSLException((int) $rc, (string) self::fn('error_message')->nextssl_error_message($rc));
            }
            $res = [];
            foreach ($outs as [$k, $o, $buf]) {
                $res[] = $k === 'O' ? FFI::string($buf, (int) $o->len) : (int) $o->cdata;
            }
            self::free($keep);
            return $res;
        }
        throw new TinySSLException(self::ERR_BAD_OUTPUT_LEN, 'output buffer too small');
    }

    /** @param list<mixed> $keep */
    private static function free(array $keep): void
    {
        foreach ($keep as $k) {
            if ($k instanceof FFI\CData && FFI::typeof($k)->getKind() === FFI\CType::TYPE_ARRAY) {
                FFI::free($k);
            }
        }
    }

    /** Digest of $data with a safe/standard hash algorithm (binary string). */
    public static function hash(string $alg, string $data, ?string $params = null): string
    {
        return (string) self::call('hash_with', $alg, $params, $data)[0];
    }

    /** @return list<array<string,mixed>> every algorithm of the library */
    public static function algorithms(?string $kind = null): array
    {
        $j = json_decode((string) self::call('algorithms_json', $kind)[0], true, 512, JSON_THROW_ON_ERROR);
        return $j['algorithms'];
    }
}

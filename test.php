<?php
// Smoke test: php -d ffi.enable=1 test.php (in the package), or with a Composer autoloader as the first argument
if (isset($argv[1])) {
    require $argv[1];
} else {
    require __DIR__ . '/src/TinySSLException.php';
    require __DIR__ . '/src/TinySSL.php';
}
use QudsLab\TinySSL\TinySSL;
use QudsLab\TinySSL\TinySSLException;
$h = bin2hex(TinySSL::hash('sha3-512', 'abc'));
if (!str_starts_with($h, 'b751850b1a57168a5693cd924b6b096e')) { fwrite(STDERR, "sha3-512: $h\n"); exit(1); }
[$pk, $sk] = TinySSL::call('kem_keygen', 'ml-kem-1024', null);
[$ct, $ss] = TinySSL::call('kem_encaps', 'ml-kem-1024', null, $pk);
[$ss2] = TinySSL::call('kem_decaps', 'ml-kem-1024', null, $sk, $ct);
if ($ss !== $ss2 || strlen($ss) !== 32) { fwrite(STDERR, "ml-kem-1024: differ\n"); exit(1); }
try { TinySSL::hash('no-such-algorithm', ''); fwrite(STDERR, "no error\n"); exit(1); } catch (TinySSLException $e) {}
if (TinySSL::version() !== '0.0.3') { fwrite(STDERR, 'version ' . TinySSL::version() . "\n"); exit(1); }
echo 'TinySSL ', TinySSL::version(), ' for PHP ok: ', count(TinySSL::algorithms()), " algorithms\n";

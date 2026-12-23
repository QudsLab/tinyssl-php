<?php

declare(strict_types=1);

namespace QudsLab\TinySSL;

/** A non-zero return code of a TinySSL call. */
final class TinySSLException extends \RuntimeException
{
    public function __construct(int $code, string $message)
    {
        parent::__construct("tinyssl error $code: $message", $code);
    }
}

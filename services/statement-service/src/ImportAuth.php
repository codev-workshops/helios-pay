<?php

declare(strict_types=1);

namespace Helios\StatementService;

/**
 * Bearer-token check for remittance imports. Apache enforces the same token
 * before PHP parses the request body; this is the in-application backstop.
 */
final class ImportAuth
{
    public static function isAuthorized(?string $authorizationHeader, string|false|null $expectedToken): bool
    {
        if (!is_string($expectedToken) || $expectedToken === '' || $authorizationHeader === null) {
            return false;
        }

        return hash_equals('Bearer ' . $expectedToken, $authorizationHeader);
    }
}

<?php

declare(strict_types=1);

namespace Helios\StatementService;

/**
 * Verifies partner bearer tokens: HS256 JWTs signed with HELIOS_JWT_SECRET,
 * audience "helios-statement", carrying the partner identity in the "partner"
 * claim. The partner a request acts for comes only from a verified token.
 */
final class PartnerAuth
{
    public const AUDIENCE = 'helios-statement';
    private const PARTNER_PATTERN = '/^[a-z0-9][a-z0-9_-]{0,63}$/';

    private string $secret;

    public function __construct(?string $secret = null)
    {
        $this->secret = $secret ?? (string) (getenv('HELIOS_JWT_SECRET') ?: '');
    }

    /**
     * Returns the authenticated partner reference, or null when the
     * Authorization header is missing, malformed, unsigned, expired or not
     * meant for this service.
     */
    public function partnerFromAuthorization(?string $authorization, ?int $now = null): ?string
    {
        if ($this->secret === '' || $authorization === null) {
            return null;
        }

        if (!preg_match('/^Bearer\s+([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/', trim($authorization), $m)) {
            return null;
        }

        [$headerB64, $payloadB64, $signatureB64] = explode('.', $m[1]);

        $header = json_decode((string) self::base64UrlDecode($headerB64), true);
        if (!is_array($header) || ($header['alg'] ?? null) !== 'HS256') {
            return null;
        }

        $expected = hash_hmac('sha256', $headerB64 . '.' . $payloadB64, $this->secret, true);
        $signature = self::base64UrlDecode($signatureB64);
        if ($signature === null || !hash_equals($expected, $signature)) {
            return null;
        }

        $claims = json_decode((string) self::base64UrlDecode($payloadB64), true);
        if (!is_array($claims)) {
            return null;
        }

        $audience = $claims['aud'] ?? null;
        $audiences = is_array($audience) ? $audience : [$audience];
        if (!in_array(self::AUDIENCE, $audiences, true)) {
            return null;
        }

        $now ??= time();
        if (!is_int($claims['exp'] ?? null) || $claims['exp'] <= $now) {
            return null;
        }
        if (isset($claims['nbf']) && (!is_int($claims['nbf']) || $claims['nbf'] > $now)) {
            return null;
        }

        $partner = $claims['partner'] ?? null;
        if (!is_string($partner) || !preg_match(self::PARTNER_PATTERN, $partner)) {
            return null;
        }

        return $partner;
    }

    /** Mints a partner token; used by tests and local tooling. */
    public function issue(string $partner, int $ttlSeconds = 3600, ?int $now = null): string
    {
        $now ??= time();
        $headerB64 = self::base64UrlEncode((string) json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
        $payloadB64 = self::base64UrlEncode((string) json_encode([
            'partner' => $partner,
            'aud' => self::AUDIENCE,
            'iat' => $now,
            'exp' => $now + $ttlSeconds,
        ]));
        $signature = hash_hmac('sha256', $headerB64 . '.' . $payloadB64, $this->secret, true);

        return $headerB64 . '.' . $payloadB64 . '.' . self::base64UrlEncode($signature);
    }

    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $data): ?string
    {
        $decoded = base64_decode(strtr($data, '-_', '+/'), true);

        return $decoded === false ? null : $decoded;
    }
}

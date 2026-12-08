<?php

declare(strict_types=1);

namespace Helios\StatementService;

/**
 * Fixed-window, per-partner limit on remittance imports, kept on disk next to
 * the remittance records so it holds across Apache workers.
 */
final class ImportRateLimiter
{
    private string $dir;
    private int $limit;
    private int $windowSeconds;

    public function __construct(?string $dataDir = null, ?int $limit = null, ?int $windowSeconds = null)
    {
        $dataDir ??= getenv('STATEMENT_DATA_DIR') ?: __DIR__ . '/../data';
        $this->dir = rtrim($dataDir, '/') . '/ratelimit';
        $this->limit = max(1, $limit ?? (int) (getenv('STATEMENT_IMPORT_LIMIT') ?: 20));
        $this->windowSeconds = max(1, $windowSeconds ?? (int) (getenv('STATEMENT_IMPORT_WINDOW_SECONDS') ?: 3600));

        if (!is_dir($this->dir)) {
            mkdir($this->dir, 0o775, true);
        }
    }

    /**
     * Records one import attempt for the partner. Returns 0 when allowed, or
     * the number of seconds until the partner may import again.
     */
    public function hit(string $partnerRef, ?int $now = null): int
    {
        $now ??= time();
        $handle = fopen($this->dir . '/' . hash('sha256', $partnerRef) . '.json', 'c+');
        if ($handle === false) {
            return $this->windowSeconds;
        }

        try {
            flock($handle, LOCK_EX);
            $state = json_decode((string) stream_get_contents($handle), true);
            $windowStart = is_array($state) ? (int) ($state['windowStart'] ?? 0) : 0;
            $count = is_array($state) ? (int) ($state['count'] ?? 0) : 0;

            if ($now - $windowStart >= $this->windowSeconds) {
                $windowStart = $now;
                $count = 0;
            }

            if ($count >= $this->limit) {
                return max(1, $windowStart + $this->windowSeconds - $now);
            }

            ftruncate($handle, 0);
            rewind($handle);
            fwrite($handle, (string) json_encode(['windowStart' => $windowStart, 'count' => $count + 1]));
            fflush($handle);

            return 0;
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }
}

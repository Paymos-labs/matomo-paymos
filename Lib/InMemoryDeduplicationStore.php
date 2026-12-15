<?php

/**
 * PaymosPayments for Matomo 5
 *
 * @link    https://paymos.io/docs/overview
 * @license https://www.gnu.org/licenses/gpl-3.0.html GPL v3 or later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace Piwik\Plugins\PaymosPayments\Lib;

/**
 * Bounded in-memory idempotency store for webhook event_id deduplication.
 *
 * Evicts expired keys first and oldest keys once maxEntries is reached so
 * memory consumption remains strictly bounded.
 */
final class InMemoryDeduplicationStore implements DeduplicationStore
{
    /** @var array<string, int> Map of normalized key => expiry unix timestamp */
    private array $entries = [];

    private int $maxEntries;

    public function __construct(int $maxEntries = 10000)
    {
        if ($maxEntries < 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_store_capacity',
                'Invalid Deduplication Store Capacity',
                'Deduplication store maxEntries must be a positive integer.'
            );
        }

        $this->maxEntries = $maxEntries;
    }

    public function has(string $key, ?int $now = null): bool
    {
        $normalized = self::normalizeKey($key);
        $current = $now ?? time();
        $this->pruneExpired($current);

        return isset($this->entries[$normalized]) && $this->entries[$normalized] > $current;
    }

    public function claim(string $key, int $ttlSeconds = 604800, ?int $now = null): bool
    {
        if ($ttlSeconds < 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_dedup_ttl',
                'Invalid Deduplication TTL',
                'Deduplication TTL must be a positive integer in seconds.'
            );
        }

        $normalized = self::normalizeKey($key);
        $current = $now ?? time();
        $this->pruneExpired($current);

        if (isset($this->entries[$normalized]) && $this->entries[$normalized] > $current) {
            return false;
        }

        while (count($this->entries) >= $this->maxEntries) {
            $oldestKey = array_key_first($this->entries);
            if ($oldestKey === null) {
                break;
            }
            unset($this->entries[$oldestKey]);
        }

        $this->entries[$normalized] = $current + $ttlSeconds;

        return true;
    }

    public function release(string $key): void
    {
        $normalized = self::normalizeKey($key);
        unset($this->entries[$normalized]);
    }

    public function count(): int
    {
        return count($this->entries);
    }

    private function pruneExpired(int $now): void
    {
        foreach ($this->entries as $entryKey => $expiresAt) {
            if ($expiresAt <= $now) {
                unset($this->entries[$entryKey]);
            }
        }
    }

    private static function normalizeKey(string $key): string
    {
        $clean = trim($key);
        if ($clean === '' || preg_match('/[\x00-\x1F\x7F]/', $clean) === 1 || strlen($clean) > 256) {
            throw PaymosException::fromCode(
                400,
                'invalid_dedup_key',
                'Invalid Deduplication Key',
                'Deduplication key must be a non-empty string up to 256 bytes without control characters.'
            );
        }

        return hash('sha256', $clean);
    }
}

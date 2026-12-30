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
    /** @var array<string, array{state:'in_progress'|'committed', expires_at:int, owner:?string}> */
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

        return isset($this->entries[$normalized]) && $this->entries[$normalized]['expires_at'] > $current;
    }

    public function claim(string $key, int $ttlSeconds = self::DEFAULT_COMMIT_TTL_SECONDS, ?int $now = null): bool
    {
        self::assertPositiveTtl($ttlSeconds);

        $normalized = self::normalizeKey($key);
        $current = $now ?? time();
        $this->pruneExpired($current);

        if (isset($this->entries[$normalized]) && $this->entries[$normalized]['expires_at'] > $current) {
            return false;
        }

        $this->evictIfFull();
        $this->entries[$normalized] = [
            'state' => self::STATUS_COMMITTED,
            'expires_at' => $current + $ttlSeconds,
            'owner' => null,
        ];

        return true;
    }

    public function acquire(
        string $key,
        int $leaseSeconds = self::DEFAULT_LEASE_SECONDS,
        ?int $now = null
    ): array {
        self::assertPositiveTtl($leaseSeconds);

        $normalized = self::normalizeKey($key);
        $current = $now ?? time();
        $this->pruneExpired($current);

        if (isset($this->entries[$normalized]) && $this->entries[$normalized]['expires_at'] > $current) {
            $state = $this->entries[$normalized]['state'] === self::STATUS_COMMITTED
                ? self::STATUS_COMMITTED
                : self::STATUS_IN_PROGRESS;

            return ['status' => $state, 'token' => null];
        }

        $this->evictIfFull();
        $ownerToken = bin2hex(random_bytes(16));
        $this->entries[$normalized] = [
            'state' => self::STATUS_IN_PROGRESS,
            'expires_at' => $current + $leaseSeconds,
            'owner' => $ownerToken,
        ];

        return ['status' => self::STATUS_ACQUIRED, 'token' => $ownerToken];
    }

    public function commit(
        string $key,
        string $ownerToken,
        int $ttlSeconds = self::DEFAULT_COMMIT_TTL_SECONDS,
        ?int $now = null
    ): bool {
        self::assertPositiveTtl($ttlSeconds);
        if ($ownerToken === '') {
            return false;
        }

        $normalized = self::normalizeKey($key);
        $current = $now ?? time();

        if (isset($this->entries[$normalized])) {
            $existing = $this->entries[$normalized];
            if ($existing['state'] === self::STATUS_COMMITTED && $existing['expires_at'] > $current) {
                return is_string($existing['owner']) && hash_equals($existing['owner'], $ownerToken);
            }
            if (
                $existing['state'] === self::STATUS_IN_PROGRESS
                && $existing['expires_at'] > $current
                && (!is_string($existing['owner']) || !hash_equals($existing['owner'], $ownerToken))
            ) {
                return false;
            }
        }

        $this->pruneExpired($current);
        if (!isset($this->entries[$normalized])) {
            $this->evictIfFull();
        }
        $this->entries[$normalized] = [
            'state' => self::STATUS_COMMITTED,
            'expires_at' => $current + $ttlSeconds,
            'owner' => $ownerToken,
        ];

        return true;
    }

    public function release(string $key, ?string $ownerToken = null): void
    {
        $normalized = self::normalizeKey($key);
        if (!isset($this->entries[$normalized])) {
            return;
        }
        if ($ownerToken === null) {
            unset($this->entries[$normalized]);

            return;
        }

        $existing = $this->entries[$normalized];
        if (
            $existing['state'] === self::STATUS_IN_PROGRESS
            && is_string($existing['owner'])
            && hash_equals($existing['owner'], $ownerToken)
        ) {
            unset($this->entries[$normalized]);
        }
    }

    public function count(): int
    {
        return count($this->entries);
    }

    private function evictIfFull(): void
    {
        while (count($this->entries) >= $this->maxEntries) {
            $oldestKey = array_key_first($this->entries);
            if ($oldestKey === null) {
                break;
            }
            unset($this->entries[$oldestKey]);
        }
    }

    private function pruneExpired(int $now): void
    {
        foreach ($this->entries as $entryKey => $entry) {
            if ($entry['expires_at'] <= $now) {
                unset($this->entries[$entryKey]);
            }
        }
    }

    private static function assertPositiveTtl(int $ttlSeconds): void
    {
        if ($ttlSeconds < 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_dedup_ttl',
                'Invalid Deduplication TTL',
                'Deduplication TTL must be a positive integer in seconds.'
            );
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

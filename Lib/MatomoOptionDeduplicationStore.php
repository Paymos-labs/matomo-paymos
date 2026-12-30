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
 * Matomo Option-table backed bounded deduplication store with Concurrency Lock protection.
 *
 * Uses \Piwik\Option::get() / \Piwik\Option::set() and \Piwik\Concurrency\Lock around
 * read-modify-write mutations (`claim()` and `release()`) when running inside Matomo 5,
 * or injectable reader/writer/lock callables for isolated unit testing.
 */
final class MatomoOptionDeduplicationStore implements DeduplicationStore
{
    public const DEFAULT_OPTION_NAME = 'PaymosPayments.ProcessedWebhookEvents';

    private string $optionName;
    private int $maxEntries;

    /** @var callable(string): (string|false) */
    private $reader;

    /** @var callable(string, string): void */
    private $writer;

    /** @var callable(): object|null */
    private $lockFactory;

    /**
     * @param callable(string): (string|false)|null $reader
     * @param callable(string, string): void|null   $writer
     * @param callable(): object|null               $lockFactory Optional factory returning a lock object with acquireLock(string, int): bool and unlock(): mixed
     */
    public function __construct(
        string $optionName = self::DEFAULT_OPTION_NAME,
        int $maxEntries = 2000,
        ?callable $reader = null,
        ?callable $writer = null,
        ?callable $lockFactory = null
    ) {
        $cleanName = trim($optionName);
        if ($cleanName === '' || preg_match('/^[A-Za-z0-9_.-]{3,128}$/', $cleanName) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_option_name',
                'Invalid Option Name',
                'Matomo option name must be 3-128 safe identifier characters.'
            );
        }
        if ($maxEntries < 1 || $maxEntries > 10000) {
            throw PaymosException::fromCode(
                400,
                'invalid_store_capacity',
                'Invalid Deduplication Store Capacity',
                'Matomo option deduplication store capacity must be between 1 and 10000.'
            );
        }

        $this->optionName = $cleanName;
        $this->maxEntries = $maxEntries;
        $this->reader = $reader ?? static function (string $name): string|false {
            if (!class_exists('\Piwik\Option')) {
                return false;
            }
            if (method_exists('\Piwik\Option', 'clearCachedOption')) {
                \Piwik\Option::clearCachedOption($name);
            }

            /** @var string|false $value */
            $value = \Piwik\Option::get($name);

            return $value;
        };
        $this->writer = $writer ?? static function (string $name, string $value): void {
            if (class_exists('\Piwik\Option')) {
                \Piwik\Option::set($name, $value);
            }
        };
        $this->lockFactory = $lockFactory;
    }

    public function has(string $key, ?int $now = null): bool
    {
        $normalized = self::normalizeKey($key);
        $current = $now ?? time();
        $entries = $this->loadPruned($current);

        return isset($entries[$normalized]) && $entries[$normalized]['expires_at'] > $current;
    }

    public function claim(string $key, int $ttlSeconds = self::DEFAULT_COMMIT_TTL_SECONDS, ?int $now = null): bool
    {
        self::assertPositiveTtl($ttlSeconds);

        $normalized = self::normalizeKey($key);
        $current = $now ?? time();

        return $this->withLock(function () use ($normalized, $ttlSeconds, $current): bool {
            $entries = $this->loadPruned($current);

            if (isset($entries[$normalized]) && $entries[$normalized]['expires_at'] > $current) {
                return false;
            }

            $this->evictIfFull($entries);
            $entries[$normalized] = [
                'state' => self::STATUS_COMMITTED,
                'expires_at' => $current + $ttlSeconds,
                'owner' => null,
            ];
            $this->persist($entries);

            return true;
        });
    }

    public function acquire(
        string $key,
        int $leaseSeconds = self::DEFAULT_LEASE_SECONDS,
        ?int $now = null
    ): array {
        self::assertPositiveTtl($leaseSeconds);

        $normalized = self::normalizeKey($key);
        $current = $now ?? time();

        return $this->withLock(function () use ($normalized, $leaseSeconds, $current): array {
            $entries = $this->loadPruned($current);

            if (isset($entries[$normalized]) && $entries[$normalized]['expires_at'] > $current) {
                $state = $entries[$normalized]['state'] === self::STATUS_COMMITTED
                    ? self::STATUS_COMMITTED
                    : self::STATUS_IN_PROGRESS;

                return ['status' => $state, 'token' => null];
            }

            $this->evictIfFull($entries);
            $ownerToken = bin2hex(random_bytes(16));
            $entries[$normalized] = [
                'state' => self::STATUS_IN_PROGRESS,
                'expires_at' => $current + $leaseSeconds,
                'owner' => $ownerToken,
            ];
            $this->persist($entries);

            return ['status' => self::STATUS_ACQUIRED, 'token' => $ownerToken];
        });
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

        return $this->withLock(function () use ($normalized, $ownerToken, $ttlSeconds, $current): bool {
            $all = $this->loadPruned(0);
            if (isset($all[$normalized])) {
                $existing = $all[$normalized];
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

            $entries = [];
            foreach ($all as $k => $entry) {
                if ($entry['expires_at'] > $current) {
                    $entries[$k] = $entry;
                }
            }
            if (!isset($entries[$normalized])) {
                $this->evictIfFull($entries);
            }
            $entries[$normalized] = [
                'state' => self::STATUS_COMMITTED,
                'expires_at' => $current + $ttlSeconds,
                'owner' => $ownerToken,
            ];
            $this->persist($entries);

            return true;
        });
    }

    public function release(string $key, ?string $ownerToken = null): void
    {
        $normalized = self::normalizeKey($key);

        $this->withLock(function () use ($normalized, $ownerToken): void {
            $entries = $this->loadPruned(0);
            if (!array_key_exists($normalized, $entries)) {
                return;
            }
            if ($ownerToken !== null) {
                $existing = $entries[$normalized];
                if (
                    $existing['state'] !== self::STATUS_IN_PROGRESS
                    || !is_string($existing['owner'])
                    || !hash_equals($existing['owner'], $ownerToken)
                ) {
                    return;
                }
            }
            unset($entries[$normalized]);
            $this->persist($entries);
        });
    }

    public function count(): int
    {
        return count($this->loadPruned(time()));
    }

    /**
     * Execute a read-modify-write callback guarded by Matomo's \Piwik\Concurrency\Lock
     * (or an injected lock object in tests) so concurrent webhook retries cannot race.
     *
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    private function withLock(callable $callback): mixed
    {
        $lock = $this->resolveLock();
        if ($lock === null) {
            return $callback();
        }

        if (method_exists($lock, 'execute')) {
            $callbackEntered = false;
            try {
                return $lock->execute($this->optionName, static function () use ($callback, &$callbackEntered): mixed {
                    $callbackEntered = true;

                    return $callback();
                });
            } catch (\Throwable $e) {
                if ($callbackEntered) {
                    throw $e;
                }
                throw PaymosException::fromCode(
                    503,
                    'dedup_lock_unavailable',
                    'Service Unavailable',
                    'Unable to acquire webhook deduplication lock.',
                    null,
                    null,
                    $e
                );
            }
        }

        $acquired = false;
        if (method_exists($lock, 'acquireLock')) {
            $acquired = (bool) $lock->acquireLock($this->optionName, 15);
        }
        if (!$acquired) {
            throw PaymosException::fromCode(
                503,
                'dedup_lock_unavailable',
                'Service Unavailable',
                'Unable to acquire webhook deduplication lock.'
            );
        }

        try {
            return $callback();
        } finally {
            if (method_exists($lock, 'unlock')) {
                $lock->unlock();
            }
        }
    }

    private function resolveLock(): ?object
    {
        if ($this->lockFactory !== null) {
            return ($this->lockFactory)();
        }

        if (
            class_exists('\Piwik\Concurrency\Lock')
            && class_exists('\Piwik\Container\StaticContainer')
            && interface_exists('\Piwik\Concurrency\LockBackend')
        ) {
            try {
                $backend = \Piwik\Container\StaticContainer::get(\Piwik\Concurrency\LockBackend::class);
                if (is_object($backend)) {
                    return new \Piwik\Concurrency\Lock($backend, 'PaymosPayments.Dedup.', 15);
                }
            } catch (\Throwable) {
                return null;
            }
        }

        return null;
    }

    /**
     * @param array<string, array{state:'in_progress'|'committed', expires_at:int, owner:?string}> $entries
     */
    private function evictIfFull(array &$entries): void
    {
        while (count($entries) >= $this->maxEntries) {
            $oldestKey = array_key_first($entries);
            if ($oldestKey === null) {
                break;
            }
            unset($entries[$oldestKey]);
        }
    }

    /**
     * @return array<string, array{state:'in_progress'|'committed', expires_at:int, owner:?string}>
     */
    private function loadPruned(int $now): array
    {
        $raw = ($this->reader)($this->optionName);
        if (!is_string($raw) || trim($raw) === '') {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 6, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!is_array($decoded) || array_is_list($decoded)) {
            return [];
        }

        $clean = [];
        foreach ($decoded as $hashKey => $value) {
            if (!is_string($hashKey) || preg_match('/^[0-9a-f]{64}$/', $hashKey) !== 1) {
                continue;
            }

            // Backward compatibility: legacy bare integer expiry values are treated as committed.
            if (is_int($value)) {
                if ($value > $now) {
                    $clean[$hashKey] = [
                        'state' => self::STATUS_COMMITTED,
                        'expires_at' => $value,
                        'owner' => null,
                    ];
                }
                continue;
            }

            if (
                is_array($value)
                && isset($value['state'], $value['expires_at'])
                && ($value['state'] === self::STATUS_IN_PROGRESS || $value['state'] === self::STATUS_COMMITTED)
                && is_int($value['expires_at'])
                && $value['expires_at'] > $now
            ) {
                $owner = isset($value['owner']) && is_string($value['owner']) && $value['owner'] !== ''
                    ? $value['owner']
                    : null;
                $clean[$hashKey] = [
                    'state' => $value['state'],
                    'expires_at' => $value['expires_at'],
                    'owner' => $owner,
                ];
            }
        }

        return $clean;
    }

    /**
     * @param array<string, array{state:'in_progress'|'committed', expires_at:int, owner:?string}> $entries
     */
    private function persist(array $entries): void
    {
        $encoded = json_encode($entries, JSON_THROW_ON_ERROR);
        ($this->writer)($this->optionName, $encoded);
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

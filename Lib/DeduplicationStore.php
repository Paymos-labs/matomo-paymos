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
 * Two-phase commit-aware idempotency store interface for deduplicating verified Paymos webhook
 * deliveries by event_id.
 *
 * Lifecycle:
 * - acquire() creates a short-lived `in_progress` lease with a random owner token.
 *   Concurrent retries observing `in_progress` MUST return HTTP 409 (retryable) rather than 200 duplicate.
 * - commit() promotes an owner-held `in_progress` lease to `committed` with the full 7-day TTL.
 *   Retries observing `committed` return HTTP 200 `duplicate`.
 * - release() removes an `in_progress` lease on processing failure. When $ownerToken is provided,
 *   release is strictly owner-fenced so a stalled worker never deletes another worker's lease or a committed record.
 */
interface DeduplicationStore
{
    public const STATUS_ACQUIRED = 'acquired';
    public const STATUS_IN_PROGRESS = 'in_progress';
    public const STATUS_COMMITTED = 'committed';

    public const DEFAULT_LEASE_SECONDS = 60;
    public const DEFAULT_COMMIT_TTL_SECONDS = 604800;

    /**
     * Check whether a deduplication key is currently active (in_progress or committed, not expired).
     */
    public function has(string $key, ?int $now = null): bool;

    /**
     * Legacy single-phase atomic claim (records key as committed for $ttlSeconds).
     *
     * @return bool True if newly claimed; false if already active (in_progress or committed) within TTL.
     */
    public function claim(string $key, int $ttlSeconds = self::DEFAULT_COMMIT_TTL_SECONDS, ?int $now = null): bool;

    /**
     * Phase 1: Atomically acquire a short-lived `in_progress` lease for $key.
     *
     * @return array{status:'acquired'|'in_progress'|'committed', token:?string}
     */
    public function acquire(
        string $key,
        int $leaseSeconds = self::DEFAULT_LEASE_SECONDS,
        ?int $now = null
    ): array;

    /**
     * Phase 2: Promote an owner-held `in_progress` lease to `committed` with full TTL (default 7 days).
     *
     * @return bool True if committed; false if another worker now owns the lease or committed the key.
     */
    public function commit(
        string $key,
        string $ownerToken,
        int $ttlSeconds = self::DEFAULT_COMMIT_TTL_SECONDS,
        ?int $now = null
    ): bool;

    /**
     * Release a previously acquired deduplication key (used when downstream tracking fails
     * so Paymos webhook retries can re-process the delivery).
     *
     * When $ownerToken is provided, release is strictly owner-fenced: only an `in_progress`
     * entry matching $ownerToken is removed (never deletes another worker's lease or a committed entry).
     */
    public function release(string $key, ?string $ownerToken = null): void;

    /**
     * Return the number of currently tracked entries.
     */
    public function count(): int;
}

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
 * Idempotency store interface for deduplicating verified Paymos webhook deliveries by event_id.
 */
interface DeduplicationStore
{
    /**
     * Check whether a deduplication key is currently active (not expired).
     */
    public function has(string $key, ?int $now = null): bool;

    /**
     * Atomically record a deduplication key if absent or expired.
     *
     * @return bool True if newly claimed; false if already processed within TTL.
     */
    public function claim(string $key, int $ttlSeconds = 604800, ?int $now = null): bool;

    /**
     * Release a previously claimed deduplication key (used when downstream tracking fails
     * so Paymos webhook retries can re-process the delivery).
     */
    public function release(string $key): void;

    /**
     * Return the number of currently tracked entries.
     */
    public function count(): int;
}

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
 * Matomo Option-table backed bounded deduplication store.
 *
 * Uses \Piwik\Option::get() and \Piwik\Option::set() when running inside Matomo 5,
 * or injectable reader/writer callables for isolated unit testing.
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

    /**
     * @param callable(string): (string|false)|null $reader
     * @param callable(string, string): void|null   $writer
     */
    public function __construct(
        string $optionName = self::DEFAULT_OPTION_NAME,
        int $maxEntries = 2000,
        ?callable $reader = null,
        ?callable $writer = null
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

            /** @var string|false $value */
            $value = \Piwik\Option::get($name);

            return $value;
        };
        $this->writer = $writer ?? static function (string $name, string $value): void {
            if (class_exists('\Piwik\Option')) {
                \Piwik\Option::set($name, $value);
            }
        };
    }

    public function has(string $key, ?int $now = null): bool
    {
        $normalized = self::normalizeKey($key);
        $current = $now ?? time();
        $entries = $this->loadPruned($current);

        return isset($entries[$normalized]) && $entries[$normalized] > $current;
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
        $entries = $this->loadPruned($current);

        if (isset($entries[$normalized]) && $entries[$normalized] > $current) {
            return false;
        }

        while (count($entries) >= $this->maxEntries) {
            $oldestKey = array_key_first($entries);
            if ($oldestKey === null) {
                break;
            }
            unset($entries[$oldestKey]);
        }

        $entries[$normalized] = $current + $ttlSeconds;
        $this->persist($entries);

        return true;
    }

    public function count(): int
    {
        return count($this->loadPruned(time()));
    }

    /**
     * @return array<string, int>
     */
    private function loadPruned(int $now): array
    {
        $raw = ($this->reader)($this->optionName);
        if (!is_string($raw) || trim($raw) === '') {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 4, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        if (!is_array($decoded) || array_is_list($decoded)) {
            return [];
        }

        $clean = [];
        foreach ($decoded as $hashKey => $expiresAt) {
            if (
                is_string($hashKey)
                && preg_match('/^[0-9a-f]{64}$/', $hashKey) === 1
                && is_int($expiresAt)
                && $expiresAt > $now
            ) {
                $clean[$hashKey] = $expiresAt;
            }
        }

        return $clean;
    }

    /**
     * @param array<string, int> $entries
     */
    private function persist(array $entries): void
    {
        $encoded = json_encode($entries, JSON_THROW_ON_ERROR);
        ($this->writer)($this->optionName, $encoded);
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

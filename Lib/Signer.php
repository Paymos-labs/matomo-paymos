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
 * Canonical Paymos Merchant API HMAC-SHA256 request signer.
 *
 * Canonical string format:
 *   {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}
 *
 * When the request has no body (empty string), body_hash is "" (EMPTY STRING),
 * never sha256("").
 */
final class Signer
{
    /**
     * Build a canonical RFC 3986 query string with sorted keys and sorted repeated values.
     *
     * @param array<string, scalar|list<scalar>|null> $params
     */
    public static function buildCanonicalQuery(array $params): string
    {
        if ($params === []) {
            return '';
        }

        $normalized = [];
        foreach ($params as $key => $value) {
            if ($value === null) {
                continue;
            }
            $strKey = (string) $key;
            if (is_array($value)) {
                $values = [];
                foreach ($value as $item) {
                    if ($item !== null) {
                        $values[] = is_bool($item) ? ($item ? 'true' : 'false') : (string) $item;
                    }
                }
                if ($values !== []) {
                    sort($values, SORT_STRING);
                    $normalized[$strKey] = $values;
                }
            } else {
                $normalized[$strKey] = [is_bool($value) ? ($value ? 'true' : 'false') : (string) $value];
            }
        }

        if ($normalized === []) {
            return '';
        }

        ksort($normalized, SORT_STRING);
        $pairs = [];
        foreach ($normalized as $key => $values) {
            $encodedKey = rawurlencode($key);
            foreach ($values as $item) {
                $pairs[] = $encodedKey . '=' . rawurlencode($item);
            }
        }

        return '?' . implode('&', $pairs);
    }

    /**
     * Compute the canonical body hash: lowercase hex SHA-256 of exact UTF-8 body bytes,
     * or empty string ("") when there is no body.
     */
    public static function hashBody(string $body): string
    {
        return $body === '' ? '' : hash('sha256', $body);
    }

    /**
     * Build the exact string-to-sign for Paymos Merchant API requests.
     */
    public static function canonicalString(
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): string {
        if (preg_match('/[\x00-\x1F\x7F]/', $timestamp) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_timestamp',
                'Invalid Request Timestamp',
                'Request timestamp must not contain control characters.'
            );
        }
        $cleanTimestamp = trim($timestamp);
        if (
            preg_match('/^[1-9][0-9]*$/', $cleanTimestamp) !== 1
            || filter_var($cleanTimestamp, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]) === false
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_timestamp',
                'Invalid Request Timestamp',
                'Request timestamp must be a positive Unix epoch integer in seconds without leading zeros.'
            );
        }

        $cleanMethod = strtoupper(trim($method));
        if (preg_match('/^[A-Z]{3,10}$/', $cleanMethod) !== 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_method',
                'Invalid HTTP Method',
                'HTTP method must consist of ASCII uppercase letters.'
            );
        }

        if (
            $path === ''
            || !str_starts_with($path, '/')
            || str_contains($path, '?')
            || str_contains($path, '#')
            || preg_match('/[\x00-\x1F\x7F\s\\\\]/', $path) === 1
            || preg_match('#(?:^|/)\.\.?(?:/|$)#', $path) === 1
            || preg_match('/%(?:2e|2f|5c|00|0a|0d)/i', $path) === 1
        ) {
            throw PaymosException::fromCode(
                400,
                'invalid_path',
                'Invalid Request Path',
                'Request path must start with "/" and must not contain query/fragment delimiters, traversal segments, whitespace, or control characters.'
            );
        }

        if ($query !== '' && (!str_starts_with($query, '?') || preg_match('/[\x00-\x1F\x7F\s]/', $query) === 1)) {
            throw PaymosException::fromCode(
                400,
                'invalid_query',
                'Invalid Query String',
                'Non-empty canonical query string must start with "?" and contain no whitespace or control characters.'
            );
        }

        $bodyHash = self::hashBody($body);

        return $cleanTimestamp . "\n" . $cleanMethod . "\n" . $path . "\n" . $query . "\n" . $bodyHash;
    }

    /**
     * Compute base64-encoded HMAC-SHA256 request signature.
     */
    public static function sign(
        string $apiSecret,
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): string {
        if ($apiSecret === '' || preg_match('/[\x00-\x1F\x7F]/', $apiSecret) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_secret',
                'Invalid API Secret',
                'Paymos API secret is required and must not contain control characters.'
            );
        }

        $payload = self::canonicalString($timestamp, $method, $path, $query, $body);

        return base64_encode(hash_hmac('sha256', $payload, $apiSecret, true));
    }

    /**
     * Build the canonical Authorization header:
     *   HMAC-SHA256 {api_key}:{base64_signature}
     */
    public static function buildAuthorizationHeader(
        string $apiKey,
        string $apiSecret,
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): string {
        if (preg_match('/[\x00-\x1F\x7F\s:]/', $apiKey) === 1) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_key',
                'Invalid API Key',
                'Paymos API key is required and must not contain whitespace, colons, or control characters.'
            );
        }
        $cleanKey = trim($apiKey);
        if (Constants::isWidgetKey($cleanKey)) {
            throw PaymosException::fromCode(
                400,
                'widget_key_not_allowed',
                'Invalid API Key',
                'Widget keys (wgt_*) cannot be used for Paymos Merchant API HMAC signing.'
            );
        }
        if (!Constants::isValidApiKeyFormat($cleanKey)) {
            throw PaymosException::fromCode(
                400,
                'invalid_api_key',
                'Invalid API Key',
                'Paymos API key must use a canonical pk_live_, pk_test_, rk_live_, or rk_test_ prefix.'
            );
        }

        $signature = self::sign($apiSecret, $timestamp, $method, $path, $query, $body);

        return 'HMAC-SHA256 ' . $cleanKey . ':' . $signature;
    }

    /**
     * Build the canonical signed Paymos authentication headers.
     *
     * @return array{Authorization:string, X-Request-Timestamp:string}
     */
    public static function buildSignedHeaders(
        string $apiKey,
        string $apiSecret,
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): array {
        $cleanTimestamp = trim($timestamp);

        return [
            'Authorization' => self::buildAuthorizationHeader(
                $apiKey,
                $apiSecret,
                $cleanTimestamp,
                $method,
                $path,
                $query,
                $body
            ),
            'X-Request-Timestamp' => $cleanTimestamp,
        ];
    }
}

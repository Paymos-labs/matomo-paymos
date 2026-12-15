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

namespace Piwik\Plugins\PaymosPayments\Commands;

use Piwik\Plugin\ConsoleCommand;
use Piwik\Plugins\PaymosPayments\Lib\ApiClient;
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\Lib\PaymosException;
use Piwik\Plugins\PaymosPayments\Lib\ProblemDetails;
use Piwik\Plugins\PaymosPayments\SystemSettings;
use Throwable;

/**
 * Matomo console command to check clock synchronization against Paymos GET /v1/time.
 *
 * Example:
 *   ./console paymospayments:check-time
 */
class CheckTime extends ConsoleCommand
{
    private ?ApiClient $apiClient;
    private ?SystemSettings $settings;

    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(): int|null $clock
     */
    public function __construct(
        ?ApiClient $apiClient = null,
        ?SystemSettings $settings = null,
        ?callable $clock = null
    ) {
        $this->apiClient = $apiClient;
        $this->settings = $settings;
        $this->clock = $clock ?? static fn(): int => time();
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('paymospayments:check-time');
        $this->setDescription('Query https://api.paymos.io/v1/time (and optionally verify HMAC credentials with --test-auth).');
        $this->addOptionalValueOption(
            'test-auth',
            null,
            'Set to 1 to also verify HMAC-SHA256 credentials against GET /v1/invoices?limit=1 (pk_*) or GET /v1/balances (rk_*).',
            '0'
        );
    }

    protected function doExecute(): int
    {
        $input = $this->getInput();
        $output = $this->getOutput();
        $testAuth = in_array(strtolower(trim((string) ($input->getOption('test-auth') ?? '0'))), ['1', 'true', 'yes'], true);

        try {
            $settings = $this->settings ?? new SystemSettings();
            $client = $this->apiClient ?? $settings->createApiClient();
            $tolerance = $settings->getWebhookToleranceSeconds();

            if ($testAuth) {
                $connReport = $client->testConnection();
                $withinTolerance = (int) $connReport['clock_skew_seconds'] <= $tolerance;
                $connReport['webhook_tolerance_seconds'] = $tolerance;
                $connReport['within_tolerance'] = $withinTolerance;
                $output->writeln(json_encode($connReport, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

                return $withinTolerance ? self::SUCCESS : self::FAILURE;
            }

            $localTime = ($this->clock)();
            $response = $client->getTime();

            $serverTime = self::extractServerUnixTime($response);
            if ($serverTime === null) {
                $problem = ProblemDetails::fromCode(
                    502,
                    'invalid_time_response',
                    'Bad Gateway',
                    'Paymos GET /v1/time response did not contain a valid Unix timestamp.'
                );
                $output->writeln($problem->toJson());

                return self::FAILURE;
            }

            $skewSeconds = abs($localTime - $serverTime);
            $withinTolerance = $skewSeconds <= $tolerance;

            $report = [
                'endpoint' => Constants::API_BASE_URL . '/v1/time',
                'server_unix_time' => $serverTime,
                'local_unix_time' => $localTime,
                'skew_seconds' => $skewSeconds,
                'webhook_tolerance_seconds' => $tolerance,
                'within_tolerance' => $withinTolerance,
            ];

            $output->writeln(json_encode($report, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return $withinTolerance ? self::SUCCESS : self::FAILURE;
        } catch (PaymosException $e) {
            $output->writeln(ProblemDetails::redactSecrets($e->problem->toJson()));

            return self::FAILURE;
        } catch (Throwable) {
            $problem = ProblemDetails::fromCode(
                502,
                'time_check_failed',
                'Bad Gateway',
                'Failed to query https://api.paymos.io/v1/time.'
            );
            $output->writeln($problem->toJson());

            return self::FAILURE;
        }
    }

    /**
     * @param array<string, mixed> $response
     */
    private static function extractServerUnixTime(array $response): ?int
    {
        foreach (['server_time', 'unix_time', 'timestamp', 'time'] as $field) {
            $val = $response[$field] ?? null;
            if (is_int($val) && $val > 0) {
                return $val;
            }
            if (is_string($val) && ctype_digit(trim($val))) {
                $parsed = filter_var(trim($val), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (is_int($parsed)) {
                    return $parsed;
                }
            }
        }

        return null;
    }
}

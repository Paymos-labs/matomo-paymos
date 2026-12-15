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
use Piwik\Plugins\PaymosPayments\Lib\Constants;
use Piwik\Plugins\PaymosPayments\Lib\EcommerceMapper;
use Piwik\Plugins\PaymosPayments\Lib\PaymosException;
use Piwik\Plugins\PaymosPayments\Lib\ProblemDetails;
use Piwik\Plugins\PaymosPayments\Lib\WebhookVerifier;
use Piwik\Plugins\PaymosPayments\SystemSettings;
use Throwable;

/**
 * Matomo console command to verify a Paymos webhook payload and preview Ecommerce mapping.
 *
 * Example:
 *   ./console paymospayments:verify-webhook --signature="t=...,v1=..." --payload='{"event_id":...}'
 */
class VerifyWebhook extends ConsoleCommand
{
    private ?SystemSettings $settings;

    public function __construct(?SystemSettings $settings = null)
    {
        $this->settings = $settings;
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('paymospayments:verify-webhook');
        $this->setDescription('Verify a Paymos X-Webhook-Signature header against a raw JSON payload.');
        $this->addRequiredValueOption(
            'signature',
            null,
            'Raw X-Webhook-Signature header value (t={unix},v1={64-lower-hex}[,v1=...]).'
        );
        $this->addOptionalValueOption(
            'payload',
            null,
            'Raw webhook JSON body string.'
        );
        $this->addOptionalValueOption(
            'payload-file',
            null,
            'Path to a local file containing the raw webhook JSON body (up to 2 MiB).'
        );
        $this->addOptionalValueOption(
            'secret',
            null,
            'Optional webhook signing secret override (defaults to Matomo SystemSettings primary and secondary secrets).'
        );
        $this->addOptionalValueOption(
            'tolerance',
            null,
            'Replay tolerance window in seconds (1-3600).',
            (string) Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        );
        $this->addOptionalValueOption(
            'idsite',
            null,
            'Target Matomo site ID for Ecommerce mapping preview.',
            '1'
        );
        $this->addOptionalValueOption(
            'now',
            null,
            'Optional Unix epoch override for deterministic verification.'
        );
    }

    protected function doExecute(): int
    {
        $input = $this->getInput();
        $output = $this->getOutput();

        $signature = (string) ($input->getOption('signature') ?? '');
        $payloadOption = $input->getOption('payload');
        $payloadFile = $input->getOption('payload-file');
        $secretOption = $input->getOption('secret');
        $toleranceOption = $input->getOption('tolerance');
        $siteIdOption = $input->getOption('idsite');
        $nowOption = $input->getOption('now');

        $rawBody = '';
        if (is_string($payloadFile) && trim($payloadFile) !== '') {
            $resolvedPath = trim($payloadFile);
            if (!is_file($resolvedPath) || !is_readable($resolvedPath)) {
                $output->writeln('<error>Unable to read payload file.</error>');

                return self::FAILURE;
            }
            $fileSize = filesize($resolvedPath);
            if ($fileSize === false || $fileSize > Constants::MAX_WEBHOOK_BODY_BYTES) {
                $output->writeln('<error>Payload file exceeds 2 MiB safety limit.</error>');

                return self::FAILURE;
            }
            $contents = file_get_contents($resolvedPath);
            if ($contents === false) {
                $output->writeln('<error>Failed to read payload file.</error>');

                return self::FAILURE;
            }
            $rawBody = $contents;
        } elseif (is_string($payloadOption)) {
            $rawBody = $payloadOption;
        } else {
            $output->writeln('<error>Provide either --payload or --payload-file.</error>');

            return self::FAILURE;
        }

        $tolerance = filter_var(
            $toleranceOption,
            FILTER_VALIDATE_INT,
            [
                'options' => [
                    'min_range' => Constants::MIN_WEBHOOK_TOLERANCE_SECONDS,
                    'max_range' => Constants::MAX_WEBHOOK_TOLERANCE_SECONDS,
                ],
            ]
        );
        if (!is_int($tolerance)) {
            $output->writeln('<error>Invalid --tolerance value.</error>');

            return self::FAILURE;
        }

        $siteId = filter_var($siteIdOption, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        if (!is_int($siteId)) {
            $output->writeln('<error>Invalid --idsite value.</error>');

            return self::FAILURE;
        }

        $now = null;
        if (is_string($nowOption) && trim($nowOption) !== '') {
            $parsedNow = filter_var(trim($nowOption), FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
            if (!is_int($parsedNow)) {
                $output->writeln('<error>Invalid --now timestamp.</error>');

                return self::FAILURE;
            }
            $now = $parsedNow;
        }

        try {
            $secrets = (is_string($secretOption) && trim($secretOption) !== '')
                ? [trim($secretOption)]
                : ($this->settings ?? new SystemSettings())->getWebhookSecrets();

            $verifier = new WebhookVerifier($secrets, $tolerance, Constants::MAX_WEBHOOK_BODY_BYTES);
            $event = $verifier->verifyAndParse($rawBody, $signature, $now);

            $mapper = new EcommerceMapper();
            $mapped = $mapper->mapEvent($event, $siteId);

            $summary = [
                'verified' => true,
                'event_id' => (string) $event['event_id'],
                'event_type' => (string) $event['event_type'],
                'version' => (int) $event['version'],
                'tracked' => $mapped !== null,
                'tracking_kind' => $mapped['kind'] ?? null,
                'deduplication_key' => $mapped['deduplication_key'] ?? EcommerceMapper::deduplicationKey((string) $event['event_id']),
            ];
            if ($mapped !== null && isset($mapped['tracking_params']['ec_id'])) {
                $summary['ec_id'] = $mapped['tracking_params']['ec_id'];
                $summary['revenue'] = $mapped['tracking_params']['revenue'] ?? null;
            }

            $output->writeln(json_encode($summary, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return self::SUCCESS;
        } catch (PaymosException $e) {
            $output->writeln(ProblemDetails::redactSecrets($e->problem->toJson()));

            return self::FAILURE;
        } catch (Throwable) {
            $problem = ProblemDetails::fromCode(
                500,
                'cli_verification_error',
                'Verification Failed',
                'Unexpected error while verifying webhook payload.'
            );
            $output->writeln($problem->toJson());

            return self::FAILURE;
        }
    }
}

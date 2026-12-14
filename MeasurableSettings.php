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

namespace Piwik\Plugins\PaymosPayments;

use Exception;
use Piwik\Piwik;
use Piwik\Settings\FieldConfig;
use Piwik\Settings\Measurable\MeasurableSettings as BaseMeasurableSettings;
use Piwik\Settings\Setting;

/**
 * Per-site Matomo 5 MeasurableSettings for PaymosPayments.
 */
class MeasurableSettings extends BaseMeasurableSettings
{
    /** @var Setting */
    public $projectId;

    /** @var Setting */
    public $enableEcommerceAttribution;

    /** @var Setting */
    public $trackRefunds;

    protected function init()
    {
        $this->projectId = $this->createProjectIdSetting();
        $this->enableEcommerceAttribution = $this->createEnableEcommerceAttributionSetting();
        $this->trackRefunds = $this->createTrackRefundsSetting();
    }

    public function getProjectId(): string
    {
        return trim((string) $this->projectId->getValue());
    }

    public function isEcommerceAttributionEnabled(): bool
    {
        return (bool) $this->enableEcommerceAttribution->getValue();
    }

    public function isTrackRefundsEnabled(): bool
    {
        return (bool) $this->trackRefunds->getValue();
    }

    /**
     * Build EcommerceMapper options from this site's measurable settings.
     *
     * @return array{enableEcommerceAttribution:bool, trackRefunds:bool}
     */
    public function getMapperOptions(): array
    {
        return [
            'enableEcommerceAttribution' => $this->isEcommerceAttributionEnabled(),
            'trackRefunds' => $this->isTrackRefundsEnabled(),
        ];
    }

    private function createProjectIdSetting(): Setting
    {
        return $this->makeSetting(
            'projectId',
            '',
            FieldConfig::TYPE_STRING,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_ProjectIdTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_TEXT;
                $field->description = Piwik::translate('PaymosPayments_ProjectIdDescription');
                $field->validate = static function ($value): void {
                    $clean = trim((string) $value);
                    if ($clean !== '' && preg_match('/^[a-zA-Z0-9_-]{4,128}$/', $clean) !== 1) {
                        throw new Exception(Piwik::translate('PaymosPayments_InvalidProjectIdError'));
                    }
                };
            }
        );
    }

    private function createEnableEcommerceAttributionSetting(): Setting
    {
        return $this->makeSetting(
            'enableEcommerceAttribution',
            true,
            FieldConfig::TYPE_BOOL,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_EnableEcommerceAttributionTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_CHECKBOX;
                $field->description = Piwik::translate('PaymosPayments_EnableEcommerceAttributionDescription');
            }
        );
    }

    private function createTrackRefundsSetting(): Setting
    {
        return $this->makeSetting(
            'trackRefunds',
            true,
            FieldConfig::TYPE_BOOL,
            static function (FieldConfig $field): void {
                $field->title = Piwik::translate('PaymosPayments_TrackRefundsTitle');
                $field->uiControl = FieldConfig::UI_CONTROL_CHECKBOX;
                $field->description = Piwik::translate('PaymosPayments_TrackRefundsDescription');
            }
        );
    }
}

<?php

/**
 * PaymosPayments for Matomo 5 — Standalone PHPUnit Bootstrap
 *
 * @link    https://paymos.io/docs/overview
 * @license https://www.gnu.org/licenses/gpl-3.0.html GPL v3 or later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace {
    spl_autoload_register(static function (string $class): void {
        $prefix = 'Piwik\\Plugins\\PaymosPayments\\';
        if (!str_starts_with($class, $prefix)) {
            return;
        }
        $relative = substr($class, strlen($prefix));
        $path = dirname(__DIR__) . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
        if (is_file($path)) {
            require_once $path;
        }
    });
}

// Lightweight Matomo 5 stubs loaded ONLY when Matomo itself is not booted,
// allowing standalone PHPUnit runs anywhere without a Matomo server install.
namespace Piwik {
    if (!class_exists(Piwik::class)) {
        class Piwik
        {
            /** @var list<array{method:string, siteId:?int}> */
            public static array $accessChecks = [];

            public static bool $denyAccess = false;

            public static function resetTestState(): void
            {
                self::$accessChecks = [];
                self::$denyAccess = false;
            }

            public static function translate(string $key): string
            {
                return $key;
            }

            public static function checkUserHasAdminAccess(int $idSite): void
            {
                self::$accessChecks[] = ['method' => 'checkUserHasAdminAccess', 'siteId' => $idSite];
                if (self::$denyAccess) {
                    throw new \RuntimeException('Access denied');
                }
            }

            public static function checkUserHasSomeAdminAccess(): void
            {
                self::$accessChecks[] = ['method' => 'checkUserHasSomeAdminAccess', 'siteId' => null];
                if (self::$denyAccess) {
                    throw new \RuntimeException('Access denied');
                }
            }

            public static function checkUserHasSuperUserAccess(): void
            {
                self::$accessChecks[] = ['method' => 'checkUserHasSuperUserAccess', 'siteId' => null];
                if (self::$denyAccess) {
                    throw new \RuntimeException('Access denied');
                }
            }
        }
    }

    if (!class_exists(Plugin::class)) {
        class Plugin
        {
            public function isTrackerPlugin(): bool
            {
                return false;
            }

            /**
             * @return array<string, string>
             */
            public function registerEvents(): array
            {
                return [];
            }
        }
    }

    if (!class_exists(Option::class)) {
        class Option
        {
            /** @var array<string, string> */
            public static array $store = [];

            public static function get(string $name): string|false
            {
                return self::$store[$name] ?? false;
            }

            public static function set(string $name, string $value): void
            {
                self::$store[$name] = $value;
            }

            public static function resetTestState(): void
            {
                self::$store = [];
            }
        }
    }

    if (!class_exists(DI::class)) {
        class DI
        {
            /**
             * @param array<int, mixed> $entries
             * @return array{op:string, entries:array<int, mixed>}
             */
            public static function add(array $entries): array
            {
                return ['op' => 'add', 'entries' => $entries];
            }

            /**
             * @return array{op:string, target:string}
             */
            public static function get(string $target): array
            {
                return ['op' => 'get', 'target' => $target];
            }
        }
    }
}

namespace Piwik\Settings {
    if (!class_exists(FieldConfig::class)) {
        class FieldConfig
        {
            public const TYPE_STRING = 'string';
            public const TYPE_INT = 'integer';
            public const TYPE_BOOL = 'boolean';
            public const TYPE_ARRAY = 'array';

            public const UI_CONTROL_TEXT = 'text';
            public const UI_CONTROL_PASSWORD = 'password';
            public const UI_CONTROL_CHECKBOX = 'checkbox';
            public const UI_CONTROL_SINGLE_SELECT = 'select';
            public const UI_CONTROL_URL = 'url';

            public string $title = '';
            public string $uiControl = self::UI_CONTROL_TEXT;
            public string $description = '';
            /** @var array<string, string>|null */
            public ?array $availableValues = null;
            /** @var callable|null */
            public $validate = null;
        }
    }

    if (!class_exists(Setting::class)) {
        class Setting
        {
            public string $name;
            public string $type;
            public FieldConfig $field;
            private mixed $value;

            public function __construct(string $name, mixed $defaultValue, string $type, FieldConfig $field)
            {
                $this->name = $name;
                $this->value = $defaultValue;
                $this->type = $type;
                $this->field = $field;
            }

            public function getValue(): mixed
            {
                return $this->value;
            }

            public function setValue(mixed $value): void
            {
                if ($this->field->validate !== null) {
                    ($this->field->validate)($value);
                }
                $this->value = $value;
            }
        }
    }
}

namespace Piwik\Settings\Plugin {
    use Piwik\Settings\FieldConfig;
    use Piwik\Settings\Setting;

    if (!class_exists(SystemSettings::class)) {
        abstract class SystemSettings
        {
            public function __construct()
            {
                $this->init();
            }

            abstract protected function init();

            protected function makeSetting(string $name, mixed $defaultValue, string $type, callable $configure): Setting
            {
                $field = new FieldConfig();
                $configure($field);

                return new Setting($name, $defaultValue, $type, $field);
            }
        }
    }
}

namespace Piwik\Settings\Measurable {
    use Piwik\Settings\FieldConfig;
    use Piwik\Settings\Setting;

    if (!class_exists(MeasurableSettings::class)) {
        abstract class MeasurableSettings
        {
            protected int $idSite;

            public function __construct(int $idSite = 1)
            {
                $this->idSite = $idSite;
                $this->init();
            }

            abstract protected function init();

            protected function makeSetting(string $name, mixed $defaultValue, string $type, callable $configure): Setting
            {
                $field = new FieldConfig();
                $configure($field);

                return new Setting($name, $defaultValue, $type, $field);
            }
        }
    }
}

namespace Piwik\Plugin {
    if (!class_exists(Controller::class)) {
        class Controller
        {
        }
    }

    if (!class_exists(API::class)) {
        class API
        {
            protected $autoSanitizeInputParams = true;
        }
    }

    if (!class_exists(ConsoleCommand::class)) {
        class StubConsoleInput
        {
            /** @var array<string, mixed> */
            private array $options;

            /**
             * @param array<string, mixed> $options
             */
            public function __construct(array $options = [])
            {
                $this->options = $options;
            }

            public function getOption(string $name): mixed
            {
                return $this->options[$name] ?? null;
            }
        }

        class StubConsoleOutput
        {
            /** @var list<string> */
            public array $lines = [];

            public function writeln(string $message): void
            {
                $this->lines[] = $message;
            }

            public function joined(): string
            {
                return implode("\n", $this->lines);
            }
        }

        abstract class ConsoleCommand
        {
            public const SUCCESS = 0;
            public const FAILURE = 1;

            private string $name = '';
            private string $description = '';

            /** @var array<string, array{required:bool, default:mixed, description:string}> */
            private array $optionDefs = [];

            private ?StubConsoleInput $input = null;
            private ?StubConsoleOutput $output = null;

            public function __construct()
            {
                $this->configure();
            }

            abstract protected function configure(): void;

            abstract protected function doExecute(): int;

            protected function setName(string $name): void
            {
                $this->name = $name;
            }

            public function getName(): string
            {
                return $this->name;
            }

            protected function setDescription(string $description): void
            {
                $this->description = $description;
            }

            public function getDescription(): string
            {
                return $this->description;
            }

            protected function addRequiredValueOption(string $name, mixed $shortcut = null, string $description = '', mixed $default = null): void
            {
                $this->optionDefs[$name] = ['required' => true, 'default' => $default, 'description' => $description];
            }

            protected function addOptionalValueOption(string $name, mixed $shortcut = null, string $description = '', mixed $default = null): void
            {
                $this->optionDefs[$name] = ['required' => false, 'default' => $default, 'description' => $description];
            }

            protected function getInput(): StubConsoleInput
            {
                return $this->input ?? new StubConsoleInput();
            }

            protected function getOutput(): StubConsoleOutput
            {
                return $this->output ?? new StubConsoleOutput();
            }

            /**
             * Test helper to execute the command directly with option values.
             *
             * @param array<string, mixed> $options
             * @return array{exitCode:int, output:string}
             */
            public function runWithTestOptions(array $options = []): array
            {
                $resolved = [];
                foreach ($this->optionDefs as $name => $def) {
                    $resolved[$name] = array_key_exists($name, $options) ? $options[$name] : $def['default'];
                }
                foreach ($options as $name => $val) {
                    $resolved[$name] = $val;
                }
                $this->input = new StubConsoleInput($resolved);
                $this->output = new StubConsoleOutput();
                $code = $this->doExecute();

                return ['exitCode' => $code, 'output' => $this->output->joined()];
            }
        }
    }
}

namespace Piwik\Translation {
    if (!class_exists(Translator::class)) {
        class Translator
        {
            public function translate(string $key): string
            {
                return $key;
            }
        }
    }
}

namespace Piwik\Plugins\Diagnostics\Diagnostic {
    if (!interface_exists(Diagnostic::class)) {
        interface Diagnostic
        {
            /** @return list<DiagnosticResult> */
            public function execute(): array;
        }
    }

    if (!class_exists(DiagnosticResult::class)) {
        class DiagnosticResult
        {
            public const STATUS_OK = 'ok';
            public const STATUS_WARNING = 'warning';
            public const STATUS_ERROR = 'error';

            public string $label;
            public string $status;
            public string $comment;

            public function __construct(string $label, string $status, string $comment)
            {
                $this->label = $label;
                $this->status = $status;
                $this->comment = $comment;
            }

            public static function singleResult(string $label, string $status, string $comment): self
            {
                return new self($label, $status, $comment);
            }
        }
    }
}

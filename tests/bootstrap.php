<?php

/**
 * PaymosPayments for Matomo 5 — Standalone PHPUnit & Zero-Dependency Test Bootstrap
 *
 * @link    https://paymos.io/docs/overview
 * @license https://www.gnu.org/licenses/gpl-3.0.html GPL v3 or later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace {
    $vendorAutoload = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';
    if (is_file($vendorAutoload)) {
        require_once $vendorAutoload;
    }

    spl_autoload_register(static function (string $class): void {
        $testPrefix = 'Piwik\\Plugins\\PaymosPayments\\Tests\\';
        if (str_starts_with($class, $testPrefix)) {
            $relative = substr($class, strlen($testPrefix));
            $path = __DIR__ . DIRECTORY_SEPARATOR . str_replace('\\', DIRECTORY_SEPARATOR, $relative) . '.php';
            if (is_file($path)) {
                require_once $path;
            }

            return;
        }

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

            /** @var array<string, string> */
            public static array $translations = [];

            public static function resetTestState(): void
            {
                self::$accessChecks = [];
                self::$denyAccess = false;
                self::$translations = [];
            }

            public static function translate(string $key): string
            {
                return self::$translations[$key] ?? $key;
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

    if (!class_exists(Access::class)) {
        class Access
        {
            public static int $doAsSuperUserCalls = 0;

            public static function resetTestState(): void
            {
                self::$doAsSuperUserCalls = 0;
            }

            /**
             * @template T
             * @param callable(): T $function
             * @return T
             */
            public static function doAsSuperUser(callable $function): mixed
            {
                self::$doAsSuperUserCalls++;
                $previousDeny = Piwik::$denyAccess;
                Piwik::$denyAccess = false;
                try {
                    return $function();
                } finally {
                    Piwik::$denyAccess = $previousDeny;
                }
            }
        }
    }

    if (!class_exists(Site::class)) {
        class Site
        {
            /** @var array<int, array<string, mixed>> */
            public static array $sites = [
                1 => ['idsite' => 1, 'name' => 'Default Site'],
                2 => ['idsite' => 2, 'name' => 'Site Two'],
                3 => ['idsite' => 3, 'name' => 'Site Three'],
            ];

            public static function resetTestState(): void
            {
                self::$sites = [
                    1 => ['idsite' => 1, 'name' => 'Default Site'],
                    2 => ['idsite' => 2, 'name' => 'Site Two'],
                    3 => ['idsite' => 3, 'name' => 'Site Three'],
                ];
            }

            /**
             * @return array<string, mixed>
             */
            public static function getSite(int $idSite): array
            {
                if (!isset(self::$sites[$idSite])) {
                    throw new \UnexpectedValueException("An unexpected website was found in the request: website id was set to '{$idSite}'.");
                }

                return self::$sites[$idSite];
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

    if (!class_exists(View::class)) {
        class View
        {
            public string $template;

            /** @var array<string, mixed> */
            public array $vars = [];

            public function __construct(string $template)
            {
                $this->template = $template;
            }

            public function __set(string $name, mixed $value): void
            {
                $this->vars[$name] = $value;
            }

            public function __get(string $name): mixed
            {
                return $this->vars[$name] ?? null;
            }

            public function render(): string
            {
                return json_encode(
                    ['template' => $this->template, 'vars' => $this->vars],
                    JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
                );
            }
        }
    }

    if (!class_exists(Option::class)) {
        class Option
        {
            /** @var array<string, string> */
            public static array $store = [];

            /** @var list<string> */
            public static array $clearedOptions = [];

            public static function clearCachedOption(string $name): void
            {
                self::$clearedOptions[] = $name;
            }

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
                self::$clearedOptions = [];
            }
        }
    }

    if (!class_exists(SettingsServer::class)) {
        class SettingsServer
        {
            public static int $setIsNotTrackerApiRequestCalls = 0;

            public static function setIsNotTrackerApiRequest(): void
            {
                self::$setIsNotTrackerApiRequestCalls++;
            }

            public static function resetTestState(): void
            {
                self::$setIsNotTrackerApiRequestCalls = 0;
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

    if (!class_exists(Tracker::class)) {
        class Tracker
        {
            public static bool $environmentLoaded = false;
            public static bool $mainWasCalled = false;
            public static bool $trackWasCalled = false;
            public static bool $simulateException = false;
            public static bool $simulateZeroLogged = false;
            public static bool $emitStdout = false;
            public static mixed $debugValueDuringTrack = null;

            /** @var list<array<string, mixed>> */
            public static array $trackedRequests = [];

            private int $loggedRequests = 0;

            public static function resetTestState(): void
            {
                self::$environmentLoaded = false;
                self::$mainWasCalled = false;
                self::$trackWasCalled = false;
                self::$simulateException = false;
                self::$simulateZeroLogged = false;
                self::$emitStdout = false;
                self::$debugValueDuringTrack = null;
                self::$trackedRequests = [];
                Tracker\Handler::$baseOnAllRequestsTrackedCalled = false;
            }

            public static function loadTrackerEnvironment(): void
            {
                self::$environmentLoaded = true;
            }

            public function main(Tracker\Handler $handler, Tracker\RequestSet $requestSet): mixed
            {
                self::$mainWasCalled = true;

                return 'GIF89a';
            }

            public function track(Tracker\Handler $handler, Tracker\RequestSet $requestSet): void
            {
                self::$trackWasCalled = true;
                self::$debugValueDuringTrack = $GLOBALS['PIWIK_TRACKER_DEBUG'] ?? null;
                try {
                    if (self::$emitStdout) {
                        echo 'TRACKER_DEBUG_STDOUT_NOISE';
                    }
                    if (self::$simulateException) {
                        throw new \RuntimeException('Simulated Matomo tracker failure');
                    }
                    $requests = $requestSet->getRequests();
                    if (!self::$simulateZeroLogged) {
                        foreach ($requests as $req) {
                            self::$trackedRequests[] = $req;
                            $this->loggedRequests++;
                        }
                    }
                    $handler->onAllRequestsTracked($this, $requestSet);
                } catch (\Exception $e) {
                    $handler->onException($this, $requestSet, $e);
                }
            }

            public function getCountOfLoggedRequests(): int
            {
                return $this->loggedRequests;
            }

            public function hasLoggedRequests(): bool
            {
                return $this->loggedRequests > 0;
            }
        }
    }
}

namespace Piwik\Tracker {
    if (!class_exists(RequestSet::class)) {
        class RequestSet
        {
            /** @var list<array<string, mixed>> */
            private array $requests = [];

            /**
             * @param list<array<string, mixed>> $requests
             */
            public function setRequests(array $requests): void
            {
                $this->requests = $requests;
            }

            /**
             * @return list<array<string, mixed>>
             */
            public function getRequests(): array
            {
                return $this->requests;
            }
        }
    }

    if (!class_exists(Handler::class)) {
        class Handler
        {
            public static bool $baseOnAllRequestsTrackedCalled = false;

            public function init(\Piwik\Tracker $tracker, RequestSet $requestSet)
            {
            }

            public function onAllRequestsTracked(\Piwik\Tracker $tracker, RequestSet $requestSet)
            {
                self::$baseOnAllRequestsTrackedCalled = true;
            }

            public function onException(\Piwik\Tracker $tracker, RequestSet $requestSet, \Exception $e)
            {
            }

            public function finish(\Piwik\Tracker $tracker, RequestSet $requestSet)
            {
                return 'GIF89a';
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
            public bool $parentConstructed = false;

            public function __construct()
            {
                $this->parentConstructed = true;
            }

            protected function setBasicVariablesView(object $view): void
            {
                $view->topMenu = ['Dashboard' => []];
                $view->notifications = [];
            }
        }
    }

    if (!class_exists(ControllerAdmin::class)) {
        class ControllerAdmin extends Controller
        {
            public bool $adminVariablesInitialized = false;

            protected function setBasicVariablesView(object $view): void
            {
                parent::setBasicVariablesView($view);
                $this->adminVariablesInitialized = true;
                $view->adminMenu = ['System' => []];
                $view->isDataPurgeSettingsEnabled = false;
            }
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

// Lightweight PHPUnit\Framework\TestCase polyfill loaded ONLY when running
// tests/run.php offline without vendor/phpunit installed.
namespace PHPUnit\Framework {
    if (!class_exists(AssertionFailedError::class)) {
        class AssertionFailedError extends \RuntimeException
        {
        }
    }

    if (!class_exists(TestCase::class)) {
        abstract class TestCase
        {
            private ?string $expectedExceptionClass = null;

            public function __construct(string $name = '')
            {
            }

            public static function setUpBeforeClass(): void
            {
            }

            public static function tearDownAfterClass(): void
            {
            }

            protected function setUp(): void
            {
            }

            protected function tearDown(): void
            {
            }

            public function runTestMethod(string $method): void
            {
                $this->expectedExceptionClass = null;
                $this->setUp();
                try {
                    $this->{$method}();
                    if ($this->expectedExceptionClass !== null) {
                        throw new AssertionFailedError(
                            'Failed asserting that exception of type "' . $this->expectedExceptionClass . '" was thrown.'
                        );
                    }
                } catch (\Throwable $e) {
                    if ($this->expectedExceptionClass !== null && $e instanceof $this->expectedExceptionClass) {
                        return;
                    }
                    throw $e;
                } finally {
                    $this->tearDown();
                }
            }

            protected function expectException(string $exceptionClass): void
            {
                $this->expectedExceptionClass = $exceptionClass;
            }

            public static function assertSame(mixed $expected, mixed $actual, string $message = ''): void
            {
                if ($expected !== $actual) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . 'Failed asserting that ' . var_export($actual, true) . ' is identical to ' . var_export($expected, true)
                    );
                }
            }

            public static function assertNotSame(mixed $expected, mixed $actual, string $message = ''): void
            {
                if ($expected === $actual) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . 'Failed asserting that two values are not identical.'
                    );
                }
            }

            public static function assertEquals(mixed $expected, mixed $actual, string $message = ''): void
            {
                if ($expected != $actual) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . 'Failed asserting that ' . var_export($actual, true) . ' equals ' . var_export($expected, true)
                    );
                }
            }

            public static function assertTrue(mixed $condition, string $message = ''): void
            {
                if ($condition !== true) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that condition is true.');
                }
            }

            public static function assertFalse(mixed $condition, string $message = ''): void
            {
                if ($condition !== false) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that condition is false.');
                }
            }

            public static function assertNull(mixed $actual, string $message = ''): void
            {
                if ($actual !== null) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is null.');
                }
            }

            public static function assertNotNull(mixed $actual, string $message = ''): void
            {
                if ($actual === null) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is not null.');
                }
            }

            public static function assertIsString(mixed $actual, string $message = ''): void
            {
                if (!is_string($actual)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is a string.');
                }
            }

            public static function assertIsArray(mixed $actual, string $message = ''): void
            {
                if (!is_array($actual)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is an array.');
                }
            }

            public static function assertIsInt(mixed $actual, string $message = ''): void
            {
                if (!is_int($actual)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is an int.');
                }
            }

            public static function assertNotEmpty(mixed $actual, string $message = ''): void
            {
                if (empty($actual)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is not empty.');
                }
            }

            public static function assertCount(int $expectedCount, \Countable|iterable $haystack, string $message = ''): void
            {
                $count = is_array($haystack) || $haystack instanceof \Countable
                    ? count($haystack)
                    : iterator_count($haystack);
                if ($count !== $expectedCount) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that actual size {$count} matches expected size {$expectedCount}."
                    );
                }
            }

            public static function assertArrayHasKey(int|string $key, array $array, string $message = ''): void
            {
                if (!array_key_exists($key, $array)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that array has key '{$key}'."
                    );
                }
            }

            public static function assertArrayNotHasKey(int|string $key, array $array, string $message = ''): void
            {
                if (array_key_exists($key, $array)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that array does not have key '{$key}'."
                    );
                }
            }

            public static function assertContains(mixed $needle, iterable $haystack, string $message = ''): void
            {
                foreach ($haystack as $item) {
                    if ($item === $needle) {
                        return;
                    }
                }
                throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that haystack contains needle.');
            }

            public static function assertNotContains(mixed $needle, iterable $haystack, string $message = ''): void
            {
                foreach ($haystack as $item) {
                    if ($item === $needle) {
                        throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that haystack does not contain needle.');
                    }
                }
            }

            public static function assertStringContainsString(string $needle, string $haystack, string $message = ''): void
            {
                if (!str_contains($haystack, $needle)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that string contains '{$needle}'."
                    );
                }
            }

            public static function assertStringNotContainsString(string $needle, string $haystack, string $message = ''): void
            {
                if (str_contains($haystack, $needle)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that string does not contain '{$needle}'."
                    );
                }
            }

            public static function assertGreaterThan(mixed $expected, mixed $actual, string $message = ''): void
            {
                if (!($actual > $expected)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is greater than expected.');
                }
            }

            public static function assertLessThanOrEqual(mixed $expected, mixed $actual, string $message = ''): void
            {
                if (!($actual <= $expected)) {
                    throw new AssertionFailedError($message !== '' ? $message : 'Failed asserting that value is <= expected.');
                }
            }

            public static function assertMatchesRegularExpression(string $pattern, string $string, string $message = ''): void
            {
                if (preg_match($pattern, $string) !== 1) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that '{$string}' matches pattern '{$pattern}'."
                    );
                }
            }

            public static function assertDoesNotMatchRegularExpression(string $pattern, string $string, string $message = ''): void
            {
                if (preg_match($pattern, $string) === 1) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that '{$string}' does not match pattern '{$pattern}'."
                    );
                }
            }

            public static function assertFileExists(string $filename, string $message = ''): void
            {
                if (!file_exists($filename)) {
                    throw new AssertionFailedError(
                        ($message !== '' ? $message . ': ' : '')
                        . "Failed asserting that file '{$filename}' exists."
                    );
                }
            }

            public static function fail(string $message = ''): never
            {
                throw new AssertionFailedError($message !== '' ? $message : 'Test failed.');
            }
        }
    }
}

<?php

declare(strict_types=1);

namespace Hestia\WebApp;

use Hestia\System\HestiaApp;
use Hestia\WebApp\InstallationTarget\InstallationTarget;
use RuntimeException;

use function Hestiacp\quoteshellarg\quoteshellarg;

/**
 * Quick Install entries that make a web app (WEB > Apps, HestiaCP kit: v-add-web-app) instead of
 * installing PHP files: the app runs as its own service behind the domain. With the starter, a small
 * working app is put in its empty folder and deployed at once.
 */
abstract class HestiaAppsSetup extends BaseSetup
{
    /** node, python, go or rust */
    protected string $runtime;
    /** the starter (v-add-web-app-starter): node, next, flask, go or rust */
    protected string $starter;

    public function __construct(protected HestiaApp $appcontext)
    {
        parent::__construct($appcontext);
        $versions = [];
        exec(HESTIA_CMD . 'v-list-sys-runtimes json', $out, $rv);
        $all = $rv === 0 ? (json_decode(implode('', $out), true) ?: []) : [];
        // Keys aren't numbers: the form would put the label in their place
        foreach ((array) ($all[$this->runtime] ?? []) as $key => $full) {
            $versions['v' . $key] = ($key === 'system' ? _('System') : $key) . ' (' . $full . ')';
        }
        $this->config['form'] = [
            'version' => [
                'type' => 'select',
                'label' => ['node' => _('Node.js version'), 'go' => _('Go version'), 'rust' => _('Rust version')][$this->runtime] ?? _('Python version'),
                'options' => $versions,
                'value' => $this->defaultVersion(array_keys($versions)),
            ],
            'starter' => [
                'type' => 'boolean',
                'label' => _('Start with a working starter app (empty app folder only), deployed at once'),
                'value' => true,
            ],
        ];
    }

    private function defaultVersion(array $keys): string
    {
        // The newest LTS Node.js installed here, else the system's
        foreach (['v24', 'v22', 'v20'] as $k) {
            if ($this->runtime === 'node' && in_array($k, $keys, true)) {
                return $k;
            }
        }
        // The newest Go or Rust installed here (listed oldest first), else the system's
        if (in_array($this->runtime, ['go', 'rust'], true)) {
            $installed = array_values(array_diff($keys, ['vsystem']));
            if ($installed) {
                return (string) end($installed);
            }
        }
        return in_array('vsystem', $keys, true) ? 'vsystem' : (string) ($keys[0] ?? '');
    }

    public function getInfo(): InstallerInfo
    {
        // No PHP: the form's PHP version field says so
        return InstallerInfo::fromArray([...$this->info, 'supportedPHPVersions' => [_('not used')]]);
    }

    public function install(InstallationTarget $target, array $options): void
    {
        $user = $this->appcontext->user();
        $domain = $target->domain->domainName;
        $version = preg_replace('/^v/', '', (string) ($options['version'] ?? 'vsystem'));
        $this->run('v-add-web-app ' . quoteshellarg($user) . ' ' . quoteshellarg($domain) . ' ' .
            quoteshellarg($this->runtime) . ' ' . quoteshellarg($version));
        $note = '';
        if (!empty($options['starter'])) {
            [$rv, $out] = $this->run('v-add-web-app-starter ' . quoteshellarg($user) . ' ' . quoteshellarg($domain) . ' ' . $this->starter, false);
            if ($rv === 0) {
                $this->run('v-deploy-web-app ' . quoteshellarg($user) . ' ' . quoteshellarg($domain));
                $note = ' ' . _('Its starter app is being deployed: this page follows it.');
            } else {
                $note = ' ' . sprintf(_('No starter: %s'), trim(preg_replace('/^Error: /', '', $out)));
            }
        }
        // To the app's page (rather than back to the list of installers)
        $_SESSION['ok_msg'] = sprintf(_('The %s app of %s has been made.'), $this->info['name'], $domain) . $note;
        header('Location: /list/apps/?' . http_build_query(['domain' => $domain]));
        exit();
    }

    /** @return array{0:int,1:string} */
    private function run(string $cmd, bool $strict = true): array
    {
        exec(HESTIA_CMD . $cmd, $out, $rv);
        $text = implode("\n", $out);
        if ($strict && $rv !== 0) {
            throw new RuntimeException(trim(preg_replace('/^Error: /', '', $text)) ?: 'the app could not be made');
        }
        return [$rv, $text];
    }

    protected function setupApplication(InstallationTarget $target, array $options): void
    {
    }
}

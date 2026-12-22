<?php

declare(strict_types=1);

namespace Hestia\WebApp\Installers\Rust;

use Hestia\WebApp\HestiaAppsSetup;

/** A Rust app behind the domain (WEB > Apps), built by cargo into one program, with a starter app (HestiaCP kit). */
class RustSetup extends HestiaAppsSetup
{
    protected string $runtime = 'rust';
    protected string $starter = 'rust';

    protected array $info = [
        'name' => 'Rust',
        'group' => 'apps',
        'version' => 'app',
        'thumbnail' => 'rust-app.svg',
    ];

    protected array $config = [
        'form' => [],
        'database' => false,
        'resources' => [],
        'server' => ['php' => ['supported' => []]],
    ];
}

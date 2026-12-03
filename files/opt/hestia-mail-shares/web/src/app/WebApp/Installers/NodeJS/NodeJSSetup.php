<?php

declare(strict_types=1);

namespace Hestia\WebApp\Installers\NodeJS;

use Hestia\WebApp\HestiaAppsSetup;

/** A Node.js app behind the domain (WEB > Apps), with a starter app (HestiaCP kit). */
class NodeJSSetup extends HestiaAppsSetup
{
    protected string $runtime = 'node';
    protected string $starter = 'node';

    protected array $info = [
        'name' => 'NodeJS',
        'group' => 'apps',
        'version' => 'app',
        'thumbnail' => 'nodejs-app.svg',
    ];

    protected array $config = [
        'form' => [],
        'database' => false,
        'resources' => [],
        'server' => ['php' => ['supported' => []]],
    ];
}

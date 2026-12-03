<?php

declare(strict_types=1);

namespace Hestia\WebApp\Installers\NextJS;

use Hestia\WebApp\HestiaAppsSetup;

/**
 * A Next.js app behind the domain (WEB > Apps), with a starter app (HestiaCP kit): its build
 * command (npm run build), 1 GB of memory and NEXT_TELEMETRY_DISABLED are set for it.
 */
class NextJSSetup extends HestiaAppsSetup
{
    protected string $runtime = 'node';
    protected string $starter = 'next';

    protected array $info = [
        'name' => 'NextJS',
        'group' => 'apps',
        'version' => 'app',
        'thumbnail' => 'nextjs-app.svg',
    ];

    protected array $config = [
        'form' => [],
        'database' => false,
        'resources' => [],
        'server' => ['php' => ['supported' => []]],
    ];
}

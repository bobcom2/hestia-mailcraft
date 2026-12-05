<?php

declare(strict_types=1);

namespace Hestia\WebApp\Installers\Go;

use Hestia\WebApp\HestiaAppsSetup;

/** A Go app behind the domain (WEB > Apps), built into one program, with a starter app (HestiaCP kit). */
class GoSetup extends HestiaAppsSetup
{
    protected string $runtime = 'go';
    protected string $starter = 'go';

    protected array $info = [
        'name' => 'Go',
        'group' => 'apps',
        'version' => 'app',
        'thumbnail' => 'go-app.svg',
    ];

    protected array $config = [
        'form' => [],
        'database' => false,
        'resources' => [],
        'server' => ['php' => ['supported' => []]],
    ];
}

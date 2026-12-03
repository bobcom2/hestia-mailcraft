<?php

declare(strict_types=1);

namespace Hestia\WebApp\Installers\Flask;

use Hestia\WebApp\HestiaAppsSetup;

/** A Python (Flask, with gunicorn) app behind the domain (WEB > Apps), with a starter app (HestiaCP kit). */
class FlaskSetup extends HestiaAppsSetup
{
    protected string $runtime = 'python';
    protected string $starter = 'flask';

    protected array $info = [
        'name' => 'Flask',
        'group' => 'apps',
        'version' => 'app',
        'thumbnail' => 'python-app.svg',
    ];

    protected array $config = [
        'form' => [],
        'database' => false,
        'resources' => [],
        'server' => ['php' => ['supported' => []]],
    ];
}

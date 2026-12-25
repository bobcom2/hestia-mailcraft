<?php
/**
 * The mailbox authenticator in Roundcube (Hestia's kit: hcp_mfa).
 *
 * A sign-in whose password is right may still owe a code: from a new address, a new country, a
 * VPN. Whether it does is asked of the MailCraft proxy on this server (/security, the same that
 * MailCraft's own sign-in asks), with the visitor's address; while a code is owed, nothing of
 * Roundcube opens but the page that takes it. Settings gets a link to the mailbox's Security
 * page, where the app and the recovery contacts are set up.
 *
 * The holds (hcp_hold) come the same way: a sign-in that is held (an unusual place, and nothing
 * on file to ask the owner with) ends on a page that says so, and a session the owner or an
 * administrator ended ("Not me", a new password) is ended here within a minute.
 *
 * A server without the proxy, or without its helper, lets everybody by as before.
 *
 * $config['hestia_security_url']   where the proxy is asked (http://127.0.0.1:8790/security)
 * $config['hestia_security_page']  the Security page, next to MailCraft (https://webmail.example.com/security.html;
 *                                  the kit's reapply.py writes it)
 */
class hestia_security extends rcube_plugin
{
    private $rc;
    const CHECK_EVERY = 60;   // seconds between two questions whether the session was ended

    public function init()
    {
        $this->rc = rcmail::get_instance();
        $this->add_texts('localization/');
        $this->add_hook('login_after', [$this, 'login_after']);
        $this->add_hook('startup', [$this, 'startup']);
        $this->add_hook('settings_actions', [$this, 'settings_actions']);
        $this->register_action('plugin.hestia_security', [$this, 'code_page']);
        $this->register_action('plugin.hestia_security_open', [$this, 'open_page']);
    }

    /** One question to the proxy, as the mailbox signed in. [status, data]; status 0: not reached. */
    private function ask($body)
    {
        $url = (string) $this->rc->config->get('hestia_security_url', 'http://127.0.0.1:8790/security');
        $user = (string) $this->rc->get_user_name();
        $pass = (string) $this->rc->get_user_password();
        $agent = substr(preg_replace('/[\x00-\x1f\x7f]/', '', (string) ($_SERVER['HTTP_USER_AGENT'] ?? '')), 0, 200);
        $ip = preg_replace('/[^0-9a-fA-F:.]/', '', (string) rcube_utils::remote_addr());
        $context = stream_context_create(['http' => [
            'method' => 'POST',
            'timeout' => 8,
            'ignore_errors' => true,
            'header' => "Authorization: Basic " . base64_encode($user . ':' . $pass) . "\r\n"
                . "Content-Type: application/json\r\n"
                . "X-Forwarded-For: " . $ip . "\r\n"
                . "X-Hcp-Source: roundcube\r\n"
                . "User-Agent: " . $agent . "\r\n",
            'content' => json_encode($body),
        ]]);
        $text = @file_get_contents($url, false, $context);
        $status = 0;
        // PHP 8.4 and later: http_get_last_response_headers() ($http_response_header is deprecated in 8.5;
        // read by name so 8.5 does not warn about it here)
        $hcpHeaders = function_exists('http_get_last_response_headers') ? http_get_last_response_headers() : (get_defined_vars()['http_response_header'] ?? null);
        if (isset($hcpHeaders[0]) && preg_match('#^HTTP/\S+\s+(\d{3})#', $hcpHeaders[0], $m)) {
            $status = (int) $m[1];
        }
        $data = json_decode((string) $text, true);
        return [$status, is_array($data) ? $data : []];
    }

    /** The sign-in went all the way: this browser gets past the server's blocklists from now on. */
    private function known($known)
    {
        if (is_string($known) && preg_match('/^[0-9a-f]{32}$/', $known) && !headers_sent()) {
            setcookie('hcp_kb', $known, ['expires' => time() + 400 * 86400, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
        }
    }

    /** After the password was taken: is a code owed? Then the code page is where the sign-in lands. */
    public function login_after($args)
    {
        [$status, $gate] = $this->ask(['op' => 'gate', 'known' => (string) ($_COOKIE['hcp_kb'] ?? '')]);
        $this->known($gate['KNOWN'] ?? '');
        if ($status === 200 && ($gate['HELD'] ?? '') === 'yes') {
            // held: nothing opens. The session ends and a page says why.
            $user = (string) $this->rc->get_user_name();
            $this->rc->kill_session();
            $this->held_page($user, (string) ($gate['HELD_WHY'] ?? ''), (string) ($gate['HELD_BY'] ?? ''));
        }
        $_SESSION['hcp_mfa_since'] = time();
        $_SESSION['hcp_mfa_checked'] = time();
        if ($status === 200 && ($gate['LOCKED'] ?? '') === 'yes' && ($gate['ASK'] ?? '') !== 'yes') {
            // a new password is waited for: the sign-in lands on the way to change it
            $_SESSION['hcp_mfa_locked'] = true;
            $args['_task'] = 'settings';
            $args['_action'] = 'plugin.hestia_security_open';
            unset($args['_mbox'], $args['_uid']);
        }
        if ($status === 200 && ($gate['ASK'] ?? '') === 'yes') {
            $_SESSION['hcp_mfa_owed'] = [
                'methods' => array_values(array_intersect(['totp', 'email'], (array) ($gate['METHODS'] ?? []))),
                'email' => (string) ($gate['EMAIL'] ?? ''),
                'reasons' => array_map('strval', (array) ($gate['REASONS'] ?? [])),
                'sent' => false,
            ];
            $args['_task'] = 'mail';
            $args['_action'] = 'plugin.hestia_security';
            unset($args['_mbox'], $args['_uid']);
        }
        return $args;
    }

    /** While a code is owed, every request but the code page and signing out goes to the code page. */
    public function startup($args)
    {
        if (empty($_SESSION['user_id'])) {
            return $args;
        }
        if ($args['task'] !== 'logout' && $this->ended()) {
            $this->rc->kill_session();
            if ($this->rc->output instanceof rcmail_output_json || !empty($_REQUEST['_remote'])) {
                header('HTTP/1.1 403 Forbidden');
                exit;
            }
            header('Location: ./?_task=login');
            exit;
        }
        if (empty($_SESSION['hcp_mfa_owed'])) {
            return $args;
        }
        if ($args['task'] === 'logout' || $args['action'] === 'plugin.hestia_security') {
            return $args;
        }
        if ($this->rc->output instanceof rcmail_output_json || !empty($_REQUEST['_remote'])) {
            header('HTTP/1.1 403 Forbidden');
            exit;
        }
        $this->rc->output->redirect(['_task' => 'mail', '_action' => 'plugin.hestia_security']);
        return $args;
    }

    /** Whether this session was ended since it began (asked of the proxy once a minute). */
    private function ended()
    {
        $now = time();
        if (empty($_SESSION['hcp_mfa_since']) || $now - (int) ($_SESSION['hcp_mfa_checked'] ?? 0) < self::CHECK_EVERY) {
            return false;
        }
        $_SESSION['hcp_mfa_checked'] = $now;
        [$status, $data] = $this->ask(['op' => 'alive']);
        // (no answer, or one that is not about this: the session goes on)
        return $status === 200 && (int) ($data['ENDED'] ?? 0) >= (int) $_SESSION['hcp_mfa_since'];
    }

    /** What the two small pages share (their own: they must not depend on the skin being loaded). */
    private function page_top($title)
    {
        header('Content-Type: text/html; charset=UTF-8');
        header('Cache-Control: no-store');
        header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
        return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<meta name="robots" content="noindex"><title>' . htmlspecialchars($title, ENT_QUOTES, 'UTF-8') . '</title><style>'
            . ':root{color-scheme:light dark}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;box-sizing:border-box;'
            . 'background:#f2f2f4;color:#1d1d1f;font:15px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}'
            . '.card{width:100%;max-width:380px;box-sizing:border-box;background:#fff;border-radius:12px;padding:26px 24px 20px;box-shadow:0 2px 24px rgba(0,0,0,.12)}'
            . 'h1{margin:0 0 6px;font-size:20px;font-weight:600}p{margin:0 0 14px;color:#555;font-size:14px}p b{color:#1d1d1f;overflow-wrap:anywhere}'
            . 'label{display:block;margin:0 0 12px;font-size:13px;color:#444}'
            . 'input[name=code]{display:block;box-sizing:border-box;width:100%;margin-top:6px;padding:10px 12px;font:600 22px/1.2 ui-monospace,Consolas,monospace;letter-spacing:.3em;text-align:center;'
            . 'color:inherit;background:#fff;border:1px solid #c7c7cc;border-radius:8px}'
            . 'button{min-height:40px;padding:8px 16px;font:inherit;font-weight:600;border-radius:8px;cursor:pointer;border:1px solid #c7c7cc;background:transparent;color:inherit}'
            . 'button.go{color:#fff;background:#2f6fdf;border-color:#2f6fdf}button.link{min-height:0;padding:0;border:0;font-weight:400;color:#2f6fdf;text-decoration:underline}'
            . '.row{display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap;align-items:center}.err{color:#c4302b}.said{color:#1a7f37}.other{margin:14px 0 0;font-size:13px}'
            . 'a{color:#2f6fdf}input:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid #2f6fdf;outline-offset:2px}'
            . '@media (prefers-color-scheme:dark){body{background:#1c1c1e;color:#eee}.card{background:#2a2a2d;box-shadow:none}p{color:#b0b0b5}p b{color:#fff}label{color:#d0d0d4}'
            . 'input[name=code]{background:#1f1f21;border-color:#48484d}button{border-color:#5a5a60}button.link,a{color:#7fb0ff}.err{color:#ff7b72}.said{color:#56d364}}'
            . '</style></head><body>';
    }

    /** The page a held sign-in ends on (the session is over by now). BY "staff": the administrator
     *  holds the whole mailbox, and no place gets in. */
    private function held_page($user, $why, $by = '')
    {
        $q = fn($s) => htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
        $staff = $by === 'staff';
        $title = $staff ? 'This mailbox is held' : 'This sign-in is held';
        header('HTTP/1.1 403 Forbidden');
        echo $this->page_top($title)
            . '<div class="card" role="alert"><h1>' . $title . '</h1>'
            . '<p>The password for <b>' . $q($user) . '</b> is right, but ' . ($staff ? 'nobody can sign in to this mailbox right now.' : 'this sign-in was not let in.') . '</p>'
            . '<p>' . $q($why !== '' ? $why : 'It comes from a place this mailbox has not signed in from before. Your administrator has been told and can release it.') . '</p>'
            . ($staff ? '' : '<p>Signing in from a place you usually use still works.</p>')
            . '<div class="row"><a href="./?_task=login">Back to sign-in</a></div></div></body></html>';
        exit;
    }

    /** The page that takes the code (its own small page: it must not depend on the skin being loaded). */
    public function code_page()
    {
        $owed = $_SESSION['hcp_mfa_owed'] ?? null;
        if (!$owed) {
            $this->rc->output->redirect(['_task' => 'mail']);
            return;
        }
        $error = '';
        $said = '';
        $method = in_array('totp', $owed['methods'], true) ? 'totp' : 'email';
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            if (!$this->rc->check_request(rcube_utils::INPUT_POST)) {
                $error = 'This page was open too long. Try again.';
            } else {
                $do = (string) rcube_utils::get_input_value('do', rcube_utils::INPUT_POST);
                $asked = (string) rcube_utils::get_input_value('method', rcube_utils::INPUT_POST);
                $method = in_array($asked, $owed['methods'], true) ? $asked : $method;
                if ($do === 'send' && in_array('email', $owed['methods'], true)) {
                    [$status, $data] = $this->ask(['op' => 'send_code']);
                    $method = 'email';
                    if ($status === 200) {
                        $_SESSION['hcp_mfa_owed']['sent'] = $owed['sent'] = true;
                        $said = 'A code was sent to ' . ($data['SENT'] ?? 'your personal email') . '. It works for 10 minutes.';
                    } else {
                        $error = ucfirst((string) ($data['error'] ?? 'The code could not be sent.'));
                    }
                } elseif ($do === 'verify') {
                    $code = preg_replace('/[\s-]/', '', (string) rcube_utils::get_input_value('code', rcube_utils::INPUT_POST));
                    if (!preg_match('/^\d{6}$/', $code)) {
                        $error = 'Type the 6 digits of the code.';
                    } else {
                        [$status, $data] = $this->ask(['op' => 'prove', 'code' => $code, 'method' => $method, 'known' => (string) ($_COOKIE['hcp_kb'] ?? '')]);
                        if ($status === 200 && ($data['OK'] ?? '') === 'yes') {
                            $this->known($data['KNOWN'] ?? '');
                            // (Roundcube's own way: a plain unset comes back when the session is saved)
                            $this->rc->session->remove('hcp_mfa_owed');
                            $this->rc->output->redirect(['_task' => 'mail']);
                            return;
                        }
                        if ($status === 200 && ($data['HELD'] ?? '') === 'yes') {
                            $user = (string) $this->rc->get_user_name();
                            $this->rc->kill_session();
                            $this->held_page($user, (string) ($data['ERROR'] ?? ''), (string) ($data['HELD_BY'] ?? ''));
                        }
                        $error = $status === 200 ? (string) ($data['ERROR'] ?? "That code isn't right.")
                            : ($status === 429 ? 'Too many attempts. Wait a minute and try again.' : ucfirst((string) ($data['error'] ?? 'The mail server did not answer. Try again shortly.')));
                    }
                }
            }
        }
        $why = [
            'new_address' => "an address this mailbox hasn't signed in from before",
            'new_country' => "a country this mailbox hasn't signed in from before",
            'travel' => 'a place too far from the last sign-in to have travelled to',
            'hosting' => 'a VPN or hosting network',
            'attacked' => 'an address that has attacked this server',
        ];
        $reasons = array_map(fn($k) => $why[$k] ?? $k, $owed['reasons']) ?: ['somewhere new'];
        $q = fn($s) => htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
        $token = $q($this->rc->get_request_token());
        $mail = in_array('email', $owed['methods'], true);
        $app = in_array('totp', $owed['methods'], true);
        $wait = $method === 'email' && empty($owed['sent']);
        $how = $method === 'totp' ? 'Open your authenticator app and type the 6-digit code it shows for this mailbox.'
            : ($wait ? 'A code can be sent to your personal email, ' . $q($owed['email'] ?: 'the one on file') . '.'
                : 'Type the 6-digit code from the message sent to ' . $q($owed['email'] ?: 'your personal email') . '.');
        $action = $q($this->rc->url(['_task' => 'mail', '_action' => 'plugin.hestia_security']));
        $logout = $q($this->rc->url(['_task' => 'logout', '_token' => $this->rc->get_request_token()]));
        echo $this->page_top('Check that it’s you')
            . '<form class="card" method="post" action="' . $action . '" autocomplete="off">'
            . '<input type="hidden" name="_token" value="' . $token . '"><input type="hidden" name="method" value="' . $q($method) . '">'
            . '<h1>Check that it’s you</h1>'
            . '<p>This sign-in to <b>' . $q($this->rc->get_user_name()) . '</b> comes from ' . $q(implode(', and ', $reasons)) . '.</p>'
            . '<p>' . $how . '</p>'
            . ($wait ? '' : '<label>' . ($method === 'totp' ? 'Code from the app' : 'Code from the email')
                . '<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" autofocus></label>')
            . ($error !== '' ? '<p class="err" role="alert">' . $q($error) . '</p>' : '')
            . ($said !== '' ? '<p class="said" role="status">' . $q($said) . '</p>' : '')
            . '<div class="row"><a href="' . $logout . '">Sign out</a>'
            . ($wait ? '<button class="go" name="do" value="send">Send the code</button>' : '<button class="go" name="do" value="verify">Verify</button>')
            . '</div><p class="other">'
            . ($method === 'totp' && $mail ? '<button class="link" name="do" value="send" formnovalidate>Email me a code instead</button>' : '')
            . ($method === 'email' && !$wait ? '<button class="link" name="do" value="send" formnovalidate>Send another code</button>' : '')
            . ($method === 'email' && $app ? ($wait ? '' : ' · ') . '<button class="link" name="method" value="totp" formnovalidate>Use the authenticator app</button>' : '')
            . '</p></form></body></html>';
        exit;
    }

    /** Settings: an entry that leads to the mailbox's Security page. */
    public function settings_actions($args)
    {
        $args['actions'][] = [
            'action' => 'plugin.hestia_security_open',
            'class' => 'hestia-security',
            'label' => 'security',
            'title' => 'securitytitle',
            'domain' => 'hestia_security',
        ];
        return $args;
    }

    public function open_page()
    {
        $this->register_handler('plugin.body', [$this, 'open_body']);
        $this->rc->output->set_pagetitle($this->gettext('security'));
        $this->rc->output->send('plugin');
    }

    public function open_body()
    {
        $page = (string) $this->rc->config->get('hestia_security_page', '');
        $url = $page . '?email=' . rawurlencode((string) $this->rc->get_user_name());
        if (!empty($_SESSION['hcp_mfa_locked'])) {
            // (a new password is waited for: this page is where the sign-in landed)
            return html::div(['class' => 'box formcontent', 'style' => 'padding:20px;max-width:640px'],
                html::tag('h2', ['class' => 'boxtitle'], 'Change your password')
                . html::p(null, 'A new password is needed for this mailbox. Until it is changed, only the places this mailbox usually signs in from can sign in.')
                . ($page !== ''
                    ? html::p(null, html::a(['href' => $url . '#password', 'target' => '_blank', 'rel' => 'noopener', 'class' => 'button mainaction btn btn-primary'], 'Change it on the Security page'))
                    : html::p(null, 'Ask your administrator for the address of the Security page.'))
                . html::p(null, 'Changing it signs you out everywhere: sign in again with the new password.'));
        }
        return html::div(['class' => 'box formcontent', 'style' => 'padding:20px;max-width:640px'],
            html::tag('h2', ['class' => 'boxtitle'], rcube::Q($this->gettext('security')))
            . html::p(null, 'An authenticator app on your phone shows a code that a sign-in from a new address, a new country or a VPN must give besides your password. '
                . 'Set it up, and the ways to reach you when you lose the phone, on the Security page of your mailbox.')
            . ($page !== ''
                ? html::p(null, html::a(['href' => $url, 'target' => '_blank', 'rel' => 'noopener', 'class' => 'button mainaction btn btn-primary'], 'Open the Security page'))
                : html::p(null, 'Ask your administrator for the address of the Security page.')));
    }
}

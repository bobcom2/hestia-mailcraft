<?php
/**
 * The mailbox authenticator and the holds in Tachyon (Hestia's kit: hcp_mfa, hcp_hold).
 *
 * A sign-in whose password is right may still be held (an unusual place, and nothing on file
 * to ask the owner with), or owe a code (a new address, a new country, a VPN). Whether it does
 * is asked of the MailCraft proxy on this server (/security, the same that MailCraft's and
 * Roundcube's sign-ins ask), with the visitor's address. Tachyon has no page that takes a code:
 * a sign-in that owes one is sent to MailCraft, where giving the code once from the same place
 * opens this webmail from there too.
 *
 * A server without the proxy, or without its helper, lets everybody by as before.
 */
class HestiaSecurityPlugin extends \Tachyon\Plugins\AbstractPlugin
{
	const
		NAME = 'Hestia mailbox security',
		VERSION = '1.0',
		DESCRIPTION = 'Holds a sign-in from an unusual place, and asks for the mailbox authenticator\'s code, as the other webmails on this server do.';

	public function Init() : void
	{
		$this->addHook('login.success', 'LoginSuccess');
	}

	/** One question to the proxy, as the mailbox that signed in. [status, data]; status 0: not reached. */
	private function ask(string $sEmail, string $sPassword, array $aBody) : array
	{
		$sUrl = (string) $this->Config()->Get('plugin', 'url', 'http://127.0.0.1:8790/security');
		// (the visitor's own address: what the web server saw, or what it forwards when it is this machine)
		$sIp = \preg_replace('/[^0-9a-fA-F:.]/', '', (string) $this->Manager()->Actions()->Http()->GetClientIp(true));
		$sAgent = \substr(\preg_replace('/[\x00-\x1f\x7f]/', '', (string) ($_SERVER['HTTP_USER_AGENT'] ?? '')), 0, 200);
		$rContext = \stream_context_create(['http' => [
			'method' => 'POST',
			'timeout' => 8,
			'ignore_errors' => true,
			'header' => "Authorization: Basic " . \base64_encode($sEmail . ':' . $sPassword) . "\r\n"
				. "Content-Type: application/json\r\n"
				. "X-Forwarded-For: " . $sIp . "\r\n"
				. "X-Hcp-Source: tachyon\r\n"
				. "User-Agent: " . $sAgent . "\r\n",
			'content' => \json_encode($aBody),
		]]);
		$sText = @\file_get_contents($sUrl, false, $rContext);
		$iStatus = 0;
		// PHP 8.4 and later: http_get_last_response_headers() ($http_response_header is deprecated in 8.5;
		// read by name so 8.5 does not warn about it here)
		$hcpHeaders = \function_exists('http_get_last_response_headers') ? http_get_last_response_headers() : (get_defined_vars()['http_response_header'] ?? null);
		if (isset($hcpHeaders[0]) && \preg_match('#^HTTP/\S+\s+(\d{3})#', $hcpHeaders[0], $aMatch)) {
			$iStatus = (int) $aMatch[1];
		}
		$aData = \json_decode((string) $sText, true);
		return [$iStatus, \is_array($aData) ? $aData : []];
	}

	/**
	 * After the password was taken, before anything opens.
	 * @param \Tachyon\Model\Account $oAccount
	 */
	public function LoginSuccess($oAccount)
	{
		if (!\is_object($oAccount) || !\method_exists($oAccount, 'Email') || !\method_exists($oAccount, 'ImapPass')) {
			return;
		}
		try {
			[$iStatus, $aGate] = $this->ask((string) $oAccount->Email(), (string) $oAccount->ImapPass(), ['op' => 'gate', 'known' => (string) ($_COOKIE['hcp_kb'] ?? '')]);
		} catch (\Throwable $oError) {
			return;   // (nobody is locked out by this failing)
		}
		if (200 !== $iStatus) {
			return;
		}
		// the sign-in went all the way: this browser gets past the server's blocklists from now on
		$sKnown = $aGate['KNOWN'] ?? '';
		if (\is_string($sKnown) && \preg_match('/^[0-9a-f]{32}$/', $sKnown) && !\headers_sent()) {
			\setcookie('hcp_kb', $sKnown, ['expires' => \time() + 400 * 86400, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
		}
		$sPage = (string) ($aGate['PAGE'] ?? '');
		$sPage = \preg_match('#^https://[A-Za-z0-9.-]+/#', $sPage) ? \preg_replace('#/security\.html.*$#', '/', $sPage) : '';
		$sWords = '';
		if ('yes' === ($aGate['HELD'] ?? '')) {
			$sWords = (string) ($aGate['HELD_WHY'] ?? '');
			$sWords = '' !== $sWords ? $sWords
				: 'This sign-in is held: it comes from a place this mailbox has not signed in from before. Your administrator has been told and can release it.';
		} elseif ('yes' === ($aGate['ASK'] ?? '')) {
			$sWords = 'This sign-in comes from somewhere new and needs a code. '
				. ('' !== $sPage ? 'Open ' . $sPage . ', sign in there once from here and give the code. ' : 'Sign in to the other webmail of this server once from here and give the code. ')
				. 'Then sign in here again.';
		}
		if ('' !== $sWords) {
			throw new \Tachyon\Exceptions\ClientException(\Tachyon\Notifications::ClientViewError, new \RuntimeException($sWords));
		}
	}

	protected function configMapping() : array
	{
		return array(
			\Tachyon\Plugins\Property::NewInstance('url')
				->SetLabel('Where the mail proxy is asked')
				->SetDescription('The /security address of the MailCraft proxy on this server.')
				->SetDefaultValue('http://127.0.0.1:8790/security')
		);
	}
}

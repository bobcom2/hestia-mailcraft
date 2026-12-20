#!/usr/bin/env python3
"""Hestia: write the mail templates of the webmail client "mailcraft" (MailCraft at the root of
webmail.<domain>, its JMAP proxy under /jmap/). Run with the directory to write them into:

    make-templates.py /usr/local/hestia/data/templates/mail

As Hestia names them: nginx/default_mailcraft.(s)tpl where nginx stands before another web
server, nginx/mailcraft.(s)tpl where nginx is the web server, apache2/mailcraft.(s)tpl for the
web server behind nginx (Hestia wants one; nginx answers everything itself, so it is never asked).
"""
import os
import re
import sys

OUT = sys.argv[1]

# What nginx serves, the same in all four of its templates
BODY = r'''	location ~ /\.(?!well-known\/) {
		deny all;
		return 404;
	}

	# MailCraft: a static site (the program itself is the .wasm file)
	location / {
		try_files $uri $uri/ =404;
		types { application/wasm wasm; text/javascript js; text/html html; image/png png; font/ttf ttf; text/plain txt; }
		gzip on;
		gzip_types application/wasm text/javascript;
		add_header Cache-Control $mailcraft_cache always;
		add_header X-Content-Type-Options "nosniff" always;
		add_header Cross-Origin-Opener-Policy "same-origin" always;
	}

	location ~ ^/(README\.md|HOSTING\.md|_headers|LICENSE-[A-Z]+|.*\.bak[^/]*)$ {
		return 404;
	}

	# Where it was before it was a webmail client of its own
	location = /mailcraft {
		return 301 /;
	}

	location ^~ /mailcraft/ {
		return 301 /;
	}

	# Calendar apps (CalDAV) find the calendar here: the mail proxy, signed in with the mailbox
	location = /.well-known/caldav {
		return 301 /jmap/dav/;
	}

	# Contacts apps (CardDAV) find the organization's address book the same way
	location = /.well-known/carddav {
		return 301 /jmap/dav/;
	}

	# Mail apps that set themselves up (v-manage-mail-setup; the proxy's mailsetup.py): Thunderbird
	# and eM Client (autoconfig), Outlook (Autodiscover), and a page with the settings and a
	# profile for Apple devices. autoconfig. and autodiscover.<domain>, when they are on, answer
	# the three settings files and nothing else (the gate at the top of the server block).
	location = /mail/config-v1.1.xml {
		rewrite ^ /setup/autoconfig break;
		include /etc/nginx/snippets/hestia-mail-setup.conf;
	}

	location = /.well-known/autoconfig/mail/config-v1.1.xml {
		rewrite ^ /setup/autoconfig break;
		include /etc/nginx/snippets/hestia-mail-setup.conf;
	}

	location ~* ^/autodiscover/autodiscover\.xml$ {
		rewrite ^ /setup/autodiscover break;
		include /etc/nginx/snippets/hestia-mail-setup.conf;
	}

	location = /setup {
		return 301 /setup/;
	}

	location = /setup/ {
		include /etc/nginx/snippets/hestia-mail-setup.conf;
	}

	location = /setup/apple.mobileconfig {
		rewrite ^ /setup/apple break;
		include /etc/nginx/snippets/hestia-mail-setup.conf;
	}

	# The JMAP proxy MailCraft talks to (jmap-proxy.service)
	location ^~ /jmap/ {
		# Banned by fail2ban: the sign-in page says "Too many attempts"
		if ($jmap_banned) {
			return 429;
		}
		limit_req zone=jmap_proxy burst=60 nodelay;
		limit_req_status 429;
		client_max_body_size 50m;
		proxy_pass http://127.0.0.1:8790/;
		proxy_http_version 1.1;
		proxy_set_header Host $host;
		proxy_set_header X-Forwarded-For $remote_addr;
		proxy_set_header X-Forwarded-Proto $scheme;
		proxy_buffering off;
		proxy_read_timeout 300s;
		add_header Cache-Control "no-store" always;
	}

	location /error/ {
		alias /var/www/document_errors/;
	}

	proxy_hide_header Upgrade;
'''

HEAD = r'''server {
	listen      %ip%:%{port}%{ssl};
	server_name %domain_idn% %alias_idn%;
	root        /opt/mailcraft-web;
	index       index.html;
	access_log  /var/log/nginx/domains/%domain%.log combined;
	error_log   /var/log/nginx/domains/%domain%.error.log error;

'''
# autoconfig. and autodiscover.<domain> (v-manage-mail-setup puts them among the webmail's names)
# are there for mail apps only. On them the settings files and the certificate's check are
# answered, and everything else is a 404: no sign-in page, no /setup/, no /jmap/, no files. It
# stands before the redirect to https, which would send a browser on to webmail.<domain>.
# hcp_mailsetup.py looks for $setup_only to tell a configuration written before this.
GATE = r'''	# autoconfig. and autodiscover.<domain>: the mail apps' settings files, and nothing else
	set $setup_only "";
	if ($host ~ ^(autoconfig|autodiscover)\.) {
		set $setup_only 1;
	}
	if ($uri ~ ^/(mail|\.well-known/autoconfig/mail)/config-v1\.1\.xml$) {
		set $setup_only "";
	}
	if ($uri ~* ^/autodiscover/autodiscover\.xml$) {
		set $setup_only "";
	}
	if ($uri ~ ^/\.well-known/acme-challenge/) {
		set $setup_only "";
	}
	if ($setup_only) {
		return 404;
	}

'''
PLAIN = r'''	include %home%/%user%/conf/mail/%root_domain%/nginx.forcessl.conf*;

'''
SSL = r'''	ssl_certificate     %ssl_pem%;
	ssl_certificate_key %ssl_key%;

	# TLS 1.3 0-RTT anti-replay
	if ($anti_replay = 307) { return 307 https://$host$request_uri; }
	if ($anti_replay = 425) { return 425; }

'''
TAIL = r'''
	include %home%/%user%/conf/mail/%root_domain%/%{system}%.{ssl}conf_*;
}
'''

APACHE = r'''<VirtualHost %ip%:%{port}%>
    ServerName %domain_idn%
    ServerAlias %alias_idn%
    Alias / /opt/mailcraft-web/
    Alias /error/ %home%/%user%/web/%root_domain%/document_errors/
{ssl}
    <Directory /opt/mailcraft-web/>
        Options -Indexes
        AllowOverride None
        Require all granted
    </Directory>

    IncludeOptional %home%/%user%/conf/mail/%root_domain%/%web_system%.{conf}conf_*
</VirtualHost>
'''
APACHE_SSL = r'''
    SSLEngine on
    SSLVerifyClient none
    SSLCertificateFile         %home%/%user%/conf/mail/%root_domain%/ssl/%root_domain%.crt
    SSLCertificateKeyFile      %home%/%user%/conf/mail/%root_domain%/ssl/%root_domain%.key
'''


# What each mail setup location does: the question to the JMAP proxy (mailsetup.py). The ban
# comes before the location's rewrite (a "rewrite ... break" ends nginx's rewrite directives, "if"
# among them).
SETUP_BAN = '''		if ($jmap_banned) {
			return 429;
		}
'''
SETUP = '''		limit_req zone=jmap_proxy burst=20 nodelay;
		limit_req_status 429;
		client_max_body_size 64k;
		proxy_pass http://127.0.0.1:8790;
		proxy_http_version 1.1;
		proxy_set_header Host $host;
		proxy_set_header X-Forwarded-For $remote_addr;
		proxy_set_header X-Forwarded-Proto $scheme;
		proxy_set_header Authorization "";
		proxy_read_timeout 30s;
		add_header Cache-Control "no-store" always;
'''
BODY = re.sub(r'((?:\t\trewrite [^\n]*\n)?)\t\tinclude /etc/nginx/snippets/hestia-mail-setup\.conf;\n',
              lambda m: SETUP_BAN + m.group(1) + SETUP, BODY)


def write(path, text):
    path = os.path.join(OUT, path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', newline='\n') as f:
        f.write(text)
    os.chmod(path, 0o644)


for name, port, system in (('default_mailcraft', 'proxy', 'proxy_system'), ('mailcraft', 'web', 'web_system')):
    write(f'nginx/{name}.tpl',
          HEAD.replace('{port}', port + '_port').replace('{ssl}', '') + GATE + PLAIN + BODY + TAIL.replace('{system}', system).replace('{ssl}', ''))
    write(f'nginx/{name}.stpl',
          HEAD.replace('{port}', port + '_ssl_port').replace('{ssl}', ' ssl') + GATE + SSL + BODY + TAIL.replace('{system}', system).replace('{ssl}', 'ssl.'))
write('apache2/mailcraft.tpl', APACHE.replace('{port}', 'web_port').replace('{ssl}', '').replace('{conf}', ''))
write('apache2/mailcraft.stpl', APACHE.replace('{port}', 'web_ssl_port').replace('{ssl}', APACHE_SSL).replace('{conf}', 'ssl.'))

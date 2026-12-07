#=========================================================================#
# Web app (HestiaCP kit: v-add-web-app): visitors go to the domain's app, #
# on the local port in conf/web/%domain%/hestia-app.conf                  #
#=========================================================================#

server {
	listen      %ip%:%proxy_port%;
	server_name %domain_idn% %alias_idn%;
	error_log   /var/log/%web_system%/domains/%domain%.error.log error;

	include %home%/%user%/conf/web/%domain%/nginx.forcessl.conf*;
	include %home%/%user%/conf/web/%domain%/hestia-app.conf*;

	location ~ /\.(?!well-known\/|file) {
		deny all;
		return 404;
	}

	location / {
		proxy_pass         http://127.0.0.1:$hestia_app_port;
		proxy_http_version 1.1;
		proxy_set_header   Host              $host;
		proxy_set_header   X-Real-IP         $remote_addr;
		proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
		proxy_set_header   X-Forwarded-Proto $scheme;
		proxy_set_header   X-Forwarded-Host  $host;
		proxy_set_header   Upgrade           $http_upgrade;
		proxy_set_header   Connection        $http_connection;
		# pages uncompressed from the app (nginx compresses them), so a maintenance notice can be added
		proxy_set_header   Accept-Encoding   "";
		proxy_read_timeout 300s;
		proxy_send_timeout 300s;
		# The app is stopped (or doesn't answer): the domain's own site instead, public_html
		# through the web server. Errors the app itself sends go to the visitor as they are.
		error_page 502 504 = @hestia_site;
		access_log /var/log/%web_system%/domains/%domain%.log combined;
		access_log /var/log/%web_system%/domains/%domain%.bytes bytes;
	}

	location @hestia_site {
		proxy_pass http://%ip%:%web_port%;
		access_log /var/log/%web_system%/domains/%domain%.log combined;
		access_log /var/log/%web_system%/domains/%domain%.bytes bytes;
	}

	# Planned server maintenance as JSON, for the app's pages to show it their own way
	location = /.well-known/hestia-maintenance.json {
		alias /var/lib/hestia-maintenance/public.json;
		default_type application/json;
		open_file_cache off;
		add_header Cache-Control "no-store" always;
		add_header Access-Control-Allow-Origin "*" always;
	}
	location = /.well-known/hestia-maintenance.js {
		alias /var/lib/hestia-maintenance/hestia-maintenance.js;
		default_type application/javascript;
		open_file_cache off;
		add_header Cache-Control "no-cache" always;
	}

	location /error/ {
		alias %home%/%user%/web/%domain%/document_errors/;
	}

	include %home%/%user%/conf/web/%domain%/nginx.conf_*;
}

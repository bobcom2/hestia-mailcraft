#=========================================================================#
# Security dashboard (HestiaCP kit: v-change-sys-security-dashboard):     #
# the address of its own. Without encryption nothing is shown: visitors   #
# are sent to https, and the certificate checks still get their answers.  #
#=========================================================================#

server {
	listen      %ip%:%proxy_port%;
	server_name %domain_idn% %alias_idn%;
	error_log   /var/log/%web_system%/domains/%domain%.error.log error;

	include %home%/%user%/conf/web/%domain%/nginx.forcessl.conf*;

	location ~ /\.(?!well-known\/|file) {
		deny all;
		return 404;
	}

	location / {
		return 301 https://$host$request_uri;
	}

	include %home%/%user%/conf/web/%domain%/nginx.conf_*;
}

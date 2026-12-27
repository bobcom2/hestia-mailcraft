#!/usr/bin/perl
# HestiaCP: remote desktop to a Mac that belongs to the organization. Set up once by an administrator of
# the Mac, with the one-time command from the security dashboard (Devices, the Mac, Remote desktop).
#
# What setting it up does:
#  1. keeps a copy of this script in /Library/Application Support/Hestia Remote Desktop, which only
#     root can open;
#  2. adds a launch daemon (com.hestiacp.remote-desktop) that runs from the moment the Mac starts.
# It does not turn Screen Sharing on: macOS wants a person to do that, in System Settings, General,
# Sharing. Setting this up says so when it is off.
# What the daemon does: it keeps one connection open to __SERVER__. When an administrator opens a session
# in the dashboard, it joins that session to this Mac's own Screen Sharing port (5900 on 127.0.0.1, never
# another computer or port). macOS then asks for a user name and password of this Mac, as always. The
# part that talks to the network runs as nobody, not as root. It sees no screen, keeps no password, and
# takes no other order: it never runs commands it is sent, and never updates itself.
# It uses only what comes with macOS. To take it away: run the copy with --remove as root, or let the Mac
# go in the dashboard.
use strict;
use warnings;
use Digest::SHA qw(sha1_base64);
use File::Glob qw(bsd_glob);
use IO::Socket::INET;
use IO::Select;
use JSON::PP;
use MIME::Base64 qw(encode_base64);
use POSIX qw(:errno_h :sys_wait_h);

my $SERVER = '__SERVER__';
my $CODE = '__CODE__';
my $VERSION = '1';
my $PORT = 5900;
my $DIR = '/Library/Application Support/Hestia Remote Desktop';
my $COPY = "$DIR/hestia-desktop.pl";
my $STATE = "$DIR/state.json";
my $LOG = "$DIR/log.txt";
my $LABEL = 'com.hestiacp.remote-desktop';
my $PLIST = "/Library/LaunchDaemons/$LABEL.plist";
my $GONE = 9;
my $MOST = 1024 * 1024;     # what may wait on its way before the other side is read again
$| = 1;

sub note { my @t = localtime; printf STDERR "%s %s\n", POSIX::strftime('%Y-%m-%d %H:%M:%S', @t), join('', @_); }
sub stop_here { print STDERR "$_[0]\n"; exit 1; }

sub slurp { my ($f) = @_; open(my $h, '<', $f) or return ''; local $/; my $t = <$h>; close $h; return defined $t ? $t : ''; }

# what a program of the system prints
sub ask_system { my @c = @_; my $pid = open(my $h, '-|', @c) or return ''; local $/; my $t = <$h>; close $h; return defined $t ? $t : ''; }

# ---- this Mac's Screen Sharing: '' when something listens on its port, else off
sub why {
	if (-x '/usr/sbin/netstat') {
		return ask_system('/usr/sbin/netstat', '-an', '-p', 'tcp') =~ /[.:]$PORT\s+\S+\s+LISTEN/ ? '' : 'off';
	}
	my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $PORT, Timeout => 3) or return 'off';
	close $s;
	return '';
}

# ---- a websocket, as far as needed
sub noise { my ($n) = @_; open(my $h, '<:raw', '/dev/urandom') or die "no random numbers\n"; my $b = ''; sysread($h, $b, $n) == $n or die "no random numbers\n"; close $h; return $b; }

sub frame {
	my ($op, $data) = @_;
	my $n = length $data;
	my $mask = noise(4);
	my $size = $n < 126 ? pack('C', 0x80 | $n) : $n < 65536 ? pack('Cn', 0x80 | 126, $n) : pack('CNN', 0x80 | 127, 0, $n);
	return pack('C', 0x80 | $op) . $size . $mask . ($data ^ substr($mask x (int($n / 4) + 1), 0, $n));
}

# the first whole frame in $$buf, taken out of it: (op, data), or nothing yet
sub take {
	my ($buf) = @_;
	return if length($$buf) < 2;
	my ($a, $n) = unpack('CC', $$buf);
	my $at = 2;
	die "a masked frame\n" if $n & 0x80;
	if ($n == 126) { return if length($$buf) < 4; $n = unpack('n', substr($$buf, 2, 2)); $at = 4; }
	elsif ($n == 127) { return if length($$buf) < 10; my ($hi, $lo) = unpack('NN', substr($$buf, 2, 8)); die "too large\n" if $hi; $n = $lo; $at = 10; }
	die "too large\n" if $n > 8 * 1024 * 1024;
	return if length($$buf) < $at + $n;
	my $data = substr($$buf, $at, $n);
	substr($$buf, 0, $at + $n) = '';
	return ($a & 0x0f, $data);
}

# opens one to the server: the certificate and its name are checked
sub open_socket {
	my ($path) = @_;
	$SERVER =~ m{^https://([A-Za-z0-9.-]+)(?::(\d+))?$} or die "not a server\n";
	my ($host, $port) = ($1, $2 || 443);
	my %ca = -r '/etc/ssl/cert.pem' && !$ENV{SSL_CERT_FILE} ? (SSL_ca_file => '/etc/ssl/cert.pem') : ();
	my $s = IO::Socket::SSL->new(PeerHost => $host, PeerPort => $port, Timeout => 30, SSL_hostname => $host,
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_PEER(), SSL_verifycn_name => $host, SSL_verifycn_scheme => 'http', %ca)
		or die 'no connection: ' . ($IO::Socket::SSL::SSL_ERROR || $!) . "\n";
	my $key = encode_base64(noise(16), '');
	my $name = $port == 443 ? $host : "$host:$port";
	print $s "GET /mdm/remote/$path HTTP/1.1\r\nHost: $name\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: $key\r\nSec-WebSocket-Version: 13\r\nUser-Agent: hestia-remote-desktop/$VERSION\r\n\r\n";
	my ($head, $until) = ('', time + 30);
	while ($head !~ /\r\n\r\n/) {
		die "no answer\n" if time > $until || length($head) > 16384;
		next if !$s->pending && !IO::Select->new($s)->can_read(5);
		my $n = sysread($s, $head, 1, length $head);
		die "the server hung up\n" if defined $n && !$n;
	}
	my $want = sha1_base64($key . '258EAFA5-E914-47DA-95CA-C5AB0DC85B11') . '=';
	die 'the server said: ' . ($head =~ /^([^\r]*)/)[0] . "\n" unless $head =~ m{^HTTP/1\.1 101 } && $head =~ /^Sec-WebSocket-Accept:\s*\Q$want\E\s*$/im;
	$s->blocking(0);
	return $s;
}

# what can be read from $s now, added to $$buf: false when the other side is done
sub gather {
	my ($s, $buf) = @_;
	$! = 0;
	my $n = sysread($s, $$buf, 65536, length $$buf);
	return 1 if $n;
	return 0 if defined $n;
	return 1 if $!{EAGAIN} || $!{EWOULDBLOCK} || $!{EINTR};
	return ref($s) =~ /SSL/ && ($IO::Socket::SSL::SSL_ERROR || 0) =~ /want/i ? 1 : 0;
}

# as much of $$buf as $s takes now
sub give {
	my ($s, $buf) = @_;
	$! = 0;
	my $n = syswrite($s, $$buf, length($$buf) > 16384 ? 16384 : length($$buf));
	if ($n) { substr($$buf, 0, $n) = ''; return 1; }
	return 1 if $!{EAGAIN} || $!{EWOULDBLOCK} || $!{EINTR};
	return ref($s) =~ /SSL/ && ($IO::Socket::SSL::SSL_ERROR || 0) =~ /want/i ? 1 : 0;
}

# waits until something can be read or written, at most $secs
sub ready {
	my ($secs, $read, $write) = @_;
	my ($r, $w) = ('', '');
	for (@$read) { vec($r, fileno $_, 1) = 1; $secs = 0 if ref($_) =~ /SSL/ && $_->pending; }
	vec($w, fileno $_, 1) = 1 for @$write;
	select($r, $w, undef, $secs);
	return ($r, $w);
}

sub send_all { my ($s, $data) = @_; my $until = time + 30; while (length $data) { die "the connection is stuck\n" if time > $until; my (undef, $w) = ready(5, [], [$s]); give($s, \$data) or die "the connection ended\n"; } }

# ---- one session: bytes between the server and this Mac's own Screen Sharing, until either side ends it
sub join_session {
	my ($word) = @_;
	my $ws = open_socket('pipe');
	my $own = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $PORT, Timeout => 5);
	send_all($ws, frame(1, encode_json({ pipe => $word, $own ? () : (failed => 'yes') })));
	return if !$own;
	$own->blocking(0);
	setsockopt($own, Socket::IPPROTO_TCP(), Socket::TCP_NODELAY(), 1);
	my ($in, $to_own, $to_ws) = ('', '', '');
	while (1) {
		my ($r, $w) = ready(60, [length($to_own) < $MOST ? $ws : (), length($to_ws) < $MOST ? $own : ()], [length $to_ws ? $ws : (), length $to_own ? $own : ()]);
		if (vec($r, fileno $ws, 1) || $ws->pending) {
			gather($ws, \$in) or last;
			while (my ($op, $data) = take(\$in)) {
				if ($op == 8) { return; }
				elsif ($op == 9) { $to_ws .= frame(10, $data); }
				elsif ($op == 2 || $op == 0) { $to_own .= $data; }
			}
		}
		if (vec($r, fileno $own, 1)) {
			my $got = '';
			gather($own, \$got) or last;
			$to_ws .= frame(2, $got) if length $got;
		}
		if (length $to_ws) { give($ws, \$to_ws) or last; }
		if (length $to_own) { give($own, \$to_own) or last; }
	}
}

# ---- the main connection: says this Mac is there, and opens a way to its Screen Sharing when asked
sub link_up {
	my ($me) = @_;
	my $ws = open_socket('computer');
	my $why = why();
	my ($in, $heard, $said, %joined) = ('', time, time);
	send_all($ws, frame(1, encode_json({ hello => 'computer', id => $me->{id}, secret => $me->{secret}, version => $VERSION, ready => $why ? 'no' : 'yes', why => $why })));
	while (1) {
		my ($r) = ready(5, [$ws], []);
		while ((my $pid = waitpid(-1, WNOHANG)) > 0) { delete $joined{$pid}; }
		die "nothing heard from the server for two minutes\n" if time - $heard > 130;
		if (time - $said >= 40) {
			$why = why();
			send_all($ws, frame(1, encode_json({ ready => $why ? 'no' : 'yes', why => $why })));
			$said = time;
		}
		next if !vec($r, fileno $ws, 1) && !$ws->pending;
		gather($ws, \$in) or die "the server ended the connection\n";
		while (my ($op, $data) = take(\$in)) {
			$heard = time;
			die "the server ended the connection\n" if $op == 8;
			if ($op == 9) { send_all($ws, frame(10, $data)); next; }
			next if $op != 1;
			my $m = eval { decode_json($data) };
			next if ref $m ne 'HASH';
			return $GONE if ($m->{gone} || '') eq 'yes';
			if ($m->{error}) { note("the server said: $m->{error}"); return 1; }
			note('connected') if $m->{ok};
			if (defined $m->{open} && $m->{open} =~ /^([A-Za-z0-9_-]{20,64})$/ && keys(%joined) < 3) {
				my $word = $1;
				note('a session was opened');
				my $pid = fork;
				if (defined $pid && !$pid) {
					# (this copy of the main connection is let go without a word to the server)
					$ws->close(SSL_no_shutdown => 1);
					eval { join_session($word); 1 } or note("the session did not start: $@");
					POSIX::_exit(0);
				}
				$joined{$pid} = 1 if $pid;
			}
		}
	}
}

sub need_ssl { return eval { require IO::Socket::SSL; 1 }; }

# the daemon: root only starts it and takes it away; what talks to the network is nobody
sub run {
	need_ssl() or stop_here('This Mac has no IO::Socket::SSL for its Perl.');
	my $me = decode_json(slurp($STATE) || '{}');
	my $pause = 5;
	truncate($LOG, 0) if $> == 0 && (-s $LOG || 0) > 300000;
	while (1) {
		my $since = time;
		my $pid = fork;
		defined $pid or stop_here('no room for another process');
		if (!$pid) {
			if ($> == 0) {
				my ($uid, $gid) = (getpwnam 'nobody')[2, 3];
				$) = "$gid $gid";
				POSIX::setgid($gid);
				POSIX::setuid($uid);
				if (!$> || !$<) { note('could not become nobody'); POSIX::_exit(1); }
			}
			chdir '/';
			my $end = eval { link_up($me) };
			if (!defined $end) { (my $e = $@ || 'ended') =~ s/\s+$//; note("not connected: $e"); $end = 0; }
			POSIX::_exit($end);
		}
		waitpid($pid, 0);
		my $end = $? >> 8;
		if ($end == $GONE) { note('let go by the server'); remove_all(); exit 0; }
		$pause = time - $since >= 120 ? 5 : $pause * 2 > 300 ? 300 : $pause * 2;
		$pause = 600 if $end == 1;
		sleep($pause + int rand 5);
	}
}

# ---- setting it up (root, once), and taking it away
sub remove_all {
	unlink $PLIST;
	if ($DIR =~ m{/Hestia Remote Desktop$}) { unlink bsd_glob("$DIR/*"); rmdir $DIR; }
	# last: this ends the daemon itself
	system('/bin/launchctl', 'bootout', "system/$LABEL") if -x '/bin/launchctl';
}

sub post {
	my ($body) = @_;
	my $f = "$DIR/ask.json";
	open(my $h, '>', $f) or stop_here("$f: $!");
	print $h encode_json($body);
	close $h;
	my $text = ask_system('/usr/bin/curl', '-sS', '-m', '60', '-H', 'Content-Type: application/json', '--data-binary', "\@$f", "$SERVER/device-check/");
	unlink $f;
	my $r = eval { decode_json($text) };
	ref $r eq 'HASH' or stop_here('The server did not answer.');
	stop_here("The server said: $r->{error}") if $r->{error};
	return $r;
}

sub install {
	stop_here('This is for a Mac.') if $^O ne 'darwin';
	stop_here('Run the command as it is shown in the dashboard, with sudo.') if $> != 0;
	stop_here('Get the command in the security dashboard: Devices, this Mac, Remote desktop.') if $CODE !~ /^[A-Z0-9]{12}$/;
	need_ssl() or stop_here('The Perl that comes with this version of macOS can not make a secure connection (IO::Socket::SSL is missing). Nothing was changed.');
	print "This Mac will be reachable from $SERVER, with a user name and password of this Mac.\n";
	umask 077;
	system('/bin/launchctl', 'bootout', "system/$LABEL") if -e $PLIST;
	mkdir $DIR, 0700;
	chown 0, 0, $DIR;
	chmod 0700, $DIR;
	system('/usr/bin/curl', '-fsS', '-m', '60', '-o', $COPY, "$SERVER/device-check/?script=desktop-mac") == 0 or stop_here('The script could not be fetched.');
	my ($serial) = ask_system('/usr/sbin/ioreg', '-rd1', '-c', 'IOPlatformExpertDevice') =~ /"IOPlatformSerialNumber"\s*=\s*"([^"]+)"/;
	my $r = post({ action => 'desktop-setup', code => $CODE, kind => 'macos', serial => $serial || '' });
	open(my $h, '>', $STATE) or stop_here("$STATE: $!");
	print $h encode_json({ id => $r->{ID}, secret => $r->{SECRET} });
	close $h;
	unlink $LOG;
	open($h, '>', $PLIST) or stop_here("$PLIST: $!");
	print $h <<"PLIST";
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>$LABEL</string>
	<key>ProgramArguments</key><array><string>/usr/bin/perl</string><string>$COPY</string><string>--run</string></array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
	<key>ThrottleInterval</key><integer>30</integer>
	<key>StandardErrorPath</key><string>$LOG</string>
</dict>
</plist>
PLIST
	close $h;
	chmod 0644, $PLIST;
	system('/bin/launchctl', 'bootstrap', 'system', $PLIST) == 0 or stop_here('macOS did not start the helper.');
	print "Connecting...\n";
	for (1 .. 30) {
		sleep 1;
		next if slurp($LOG) !~ / connected$/m;
		print "Done: $r->{NAME} is connected. Open it in the dashboard.\n";
		print "Screen Sharing is still off on this Mac: turn it on in System Settings, General, Sharing.\n" if why();
		return;
	}
	print "It is set up, but has not connected yet. It keeps trying. What it says is in $LOG\n";
}

my $what = $ARGV[0] || '';
if ($what eq '--run') { $STATE = $ARGV[2] if ($ARGV[1] || '') eq '--state' && $ARGV[2]; run(); }
elsif ($what eq '--remove') { stop_here('Run this with sudo.') if $> != 0; print "Remote desktop from the dashboard is taken off this Mac.\n"; remove_all(); }
else { install(); }

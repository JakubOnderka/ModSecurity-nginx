#!/usr/bin/perl

# Tests for phase 3 interventions blocked by HTTP/3 stream flow control.

use warnings;
use strict;

use IO::Socket::INET;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
    ->has(qw/http http_v3 proxy fastcgi cryptx/)
    ->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%
daemon off;

events {}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen 127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRule ARGS "@streq block403" "id:1,phase:3,deny,log,status:403"
            SecRule ARGS "@streq redirect302" "id:2,phase:3,log,status:302,redirect:http://www.example.com/blocked"
        ';

        location /static/ {
            alias %%TESTDIR%%/;
        }

        location /proxy/ {
            proxy_pass http://127.0.0.1:8082/;
        }

        location /fastcgi/ {
            fastcgi_pass 127.0.0.1:8083;
        }
    }
}
EOF

$t->write_file('openssl.conf', <<'EOF');
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $dir = $t->testdir();
system('openssl req -x509 -new '
    . "-config $dir/openssl.conf -subj /CN=localhost/ "
    . "-out $dir/localhost.crt -keyout $dir/localhost.key "
    . ">>$dir/openssl.out 2>&1") == 0
    or die "Can't create certificate: $!\n";

$t->write_file('phase3', 'ORIGINAL-BODY-MARKER');
chmod 0755, $dir;
$t->run_daemon(\&http_daemon, port(8082));
$t->run_daemon(\&fastcgi_daemon, port(8083));
$t->waitforsocket('127.0.0.1:' . port(8082));
$t->waitforsocket('127.0.0.1:' . port(8083));
$t->run();
$t->plan(13);

my ($status, $body, $headers);

($status, $body) = h3_block('/static/phase3?what=block403');
is($status, 403, 'static phase 3 denial under HTTP/3 flow control');
like($body, qr/403 Forbidden.*<\/html>/s, 'HTTP/3 error page completes');
unlike($body, qr/ORIGINAL-BODY-MARKER/, 'HTTP/3 original body is dropped');

($status, $body, $headers) = h3_block(
    '/static/phase3?what=redirect302');
is($status, 500, 'unsupported redirect returns 500 under HTTP/3 flow control');
ok(!exists $headers->{location}, 'HTTP/3 unsupported redirect has no Location');
unlike($body, qr/ORIGINAL-BODY-MARKER/,
    'HTTP/3 unsupported redirect drops original body');

for my $kind ('proxy', 'fastcgi') {
    ($status, $body) = h3_block("/$kind/x?what=block403");
    is($status, 403, "$kind denial stops HTTP/3 handler");
    unlike($body, qr/ORIGINAL-BODY-MARKER|UPSTREAM/,
        "$kind denial does not leak HTTP/3 body");
}

($status, $body) = h3_block('/static/phase3');
like($body, qr/ORIGINAL-BODY-MARKER/,
    'server remains alive after blocked HTTP/3 requests');
unlike($t->read_file('error.log'), qr/exited on signal/,
    'no worker crash after HTTP/3 interventions');
like($t->read_file('error.log'),
    qr/intervention URLs are not supported by this module/,
    'unsupported HTTP/3 redirect is logged');

sub h3_block {
    my ($path) = @_;

    my $s = Test::Nginx::HTTP3->new(8980, opts => { 6 => 0 });
    my $sid = $s->new_stream({ path => $path });
    select undef, undef, undef, 0.1;
    $s->h3_max_data(65535, $sid);

    my $frames = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 2);
    my ($frame) = grep { $_->{type} eq 'HEADERS' && $_->{sid} == $sid }
        @$frames;
    my $body = join '', map { $_->{data} // '' }
        grep { $_->{type} eq 'DATA' && $_->{sid} == $sid } @$frames;

    return ($frame->{headers}->{':status'}, $body, $frame->{headers});
}

sub http_daemon {
    my $server = IO::Socket::INET->new(
        Proto => 'tcp',
        LocalAddr => '127.0.0.1:' . port(8082),
        Listen => 5,
        Reuse => 1
    ) or die "Can't create HTTP daemon: $!\n";

    while (my $client = $server->accept()) {
        $client->autoflush(1);
        while (<$client>) {
            last if /^\x0d?\x0a$/;
        }
        my $body = 'UPSTREAM';
        print $client "HTTP/1.1 200 OK\r\n"
            . "Content-Length: " . length($body)
            . "\r\nConnection: close\r\n\r\n$body";
        close $client;
    }
}

sub fastcgi_daemon {
    my $server = IO::Socket::INET->new(
        Proto => 'tcp',
        LocalAddr => '127.0.0.1:' . port(8083),
        Listen => 5,
        Reuse => 1
    ) or die "Can't create FastCGI daemon: $!\n";

    while (my $client = $server->accept()) {
        $client->autoflush(1);
        my $input = '';
        while ($client->sysread($input, 65536, length($input))) {
            last if fastcgi_stdin_ended($input);
        }

        print $client fastcgi_record(6,
                "Content-Type: text/plain\r\n\r\nORIGINAL-BODY-MARKER")
            . fastcgi_record(6, '')
            . fastcgi_record(3, "\0" x 8);
        close $client;
    }
}

sub fastcgi_stdin_ended {
    my ($input) = @_;

    while (length($input) >= 8) {
        my ($type, $len, $pad) = (unpack("CCnnCx", $input))[1, 3, 4];
        return 1 if $type == 5 && $len == 0;
        return 0 if length($input) < 8 + $len + $pad;
        substr($input, 0, 8 + $len + $pad, '');
    }

    return 0;
}

sub fastcgi_record {
    my ($type, $data) = @_;
    return pack("CCnnCx", 1, $type, 1, length($data), 0) . $data;
}

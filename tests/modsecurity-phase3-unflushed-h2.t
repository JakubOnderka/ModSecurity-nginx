#!/usr/bin/perl

# Tests for phase 3 interventions whose generated page cannot be flushed.

use warnings;
use strict;

use IO::Socket::INET;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
    ->has(qw/http http_v2 proxy cache fastcgi rewrite/);

$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%
daemon off;

events {}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;
    log_format cache '$request_uri $upstream_cache_status';

    server {
        listen 127.0.0.1:8080;
        listen 127.0.0.1:8081;
        http2 on;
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

        location /cache/ {
            proxy_pass http://127.0.0.1:8082/;
            proxy_cache one;
            proxy_cache_key $uri;
            proxy_cache_valid 200 1m;
            access_log %%TESTDIR%%/cache.log cache;
        }

        location /fastcgi/ {
            fastcgi_pass 127.0.0.1:8083;
        }

        location /errproxy/ {
            proxy_pass http://127.0.0.1:8082/;
            error_page 403 /err403;
        }

        location = /err403 {
            internal;
            proxy_pass http://127.0.0.1:8082/errpage;
        }
    }

}
EOF

$t->write_file('phase3', 'ORIGINAL-BODY-MARKER');
chmod 0755, $t->testdir();
$t->run_daemon(\&http_daemon, port(8082));
$t->run_daemon(\&fastcgi_daemon, port(8083));
$t->waitforsocket('127.0.0.1:' . port(8082));
$t->waitforsocket('127.0.0.1:' . port(8083));
$t->run();
$t->plan(30);

my ($status, $body, $headers);

($status, $body, $headers) = h2_block('/static/phase3?what=block403');
is($status, 403, 'static phase 3 denial with zero window');
like($body, qr/403 Forbidden.*<\/html>/s, 'static error page completes');
unlike($body, qr/ORIGINAL-BODY-MARKER/, 'static original body is dropped');

($status, $body, $headers) = h2_block('/static/phase3?what=redirect302');
is($status, 500, 'unsupported redirect returns 500 with zero window');
ok(!exists $headers->{location}, 'unsupported redirect has no Location');
like($body, qr/500 Internal Server Error.*<\/html>/s,
    'unsupported redirect error page completes');
unlike($body, qr/ORIGINAL-BODY-MARKER/,
    'unsupported redirect does not leak static body');

for my $kind ('proxy', 'fastcgi') {
    ($status, $body) = h2_block("/$kind/x?what=block403");
    is($status, 403, "$kind denial stops handler");
    unlike($body, qr/ORIGINAL-BODY-MARKER|UPSTREAM/, "$kind denial drops body");

    ($status, $body) = h2_block("/$kind/x?what=redirect302");
    is($status, 500, "$kind unsupported redirect stops handler");
    unlike($body, qr/ORIGINAL-BODY-MARKER|UPSTREAM/,
        "$kind redirect drops body");
}

like(http_get('/cache/phase3'), qr/UPSTREAM/, 'response is cached');

($status, $body) = h2_block('/cache/phase3?what=block403');
is($status, 403, 'cache-hit denial with zero window');
like($body, qr/403 Forbidden.*<\/html>/s, 'cache-hit error page completes');
unlike($body, qr/UPSTREAM/, 'cache-hit original body is dropped');

($status, $body, $headers) = h2_block(
    '/cache/phase3?what=redirect302');
is($status, 500, 'cache-hit unsupported redirect with zero window');
ok(!exists $headers->{location}, 'cache-hit unsupported redirect has no Location');
like($body, qr/500 Internal Server Error.*<\/html>/s,
    'cache-hit unsupported redirect page completes');
unlike($body, qr/UPSTREAM/, 'cache-hit unsupported redirect drops body');

my $error = http_get('/errproxy/phase3?what=block403');
like($error, qr/^HTTP.*403/s, 'proxied custom error page status');
like($error, qr/CUSTOM-ERROR-PAGE/, 'proxied custom error page is sent');
unlike($error, qr/UPSTREAM/, 'proxied custom error page is not replaced');

like(http_get('/static/phase3'), qr/ORIGINAL-BODY-MARKER/,
    'worker remains alive after blocked requests');
unlike($t->read_file('error.log'), qr/exited on signal/,
    'no worker crash after unflushed interventions');
$t->stop();
like($t->read_file('error.log'),
    qr/intervention URLs are not supported by this module/,
    'unsupported redirect is logged');
like($t->read_file('cache.log'), qr/HIT/, 'blocked response used cache');

sub h2_block {
    my ($path) = @_;

    my $s = Test::Nginx::HTTP2->new(port(8081));
    $s->h2_settings(0, 0x4 => 0);
    my $sid = $s->new_stream({ path => $path });
    my $frames = $s->read(all => [{ sid => $sid, fin => 0x4 }]);
    my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;

    $s->h2_window(65535, $sid);
    push @$frames, @{$s->read(all => [{ sid => $sid, fin => 1 }], wait => 1)};

    my $body = join '', map { $_->{data} // '' }
        grep { $_->{type} eq 'DATA' } @$frames;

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
        my $request = '';
        while (my $line = <$client>) {
            $request .= $line;
            last if $line =~ /^\x0d?\x0a$/;
        }

        my $body = $request =~ m{GET /errpage HTTP} ? 'CUSTOM-ERROR-PAGE'
            : 'UPSTREAM';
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

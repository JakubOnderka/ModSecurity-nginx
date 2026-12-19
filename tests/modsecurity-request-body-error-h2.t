#!/usr/bin/perl

# Tests for HTTP/2 request bodies rejected while ModSecurity waits for them.

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2/);

$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%
daemon off;

events {}

http {
    %%TEST_GLOBALS_HTTP%%

    client_max_body_size 16;
    lingering_timeout 1s;

    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRequestBodyAccess On
    ';

    server {
        listen 127.0.0.1:8080;
        http2 on;
        server_name localhost;
        location / {}
    }

    server {
        listen 127.0.0.1:8081;
        http2 on;
        server_name localhost;
        error_page 400 /error.html;
        location / {
            root %%TESTDIR%%;
        }
    }
}
EOF

$t->write_file('error.html', 'CUSTOM-ERROR-PAGE');
$t->run();
$t->plan(8);

is(h2_status('/short', 'short', '10'), 400, 'short body is rejected');
is(h2_status('/long', 'too long', '2'), 400, 'long body is rejected');
is(h2_status('/large', 'x' x 32), 413, 'oversized body is rejected');
like(h2_status('/error-short', 'short', '10', 8081), qr/^(?:400|403)$/,
    'error-page body pass is finalized');

$t->stop();

my $log = $t->read_file('access.log');
like($log, qr!"POST /short HTTP/2\.0" 400 !,
    'short body request is logged');
like($log, qr!"POST /long HTTP/2\.0" 400 !,
    'long body request is logged');
like($log, qr!"POST /large HTTP/2\.0" 413 !,
    'oversized body request is logged');
like($log, qr!"POST /error-short HTTP/2\.0" (?:400|403) !,
    'error-page body request is logged');

undef $t;

sub h2_status {
    my ($uri, $body, $length, $port) = @_;

    my $s = Test::Nginx::HTTP2->new(port($port // 8080));
    my @headers = (
        { name => ':method', value => 'POST' },
        { name => ':scheme', value => 'http' },
        { name => ':path', value => $uri },
        { name => ':authority', value => 'localhost' },
    );
    push @headers, { name => 'content-length', value => $length }
        if defined $length;

    my $sid = $s->new_stream({ body => $body, headers => \@headers });
    my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
    my ($frame) = grep {
        $_->{type} eq 'HEADERS' && $_->{sid} == $sid
    } @$frames;

    return $frame->{headers}->{':status'};
}

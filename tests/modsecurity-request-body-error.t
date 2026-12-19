#!/usr/bin/perl

# Tests for request bodies rejected by nginx while ModSecurity waits for them.

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/);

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
        server_name localhost;
        location / {}
    }

    server {
        listen 127.0.0.1:8081;
        server_name localhost;
        error_page 400 413 /error.html;
        location / {
            root %%TESTDIR%%;
        }
    }
}
EOF

$t->write_file('error.html', 'CUSTOM-ERROR-PAGE');
$t->run();
$t->plan(9);

like(http_late_body('/malformed', 'zz' . CRLF), qr/^HTTP.*400/,
    'malformed chunk is rejected and finalized');
like(http_late_body('/large', '20' . CRLF . 'x'), qr/^HTTP.*413/,
    'oversized chunk is rejected and finalized');
like(http_late_body('/error-malformed', 'zz' . CRLF, 8081),
    qr/^HTTP.*(?:400|403)/,
    'malformed chunk error_page pass is finalized');
like(http_late_body('/error-large', '20' . CRLF . 'x', 8081),
    qr/^HTTP.*(?:403|413)/,
    'oversized chunk error_page pass is finalized');

SKIP: {
    skip 'worker descriptor accounting requires procfs', 1 unless -d '/proc';

    my $before = worker_fds();
    for (1 .. 32) {
        http_late_body('/leak', 'zz' . CRLF);
    }
    ok(wait_for(sub { worker_fds() <= $before + 4 }),
        'rejected bodies release worker descriptors');
}

$t->stop();

my $log = $t->read_file('access.log');
like($log, qr!"POST /malformed HTTP/1\.1" 400 !,
    'malformed chunk request is logged');
like($log, qr!"POST /large HTTP/1\.1" 413 !,
    'oversized chunk request is logged');
like($log, qr!"POST /error-malformed HTTP/1\.1" (?:400|403) !,
    'custom error page malformed request is logged');
like($log, qr!"POST /error-large HTTP/1\.1" (?:403|413) !,
    'custom error page oversized request is logged');

undef $t;

sub http_late_body {
    my ($uri, $body, $port) = @_;

    my $s = http(
        "POST $uri HTTP/1.1" . CRLF
        . 'Host: localhost' . CRLF
        . 'Transfer-Encoding: chunked' . CRLF
        . 'Expect: 100-continue' . CRLF . CRLF,
        start => 1,
        PeerAddr => '127.0.0.1:' . port($port // 8080)
    ) or return;

    my $continue = $s->getline();
    $s->getline();

    unless (defined $continue && $continue =~ /^HTTP\/1\.1 100/) {
        diag("$uri: no 100 Continue, got: " . ($continue // '(nothing)'));
        return;
    }

    $s->print($body);
    return Test::Nginx::http_end($s);
}

sub worker_fds {
    my $master = $t->read_file('nginx.pid');
    chomp $master;
    open(my $fh, '<', "/proc/$master/task/$master/children") or return 0;
    my $children = <$fh>;
    close($fh);
    my $count = 0;

    for my $worker (grep { length } split /\s+/, $children) {
        opendir(my $dh, "/proc/$worker/fd") or next;
        $count += scalar grep { $_ ne '.' && $_ ne '..' } readdir($dh);
        closedir($dh);
    }

    return $count;
}

sub wait_for {
    my ($condition) = @_;
    for (1 .. 50) {
        return 1 if $condition->();
        select undef, undef, undef, 0.1;
    }
    return 0;
}

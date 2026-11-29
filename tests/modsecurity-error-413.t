#!/usr/bin/perl

# Tests for ModSecurity-nginx connector handling of an oversized request body
# redirected through a custom error_page 413.
#
# Regression test for a NULL ngx_http_request_t::request_body in the
# ModSecurity pre-access handler.

###############################################################################

use warnings;
use strict;

use Test::More;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/);

$t->write_file('413.html', 'CUSTOM-413-PAGE');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
        ';

        client_max_body_size 1024;

        error_page 413 /errors/413.html;

        location = /errors/413.html {
            alias %%TESTDIR%%/413.html;
            internal;

            # The internally redirected request must not be rejected again
            # because of its original oversized Content-Length.
            client_max_body_size 0;
        }

        location / {
            return 200 "NORMAL-RESPONSE";
        }
    }
}
EOF

$t->run();

$t->plan(4);

###############################################################################

my $response = http(
    'POST /oversized HTTP/1.1' . CRLF
    . 'Host: localhost' . CRLF
    . 'Content-Type: application/json' . CRLF
    . 'Content-Length: 1025' . CRLF
    . 'Connection: close' . CRLF
    . CRLF
);

like(
    $response,
    qr/^HTTP\/1\.[01] 413\b/,
    'oversized HTTP/1.1 request returns 413'
);

like(
    $response,
    qr/CUSTOM-413-PAGE/,
    'custom error_page 413 is returned'
);

like(
    http_get('/after-oversized'),
    qr/NORMAL-RESPONSE/,
    'server still responds after oversized request'
);

# Give nginx a short opportunity to reap and report a crashed worker.
select undef, undef, undef, 0.2;

my $error_log = $t->read_file('error.log');

unlike(
    $error_log,
    qr/(?:exited on signal 11|segmentation fault|SIGSEGV)/i,
    'worker did not crash while processing custom error_page 413'
);

###############################################################################
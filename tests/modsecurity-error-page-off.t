#!/usr/bin/perl

# Tests response inspection and audit logging across error page redirects.

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8080;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecResponseBodyMimeType text/plain text/html
            SecRule ARGS:block "@streq yes" "id:201,phase:1,deny,status:403,log,auditlog"
            SecRule RESPONSE_HEADERS:X-Marker "@streq yes" "id:202,phase:3,pass,log,auditlog"
            SecRule RESPONSE_BODY "@contains ERROR_MARKER" "id:203,phase:4,pass,log,auditlog"
            SecAuditEngine RelevantOnly
            SecAuditLogRelevantStatus "^5"
            SecAuditLogParts ABH
            SecAuditLog %%TESTDIR%%/audit.txt
            SecAuditLogType Serial
            SecAuditLogStorageDir %%TESTDIR%%/
        ';

        error_page 403 500 /error-page;
        error_page 501 /status-page;

        location = /error-page {
            internal;
            modsecurity off;
            default_type text/plain;
            add_header X-Marker yes always;
            alias %%TESTDIR%%/error-page;
        }

        location = /status-page {
            internal;
            modsecurity off;
            alias %%TESTDIR%%/status-page;
        }

        location = /local {
            proxy_intercept_errors on;
            proxy_pass http://127.0.0.1:8081/upstream-status;
        }

        location = /local-status {
            proxy_intercept_errors on;
            proxy_pass http://127.0.0.1:8081/upstream-local-status;
        }

        location = /blocked {
        }

        location /upstream {
            proxy_intercept_errors off;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /builtin {
            try_files /missing =502;
        }
    }

    server {
        listen 127.0.0.1:8081;
        location = /upstream {
            default_type text/plain;
            add_header X-Marker yes always;
            return 500 "ERROR_MARKER";
        }
        location = /upstream-status {
            return 500 "no marker";
        }
        location = /upstream-local-status {
            return 501 "no marker";
        }
    }
}
EOF

$t->write_file('error-page', 'ERROR_MARKER');
$t->write_file('status-page', 'no marker');
$t->write_file('blocked', 'not blocked');
$t->run();
$t->plan(17);

my $local = http_get('/local');
like($local, qr/^HTTP\/[\d.]+ 500/, 'local error keeps its status');
like($local, qr/ERROR_MARKER/, 'local custom error page served');
my $local_status = http_get('/local-status');
like($local_status, qr/^HTTP\/[\d.]+ 501/,
    'local custom error without matching rules keeps its status');
like($local_status, qr/no marker/, 'status-only custom error page served');

my $blocked = http_get('/blocked?block=yes');
like($blocked, qr/^HTTP\/[\d.]+ 403/, 'original request blocked');
like($blocked, qr/ERROR_MARKER/, 'blocked request receives custom error page');

my $upstream = http_get('/upstream');
like($upstream, qr/^HTTP\/[\d.]+ 500/, 'upstream error not intercepted');
like($upstream, qr/ERROR_MARKER/, 'upstream error body served');
like(http_get('/upstream-status'), qr/^HTTP\/[\d.]+ 500/, 'upstream status control');
like(http_get('/builtin'), qr/^HTTP\/[\d.]+ 502/, 'built-in error status control');

my $audit = do {
    local $/ = undef;
    open my $fh, '<', $t->testdir() . '/audit.txt' or die "could not open audit log: $!";
    <$fh>;
};

my @events = split /^---[^\r\n]+---Z--\r?$/m, $audit;
my ($blocked_event) = grep { m{GET /blocked\?block=yes } } @events;
my ($upstream_event) = grep { m{GET /upstream } } @events;

like($blocked_event // '', qr/\[id "201"\]/,
    'blocked original request retains its audit event');
my @headers = ($audit =~ /\[id "202"\]/g);
my @bodies = ($audit =~ /\[id "203"\]/g);
ok(@headers == 1 && ($upstream_event // '') =~ /\[id "202"\]/,
    'phase 3 matches upstream but not custom page');
ok(@bodies == 1 && ($upstream_event // '') =~ /\[id "203"\]/,
    'phase 4 matches upstream but not custom page');
like($audit, qr{GET /upstream-status }, 'inspected upstream 500 audited by status');
like($audit, qr{GET /builtin }, 'inspected built-in 502 audited by status');
unlike($audit, qr{GET /local }, 'custom 500 in disabled location not audited by status');
unlike($audit, qr{GET /local-status },
    'custom 501 without matching rules not audited by status');

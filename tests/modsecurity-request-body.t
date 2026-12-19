#!/usr/bin/perl

# (C) Andrei Belov

# Tests for ModSecurity-nginx connector (request body operations).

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

my $t = Test::Nginx->new()->has(qw/http proxy auth_request/);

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
        client_header_buffer_size 1024;

        location /bodyaccess {
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
                SecRule REQUEST_BODY "@rx BAD BODY" "id:11,phase:request,deny,log,status:403"
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /bodyaccesssmallbuffer {
            client_body_buffer_size 4;
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
                SecRule REQUEST_BODY "@rx BAD BODY" "id:12,phase:request,deny,log,status:403"
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }
        
        location /chunkedbody {
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
                SecRule REQUEST_BODY "@streq VERY BAD BODY" "id:13,phase:request,deny,log,status:403"
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /bodycontiguous {
            client_body_buffer_size 64k;
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
                SecDebugLog %%TESTDIR%%/body-debug.log
                SecDebugLogLevel 9
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /bodyredirect {
            client_body_buffer_size 128;
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
                SecAction "id:14,phase:2,pass,nolog,setvar:tx.body_passes=+1"
                SecRule TX:body_passes "@gt 1" "id:15,phase:2,deny,status:403"
                SecRule REQUEST_BODY "@contains BAD BODY" "id:16,phase:2,deny,status:403"
            ';
            try_files /does-not-exist @body_sink;
        }

        location @body_sink {
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /nobodyaccess {
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess Off
                SecRule REQUEST_BODY "@rx BAD BODY" "id:21,phase:request,deny,log,status:403"
                SecRule ARGS_POST|ARGS_POST_NAMES "@rx BAD ARG" "id:22,phase:request,deny,log,status:403"
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /bodylimitreject {
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
                SecRequestBodyLimit 128
                SecRequestBodyLimitAction Reject
                SecRule REQUEST_BODY "@rx BAD BODY" "id:31,phase:request,deny,log,status:403"
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /bodylimitrejectserver {
            modsecurity off;
            proxy_pass http://127.0.0.1:%%PORT_8082%%;
        }

        location /bodylimitprocesspartial {
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
                SecRequestBodyLimit 128
                SecRequestBodyLimitAction ProcessPartial
                SecRule REQUEST_BODY "@rx BAD BODY" "id:41,phase:request,deny,log,status:403"
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /partialfile {
            client_body_in_file_only clean;
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
                SecRequestBodyLimit 16384
                SecRequestBodyLimitAction ProcessPartial
                SecDebugLog %%TESTDIR%%/partial-debug.log
                SecDebugLogLevel 9
                SecRule REQUEST_BODY "@contains BAD BODY" "id:51,phase:2,deny,status:403"
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location /partialfileerror {
            client_body_in_file_only clean;
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
                SecRequestBodyLimit 16384
                SecRequestBodyLimitAction ProcessPartial
                SecRule INBOUND_DATA_ERROR "@eq 1" "id:52,phase:2,deny,status:403"
            ';
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }

        location = /auth {
            return 200;
        }

        location = /useauth {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
            ';
            auth_request /auth;
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8082%%;
        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecRequestBodyAccess On
            SecRequestBodyLimit 128
            SecRequestBodyLimitAction Reject
            SecRule REQUEST_BODY "@rx BAD BODY" "id:31,phase:request,deny,log,status:403"
        ';
        location / {
            proxy_pass http://127.0.0.1:%%PORT_8081%%;
        }
    }
}
EOF

$t->run_daemon(\&http_daemon);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

$t->plan(56);

###############################################################################

foreach my $method (('GET', 'POST', 'PUT', 'DELETE')) {
like(http_req_body($method, '/bodyaccess', 'GOOD BODY'), qr/TEST-OK-IF-YOU-SEE-THIS/, "$method request body access on, pass");
like(http_req_body($method, '/bodyaccess', 'VERY BAD BODY'), qr/^HTTP.*403/, "$method request body access on, block");
like(http_req_body($method, '/nobodyaccess', 'VERY BAD BODY'), qr/TEST-OK-IF-YOU-SEE-THIS/, "$method request body access off, pass");
like(http_req_body_postargs($method, '/nobodyaccess', 'BAD ARG'), qr/TEST-OK-IF-YOU-SEE-THIS/, "$method request body access off (ARGS_POST), pass");
like(http_req_body($method, '/bodylimitreject', 'BODY' x 32), qr/TEST-OK-IF-YOU-SEE-THIS/, "$method request body limit reject, pass");
like(http_req_body($method, '/bodylimitreject', 'BODY' x 33), qr/^HTTP.*403/, "$method request body limit reject, block");
like(http_req_body($method, '/bodylimitprocesspartial', 'BODY' x 32 . 'BAD BODY'), qr/TEST-OK-IF-YOU-SEE-THIS/, "$method request body limit process partial, pass");
like(http_req_body($method, '/bodylimitprocesspartial', 'BODY' x 30 . 'BAD BODY' x 32), qr/^HTTP.*403/, "$method request body limit process partial, block");
}

like(http_get('/bodyaccess'), qr/TEST-OK-IF-YOU-SEE-THIS/, 'request without a body passes');
like(http_req_body('POST', '/bodyaccess', ''), qr/TEST-OK-IF-YOU-SEE-THIS/, 'zero-length request body passes');

like(http_req_body('POST', '/useauth', 'BODY' x 16), qr/TEST-OK-IF-YOU-SEE-THIS/, "POST with auth_request (request size < client_header_buffer_size)");
like(http_req_body('POST', '/useauth', 'BODY' x 257), qr/TEST-OK-IF-YOU-SEE-THIS/, "POST with auth_request (request size > client_header_buffer_size)");
like(http_req_body('POST', '/bodyaccesssmallbuffer', 'GOODGOODGOODBAD BODY'), qr/^HTTP.*403/, 'POST request body access on, block (client body spills to temp file)');
like(http_req_body('POST', '/bodylimitreject', 'BODY' x 32 . 'X'), qr/^HTTP.*403/, 'POST request body limit reject, block (one byte over limit)');

like(http_req_body('POST', '/partialfile', 'x' x 16384 . 'BAD BODY' . 'x' x 50000),
        qr/TEST-OK-IF-YOU-SEE-THIS/, 'file body ignores a match beyond the partial limit');
my $partial_debug = $t->read_file('partial-debug.log');
my @partial_appends = ($partial_debug =~ /Appending request body: (\d+) bytes/g);
is_deeply(\@partial_appends, [8192, 8192, 8192],
        'file body stops being appended after the partial limit is reached');
like(http_req_body('POST', '/partialfile', 'x' x (16384 - 8) . 'BAD BODY' . 'x' x 50000),
        qr/^HTTP.*403/, 'file body inspects a match ending at the partial limit');
like(http_req_body('POST', '/partialfileerror', 'x' x 16384),
        qr/TEST-OK-IF-YOU-SEE-THIS/, 'exact partial limit does not set inbound data error');
like(http_req_body('POST', '/partialfileerror', 'x' x 16385),
        qr/^HTTP.*403/, 'exceeding partial limit sets inbound data error');

like(http_req_body('POST', '/bodycontiguous', 'GOOD BODY'),
        qr/TEST-OK-IF-YOU-SEE-THIS/, 'contiguous body passes');
my $body_debug = $t->read_file('body-debug.log');
my @body_appends = ($body_debug =~ /Appending request body: (\d+) bytes/g);
is_deeply(\@body_appends, [9], 'contiguous body appended in one call');

like(http_req_body('POST', '/bodyredirect', 'GOOD BODY'),
        qr/TEST-OK-IF-YOU-SEE-THIS/, 'body inspected once across named redirect');
like(http_req_body('POST', '/bodyredirect', 'GOOD' x 300),
        qr/TEST-OK-IF-YOU-SEE-THIS/, 'spilled body inspected once across named redirect');
like(http_req_body('POST', '/bodyredirect', 'BAD BODY'),
        qr/^HTTP.*403/, 'body denied before named redirect');
like(
        http(
                'POST /bodyredirect HTTP/1.0' . CRLF
                . 'Content-Length: 9' . CRLF . CRLF
                . 'GOOD ',
                sleep => 0.1,
                body => 'BODY'
        ),
        qr/TEST-OK-IF-YOU-SEE-THIS/,
        'asynchronously read body inspected once across named redirect'
);

like(
        http(
                'POST /chunkedbody HTTP/1.1' . CRLF
                . 'Host: localhost' . CRLF
                . 'Transfer-Encoding: chunked' . CRLF
                . 'Connection: close' . CRLF . CRLF
                . '9' . CRLF . 'VERY BAD ' . CRLF
                . '4' . CRLF . 'BODY' . CRLF
                . '0' . CRLF . CRLF
        ),
        qr/^HTTP.*403/,
        'chunked request body inspection across chunk boundaries'
);

like(
        http(
                'POST /useauth HTTP/1.0' . CRLF
                . 'Content-Length: 1028' . CRLF . CRLF
                . 'BODY' x 256,
                sleep => 0.1,
                body => 'BODY'
        ),
        qr/TEST-OK-IF-YOU-SEE-THIS/,
        'POST with auth_request (request size > client_header_buffer_size), no preread'
);

like(
        http(
                'POST /useauth HTTP/1.0' . CRLF
                . 'Content-Length: 64' . CRLF . CRLF
                . 'BODY' x 15,
                sleep => 0.1,
                body => 'BODY'
        ),
        qr/TEST-OK-IF-YOU-SEE-THIS/,
        'POST with auth_request (request size < client_header_buffer_size), no preread'
);

foreach my $method (('GET', 'POST', 'PUT', 'DELETE')) {
like(http_req_body($method, '/bodylimitrejectserver', 'BODY' x 33), qr/^HTTP.*403/, "$method request body limit reject, block (inherited SecRequestBodyLimit)");
}

###############################################################################

sub http_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $headers = '';
		my $uri = '';

		while (<$client>) {
			$headers .= $_;
			last if (/^\x0d?\x0a?$/);
		}

		$uri = $1 if $headers =~ /^\S+\s+([^ ]+)\s+HTTP/i;

		if ($headers =~ /^Content-Length:\s*(\d+)/im) {
			my $remaining = $1;
			while ($remaining > 0) {
				my $n = read($client, my $body, $remaining);
				die "Can't read upstream request body\n"
					unless defined $n && $n > 0;
				$remaining -= $n;
			}
		}

		print $client <<'EOF';
HTTP/1.1 200 OK
Connection: close

EOF
		print $client "TEST-OK-IF-YOU-SEE-THIS"
			unless $headers =~ /^HEAD/i;

		close $client;
	}
}

sub http_req_body {
	my $method = shift;
	my $uri = shift;
	my $last = pop;
	return http( join '', (map {
		my $body = $_;
		"$method $uri HTTP/1.1" . CRLF
		. "Host: localhost" . CRLF
		. "Content-Length: " . (length $body) . CRLF . CRLF
		. $body
	} @_),
		"$method $uri HTTP/1.1" . CRLF
		. "Host: localhost" . CRLF
		. "Connection: close" . CRLF
		. "Content-Length: " . (length $last) . CRLF . CRLF
		. $last
	);
}

sub http_req_body_postargs {
	my $method = shift;
	my $uri = shift;
	my $last = pop;
	return http( join '', (map {
		my $body = $_;
		"$method $uri HTTP/1.1" . CRLF
		. "Host: localhost" . CRLF
		. "Content-Type: application/x-www-form-urlencoded" . CRLF
		. "Content-Length: " . (length "test=" . $body) . CRLF . CRLF
		. "test=" . $body
	} @_),
		"$method $uri HTTP/1.1" . CRLF
		. "Host: localhost" . CRLF
		. "Connection: close" . CRLF
		. "Content-Type: application/x-www-form-urlencoded" . CRLF
		. "Content-Length: " . (length "test=" . $last) . CRLF . CRLF
		. "test=" . $last
	);
}

###############################################################################

#!/usr/bin/perl

use warnings;
use strict;
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }
use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/);

$t->write_file('global.conf', <<'EOF');
SecRuleEngine On
SecRule ARGS "@streq global" "id:101,phase:1,deny,status:403"
EOF
$t->write_file('test.conf', <<'EOF');
SecRuleEngine DetectionOnly
SecRule ARGS "@streq test" "id:101,phase:1,deny,status:403,log,msg:'test-rules-detection'"
EOF
$t->write_file('response.txt', 'rules-inherit-ok');
$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%
daemon off;
events {}
http {
    %%TEST_GLOBALS_HTTP%%
    modsecurity on;
    modsecurity_rules_file %%TESTDIR%%/global.conf;

    server {
        listen 127.0.0.1:%%PORT_8080%%;
        root %%TESTDIR%%;
        location / { try_files /response.txt =404; }
        location /empty {
            modsecurity_rules_inherit off;
            try_files /response.txt =404;
        }
        location /replacement {
            modsecurity_rules_inherit off;
            modsecurity_rules '
                SecRuleEngine On
                SecRule ARGS "@streq replacement" "id:101,phase:1,deny,status:403"
            ';
            location /replacement/nested {
                modsecurity_rules 'SecRule ARGS "@streq nested" "id:103,phase:1,deny,status:403"';
                try_files /response.txt =404;
            }
            try_files /response.txt =404;
        }
        location /merged {
            modsecurity_rules_inherit on;
            modsecurity_rules 'SecRule ARGS "@streq local" "id:102,phase:1,deny,status:403"';
            try_files /response.txt =404;
        }
    }

    server {
        listen 127.0.0.1:%%PORT_8081%%;
        modsecurity_rules_inherit off;
        modsecurity_rules_file %%TESTDIR%%/test.conf;
        root %%TESTDIR%%;
        location / { try_files /response.txt =404; }
    }

    server {
        listen 127.0.0.1:%%PORT_8082%%;
        modsecurity_rules_inherit off;
        root %%TESTDIR%%;
        location / { try_files /response.txt =404; }
    }
}
EOF

$t->run()->plan(17);

sub request {
    my ($port, $path) = @_;
    return http("GET $path HTTP/1.0\r\nHost: localhost\r\n\r\n",
        PeerAddr => '127.0.0.1:' . port($port));
}

like(request(8080, '/?x=global'), qr/^HTTP.*403/, 'default parent rules block');
like(request(8080, '/?x=test'), qr/rules-inherit-ok/, 'test rules absent from default');
like(request(8081, '/?x=global'), qr/rules-inherit-ok/, 'server does not inherit parent');
like(request(8081, '/?x=test'), qr/rules-inherit-ok/, 'replacement rules use detection mode');
like($t->read_file('error.log'), qr/test-rules-detection/, 'detection rule executes');
like(request(8082, '/?x=global'), qr/rules-inherit-ok/, 'off without server rules is empty');
like(request(8080, '/empty?x=global'), qr/rules-inherit-ok/, 'off without location rules is empty');
like(request(8080, '/replacement?x=global'), qr/rules-inherit-ok/, 'location excludes parent rules');
like(request(8080, '/replacement?x=replacement'), qr/^HTTP.*403/, 'replacement location rules block');
like(request(8080, '/replacement/nested?x=replacement'), qr/^HTTP.*403/, 'nested location inherits replacement');
like(request(8080, '/replacement/nested?x=nested'), qr/^HTTP.*403/, 'nested location adds rules');
like(request(8080, '/replacement/nested?x=global'), qr/rules-inherit-ok/, 'nested location excludes original parent');
like(request(8080, '/merged?x=global'), qr/^HTTP.*403/, 'explicit on retains parent rules');
like(request(8080, '/merged?x=local'), qr/^HTTP.*403/, 'explicit on retains local rules');
like(request(8080, '/?x=global'), qr/^HTTP.*403/, 'replacement does not alter sibling rules');

sub invalid_config {
    my ($t, $name, $content) = @_;
    $t->write_file_expand("$name.conf",
        "%%TEST_GLOBALS%%\nevents {}\nhttp {\n%%TEST_GLOBALS_HTTP%%\n$content\n}\n");
    my $testdir = $t->testdir();
    my $out = qx/$Test::Nginx::NGINX -t -p $testdir\/ -c $name.conf -e error.log 2>&1/;
    return ($?, $out);
}

my ($rc, $out) = invalid_config($t, 'bad-value',
    'server { modsecurity_rules_inherit invalid; }');
ok($rc != 0 && $out =~ /invalid value/, 'invalid flag value rejected');
($rc, $out) = invalid_config($t, 'duplicate',
    'server { modsecurity_rules_inherit on; modsecurity_rules_inherit off; }');
ok($rc != 0 && $out =~ /duplicate/, 'duplicate flag rejected');

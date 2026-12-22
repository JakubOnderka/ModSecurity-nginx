#!/usr/bin/perl

# Verify that response data after an NGINX-generated 412 is not sent.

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

    server {
        listen 127.0.0.1:8080;
        listen 127.0.0.1:8081 http2;
        server_name localhost;

        modsecurity on;
        modsecurity_rules '
            SecRuleEngine On
            SecResponseBodyAccess On
            SecRule RESPONSE_BODY "@contains SECRET" "id:1,phase:4,deny,log,status:403"
        ';

        location / {
        }
    }
}
EOF

$t->write_file('report.html', "The response body, SECRET\n");

$t->run()->plan(2);

for my $window (65535, 0) {
    my ($status, $data, $frames) = h2_get('/report.html', $window);
    ok($status == 412
        && $data =~ /412 Precondition Failed.*<\/html>/s
        && $data !~ /SECRET/
        && !grep({ $_->{type} eq 'RST_STREAM' } @$frames)
        && grep({ $_->{type} eq 'DATA' && $_->{flags} & 0x1 } @$frames),
        "If-Match with window $window sends only the 412 page");
}

$t->stop();

sub h2_get {
    my ($path, $window) = @_;

    my $s = Test::Nginx::HTTP2->new(port(8081));
    $s->h2_settings(0, 0x4 => $window);

    my $sid = $s->new_stream({ headers => [
        { name => ':method', value => 'GET', mode => 0 },
        { name => ':scheme', value => 'http', mode => 0 },
        { name => ':path', value => $path, mode => 1 },
        { name => ':authority', value => 'localhost', mode => 1 },
        { name => 'if-match', value => '"no-such-etag"', mode => 1 }]});
    my $frames = $s->read(all => [{ sid => $sid, fin => 0x4 }]);

    $s->h2_window(65535, $sid);

    until (grep { $_->{sid} == $sid
        && ($_->{type} eq 'RST_STREAM'
            || ($_->{type} eq 'DATA' && $_->{flags} & 0x1)) } @$frames)
    {
        my $got = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 2);
        last unless @$got;
        push @$frames, @$got;
    }

    my ($frame) = grep { $_->{type} eq 'HEADERS' && $_->{sid} == $sid }
        @$frames;
    my $status = $frame ? $frame->{headers}->{':status'} : 0;
    my $data = join '', map { $_->{data} }
        grep { $_->{type} eq 'DATA' && $_->{sid} == $sid } @$frames;

    return ($status, $data, $frames);
}

###############################################################################

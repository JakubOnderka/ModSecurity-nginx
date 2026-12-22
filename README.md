
<img src="https://github.com/SpiderLabs/ModSecurity/raw/v3/master/others/modsec.png" width="50%">

[![Build Status](https://travis-ci.org/SpiderLabs/ModSecurity-nginx.svg?branch=master)](https://travis-ci.org/SpiderLabs/ModSecurity-nginx)
[![](https://raw.githubusercontent.com/ZenHubIO/support/master/zenhub-badge.png)](https://zenhub.com)


The ModSecurity-nginx connector is the connection point between nginx and libmodsecurity (ModSecurity v3). Said another way, this project provides a communication channel between nginx and libmodsecurity. This connector is required to use LibModSecurity with nginx. 

The ModSecurity-nginx connector takes the form of an nginx module. The module simply serves as a layer of communication between nginx and ModSecurity.

Notice that this project depends on libmodsecurity rather than ModSecurity (version 2.9 or less).

### What is the difference between this project and the old ModSecurity add-on for nginx?

The old version uses ModSecurity standalone, which is a wrapper for
Apache internals to link ModSecurity to nginx. This current version is closer
to nginx, consuming the new libmodsecurity which is no longer dependent on
Apache. As a result, this current version has less dependencies, fewer bugs, and is faster. In addition, some new functionality is also provided - such as the possibility of use of global rules configuration with per directory/location customizations (e.g. SecRuleRemoveById).


# Compilation

Before compile this software make sure that you have libmodsecurity installed.
You can download it from the [ModSecurity git repository](https://github.com/SpiderLabs/ModSecurity). For information pertaining to the compilation and installation of libmodsecurity please consult the documentation provided along with it.

With libmodsecurity installed, you can proceed with the installation of the ModSecurity-nginx connector, which follows the nginx third-party module installation procedure. From the nginx source directory:

```
./configure --add-module=/path/to/ModSecurity-nginx
```

Or, to build a dynamic module:

```
./configure --add-dynamic-module=/path/to/ModSecurity-nginx --with-compat
```

Note that when building a dynamic module, your nginx source version
needs to match the version of nginx you're compiling this for.

Further information about nginx third-party add-ons support are available here:
http://wiki.nginx.org/3rdPartyModules


# Usage

ModSecurity for nginx extends your nginx configuration directives.
It adds four new directives and they are:

modsecurity
-----------
**syntax:** *modsecurity on | off*

**context:** *http, server, location*

**default:** *off*

Turns on or off ModSecurity functionality.
Note that this configuration directive is no longer related to the SecRule state.
Instead, it now serves solely as an nginx flag to enable or disable the module.

Responses served in a `modsecurity off` location are not inspected, including
custom error pages reached by an internal redirect. The original request's
transaction and rule-triggered audit events are retained. Because the final
response status is not passed to ModSecurity in that location, status-based
audit logging may not record the response. Built-in nginx error pages are not
automatically exempt from inspection.

modsecurity_rules_file
----------------------
**syntax:** *modsecurity_rules_file &lt;path to rules file&gt;*

**context:** *http, server, location*

**default:** *no*

Specifies the location of the modsecurity configuration file, e.g.:

```nginx
server {
    modsecurity on;
    location / {
        root /var/www/html;
        modsecurity_rules_file /etc/my_modsecurity_rules.conf;
    }
}
```

modsecurity_rules_inherit
-------------------------
**syntax:** *modsecurity_rules_inherit on | off*

**context:** *server, location*

**default:** *on*

Controls whether rules and ModSecurity settings from the immediate parent
context are merged into this context. With `off`, only rules and settings
declared in this context are used; if none are declared, the ruleset is empty.
This setting applies only to the context where it is declared. Its child
locations inherit that context's rules normally unless they also set it to
`off`. Other connector settings, including `modsecurity on | off`, are
inherited independently.

For example, load CRS v3 once for most servers and use a separate CRS v4
configuration for a test server:

```nginx
http {
    modsecurity on;
    modsecurity_rules_file /etc/modsecurity/crs3.conf;

    server {
        server_name test.example.com;
        modsecurity_rules_inherit off;
        modsecurity_rules_file /etc/modsecurity/crs4-detection.conf;
    }
}
```

`crs4-detection.conf` must include its own ModSecurity configuration with
`SecRuleEngine DetectionOnly`, the CRS v4 setup file, and the CRS v4 rules.
The parent rules and settings are not applied. The directive does not itself
enable ModSecurity or set the rule engine mode.

modsecurity_rules
-----------------
**syntax:** *modsecurity_rules &lt;modsecurity rule&gt;*

**context:** *http, server, location*

**default:** *no*

Allows for the direct inclusion of a ModSecurity rule into the nginx configuration.
The following example is loading rules from a file and injecting specific configurations per directory/alias:

```nginx
server {
    modsecurity on;
    location / {
        root /var/www/html;
        modsecurity_rules_file /etc/my_modsecurity_rules.conf;
    }
    location /ops {
        root /var/www/html/opts;
        modsecurity_rules '
          SecRuleEngine On
          SecDebugLog /tmp/modsec_debug.log
          SecDebugLogLevel 9
          SecRuleRemoveById 10
        ';
    }
}
```

modsecurity_transaction_id
--------------------------
**syntax:** *modsecurity_transaction_id string*

**context:** *http, server, location*

**default:** *no*

Allows to pass transaction ID from nginx instead of generating it in the library.
This can be useful for tracing purposes, e.g. consider this configuration:

```nginx
log_format extended '$remote_addr - $remote_user [$time_local] '
                    '"$request" $status $body_bytes_sent '
                    '"$http_referer" "$http_user_agent" $request_id';

server {
    server_name host1;
    modsecurity on;
    modsecurity_transaction_id "host1-$request_id";
    access_log logs/host1-access.log extended;
    error_log logs/host1-error.log;
    location / {
        ...
    }
}

server {
    server_name host2;
    modsecurity on;
    modsecurity_transaction_id "host2-$request_id";
    access_log logs/host2-access.log extended;
    error_log logs/host2-error.log;
    location / {
        ...
    }
}
```

Using a combination of log_format and modsecurity_transaction_id you will
be able to find correlations between access log and error log entries
using the same unique identificator.

String can contain variables.

### Request body buffering

The connector waits for nginx to read the complete request body, preserving
nginx's configured buffering behavior. An in-memory body is passed to
ModSecurity once per nginx buffer; a single-buffer body therefore needs one
append call. A body stored in a temporary file is read through nginx's open
file descriptor in chunks. With `SecRequestBodyLimitAction ProcessPartial`,
the connector stops feeding data once ModSecurity's inspection limit is
reached; nginx still receives and forwards the complete request body.

## Compressed responses

The connector does not decompress response bodies. When a response's
`Content-Encoding` names a compression coding (`gzip`, `x-gzip`, `deflate`,
`br`, `zstd`, `dcb`, `dcz`, `pack200-gzip`, `compress` or `x-compress`, also
as one element of a list), its body is not passed to libmodsecurity. Examples are a backend that compresses
its output, a `gzip_static` file, `add_header Content-Encoding` on a
pre-compressed file and a cache entry stored compressed. For these responses:

- `RESPONSE_BODY` rules do not see the body; phase 4 runs with an empty body;
- `SecResponseBodyLimit` and `SecResponseBodyLimitAction` do not apply;
- the audit log has no response body (part E).

The connector logs this once per request at `info` level, after phase 3, for
responses that have a body. Other `Content-Encoding` values, such as
`identity` or `none`, are inspected as before. Responses that nginx's own gzip
filter compresses are not affected: the connector sees them before that
filter.

To have proxied responses inspected, keep the backend from compressing them in
the locations you inspect:

```nginx
location / {
    modsecurity on;
    proxy_set_header Accept-Encoding "";
    proxy_pass http://backend;
}
```

This does not change compression towards the client, because nginx's gzip
filter decides from the client's own `Accept-Encoding`. It does not help for
`gzip_static` files, pre-compressed files or cache entries that already hold
compressed content. gRPC message compression (`grpc-encoding`) is not covered
either. ModSecurity v2 had `SecDisableBackendCompression` for the proxy case;
libmodsecurity v3 does not support that directive.

To refuse compressed responses instead of passing them on uninspected, use a
phase 3 rule. It leaves out `HEAD` requests and `204` and `304` responses,
which have no body:

```
SecRule RESPONSE_HEADERS:Content-Encoding "@rx (?:^|,)[ \t]*(?:x-gzip|gzip|deflate|br|zstd|dcb|dcz|pack200-gzip|x-compress|compress)[ \t]*(?:,|$)" \
    "id:1000,phase:3,t:lowercase,deny,status:502,log,msg:'Compressed response body not inspected',chain"
    SecRule REQUEST_METHOD "!@streq HEAD" "chain"
        SecRule RESPONSE_STATUS "!@rx ^(?:204|304)$"
```

# Contributing

As an open source project we invite (and encourage) anyone from the community to contribute to our project. This may take the form of: new
functionality, bug fixes, bug reports, beginners user support, and anything else that you
are willing to help with. Thank you.


## Providing Patches

We prefer to have your patch within the GitHub infrastructure to facilitate our
review work, and our QA integration. GitHub provides an excellent
documentation on how to perform “Pull Requests”. More information available
here: https://help.github.com/articles/using-pull-requests/

Please respect the coding style in use. Pull requests can include various commits, so
provide one fix or one functionality per commit. Do not change anything outside
the scope of your target work (e.g. coding style in a function that you have
passed by). 

### Don’t know where to start?

Within our code there are various items marked as TODO or FIXME that may need
your attention. Check the list of items by performing a grep:

```
$ cd /path/to/modsecurity-nginx
$ egrep -Rin "TODO|FIXME" -R *
```

You may also take a look at recent bug reports and open issues to get an idea of what kind of help we are looking for.

### Testing your patch

Along with the manual testing, we strongly recommend that you to use the nginx test
utility to make sure that you patch does not adversely affect the behavior or performance of nginx. 

The nginx tests are available on: http://hg.nginx.org/nginx-tests/ 

To use those tests, make sure you have the Perl utility prove (part of Perl 5)
and proceed with the following commands:

```
$ cp /path/to/ModSecurity-nginx/tests/* /path/to/nginx/test/repository
$ cd /path/to/nginx/test/repository
$ TEST_NGINX_BINARY=/path/to/your/nginx prove .
```

If you are facing problems getting your added functionality to pass all the nginx tests, feel free to contact us or the nginx mailing list at: http://nginx.org/en/support.html

### Debugging 

We respect the nginx debugging schema. By using the configuration option
"--with-debug" during the nginx configuration you will also be enabling the
connector's debug messages. Core dumps and crashes are expected to be debugged
in the same fashion that is used to debug nginx. For further information,
please check the nginx debugging information: http://wiki.nginx.org/Debugging


## Reporting Issues

If you are facing a configuration issue or if something is not working as you
expect it to be, please use ModSecurity user’s mailing list. Issues on GitHub
are also welcome, but we prefer to have users question on the mailing list first,
where you can reach an entire community. Also don’t forget to look for an
existing issue before opening a new one.

Lastly, If you are planning to open an issue on GitHub, please don’t forget to tell us the
version of your libmodsecurity and the version of the nginx connector you are running.

### Security issue

Please do not publicly report any security issue. Instead, contact us at:
security@modsecurity.org to report the issue. Once the problem is fixed we will provide you with credit for the discovery.


## Feature Request

We would love to discuss any ideas that you may have for a new feature. Please keep in mind this is a community driven project so be sure to contact the community via the mailing list to get feedback first. Alternatively,
feel free to open GitHub issues requesting for new features. Before opening a new issue, please check if there is an existing feature request for the desired functionality.


## Packaging

Having our packages in distros on time is something we highly desire. Let us know if
there is anything we can do to facilitate your work as a packager.


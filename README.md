# ngx_http_secure_link_hash_module

Verifies hash-signed URLs with optional time limits. Supports fixed-length OpenSSL digests, hexadecimal and Base64 tokens, variable inputs, and conditional configuration through `ngx_expr_module`.

## Table of Contents

- [Synopsis](#synopsis)
- [Installation](#installation)
  - [Static module](#static-module)
  - [Dynamic module](#dynamic-module)
- [Conditional configuration](#conditional-configuration)
- [Directives](#directives)
  - [secure_link_hash](#secure_link_hash)
  - [secure_link_hash_check_time](#secure_link_hash_check_time)
  - [secure_link_hash_check_token](#secure_link_hash_check_token)
  - [secure_link_hash_message](#secure_link_hash_message)
  - [secure_link_hash_secret](#secure_link_hash_secret)
  - [secure_link_hash_algorithm](#secure_link_hash_algorithm)
- [Embedded Variables](#embedded-variables)
  - [$secure_link_hash](#secure_link_hash-1)
  - [$secure_link_hash_secret](#secure_link_hash_secret-1)
- [Token generation](#token-generation)
  - [Perl](#perl)
  - [PHP](#php)
  - [Node.js](#nodejs)
  - [Python](#python)
  - [Bash](#bash)
- [URL signing examples](#url-signing-examples)
  - [Type A](#type-a)
  - [Type B](#type-b)
  - [Type C](#type-c)
  - [Type D](#type-d)
  - [Generate links](#generate-links)
- [Tests](#tests)
- [Changelog](#changelog)
- [Contributing](#contributing)
- [License](#license)

## Synopsis

```nginx
location /files/ {
    secure_link_hash on;
    secure_link_hash_algorithm sha256;
    secure_link_hash_secret my_secret_key;
    secure_link_hash_message "$uri|$arg_ts|$arg_e|$secure_link_hash_secret";
    secure_link_hash_check_token $arg_st digest=hex;
    secure_link_hash_check_time $arg_ts range_end=$arg_e format=%s;

    if ($secure_link_hash != 1) {
        return 403;
    }

    root /srv/www;
}
```

The token covers the resource path, Unix timestamp, lifetime in seconds, and secret. Verification runs when `$secure_link_hash` is read; the `if` block rejects invalid or expired tokens.

## Installation

Requires nginx sources and the OpenSSL development headers and `libcrypto`. Run the following commands from the nginx source directory.

### Static module

```sh
./configure --add-module=/path/to/ngx_http_secure_link_hash_module
make
make install
```

### Dynamic module

Build against the same nginx version and compatible configuration options as the target binary:

```sh
./configure --with-compat --add-dynamic-module=/path/to/ngx_http_secure_link_hash_module
make modules
```

Copy `objs/ngx_http_secure_link_hash_module.so` to the nginx modules directory, then load it in the main configuration context:

```nginx
load_module modules/ngx_http_secure_link_hash_module.so;
```

## Conditional configuration

Build [ngx_expr_module](https://git.hanada.info/hanada/ngx_expr_module) statically in the same nginx configuration to enable `expr` and `when`:

```sh
./configure \
    --add-module=/path/to/ngx_expr_module \
    --add-module=/path/to/ngx_http_secure_link_hash_module
make
make install
```

All module directives support `when`. Each directive selects its value independently; place an unconditional fallback after conditional entries.

```nginx
expr use_sha512 str_eq $host secure.example.com;

when use_sha512 {
    secure_link_hash_algorithm sha512;
    secure_link_hash_secret secure_key;
}

secure_link_hash_algorithm sha256;
secure_link_hash_secret default_key;
```

The parameters of one `secure_link_hash_check_time` or `secure_link_hash_check_token` directive are selected together.

## Directives

### secure_link_hash

| Syntax: | **secure_link_hash** `on` \| `off`; |
| :--- | :--- |
| Default: | `secure_link_hash off;` |
| Context: | `http`, `server`, `location`, `when` |

Enables or disables hash verification. When disabled, `$secure_link_hash` is empty.

### secure_link_hash_check_time

| Syntax: | **secure_link_hash_check_time** `value [range_start=value] [range_end=value] [format=format] [timezone=gmt\|gmt+HHMM\|gmt-HHMM];` |
| :--- | :--- |
| Default: | — |
| Context: | `http`, `server`, `location`, `when` |

Specifies the token timestamp and its valid range. The timestamp, `range_start`, and `range_end` may contain variables.

The bounds apply to the token's age, `current time - timestamp`, in seconds. Both bounds are inclusive. An omitted bound is unrestricted; if neither is configured, expiration is not checked.

| Format | Timestamp representation |
| :--- | :--- |
| `%s` | Decimal Unix seconds; the default |
| `%ms` | Decimal Unix milliseconds |
| `%x` | Hexadecimal Unix seconds |
| Other | A date parsed using the [POSIX `strptime()` format specifiers](https://pubs.opengroup.org/onlinepubs/9799919799/functions/strptime.html) |

The exact values `%s`, `%ms`, and `%x` select the module's timestamp modes listed above. `timezone` applies to date formats and defaults to `gmt`. Unix timestamps are independent of this setting.

### secure_link_hash_check_token

| Syntax: | **secure_link_hash_check_token** `value [digest=hex\|base64\|base64url\|bin];` |
| :--- | :--- |
| Default: | — |
| Context: | `http`, `server`, `location`, `when` |

Specifies the supplied digest. The value may contain variables. The default encoding is `hex`.

| Encoding | Token representation |
| :--- | :--- |
| `hex` | Hexadecimal, accepting uppercase or lowercase letters |
| `base64` | Standard Base64 |
| `base64url` | URL-safe Base64 |
| `bin` | Raw digest bytes |

### secure_link_hash_message

| Syntax: | **secure_link_hash_message** `value;` |
| :--- | :--- |
| Default: | — |
| Context: | `http`, `server`, `location`, `when` |

Specifies the message whose digest is verified. The value may contain variables. Include the timestamp and any client-supplied lifetime in the message when using time-limited links.

### secure_link_hash_secret

| Syntax: | **secure_link_hash_secret** `value;` |
| :--- | :--- |
| Default: | — |
| Context: | `http`, `server`, `location`, `when` |

Specifies the value exposed through `$secure_link_hash_secret`. The value may contain variables. Include it explicitly in `secure_link_hash_message`; it is not appended automatically.

### secure_link_hash_algorithm

| Syntax: | **secure_link_hash_algorithm** `name;` |
| :--- | :--- |
| Default: | `secure_link_hash_algorithm sha256;` |
| Context: | `http`, `server`, `location`, `when` |

Specifies an OpenSSL digest algorithm, such as `md5`, `sha256`, `sha512`, or `sha3-256`. Available algorithms depend on the OpenSSL build. Only fixed-length digests are supported; extendable-output functions such as SHAKE are not supported.

## Embedded Variables

### $secure_link_hash

`1` when the digest matches and the configured time bounds are satisfied; an empty string otherwise.

### $secure_link_hash_secret

The evaluated value of `secure_link_hash_secret`, or an empty string when it is not configured.

## Token generation

The following examples match the SHA-256 configuration in [Synopsis](#synopsis). They use `my_secret_key` and a 60-second lifetime. The message is `path|timestamp|lifetime|secret`; `path` must match nginx's normalized `$uri`.

For a Base64URL token, also change the nginx configuration to `digest=base64url`.

### Perl

With `ngx_http_perl_module`, this variable returns the query parameters for the current request path:

```nginx
perl_set $secure_token '
    sub {
        use Digest::SHA qw(sha256_hex sha256_base64);

        my $r = shift;
        my $secret = "my_secret_key";
        my $timestamp = time();
        my $lifetime = 60;
        my $message = join("|", $r->uri, $timestamp, $lifetime, $secret);
        my $signature = sha256_hex($message);

        # Base64URL alternative:
        # my $signature = sha256_base64($message);
        # $signature =~ tr(+/)(-_);

        return "st=$signature&ts=$timestamp&e=$lifetime";
    }
';
```

### PHP

```php
<?php
$secret = 'my_secret_key';
$path = '/files/top_secret.pdf';
$timestamp = time();
$lifetime = 60;
$message = "{$path}|{$timestamp}|{$lifetime}|{$secret}";
$signature = hash('sha256', $message);

// Base64URL alternative:
// $signature = rtrim(strtr(base64_encode(hash('sha256', $message, true)), '+/', '-_'), '=');

$query = http_build_query(['st' => $signature, 'ts' => $timestamp, 'e' => $lifetime], '', '&', PHP_QUERY_RFC3986);
echo "https://example.com{$path}?{$query}\n";
```

### Node.js

```javascript
const crypto = require('crypto');

const secret = 'my_secret_key';
const path = '/files/top_secret.pdf';
const timestamp = Math.floor(Date.now() / 1000);
const lifetime = 60;
const message = `${path}|${timestamp}|${lifetime}|${secret}`;
const signature = crypto.createHash('sha256').update(message).digest('hex');

// Base64URL alternative:
// const signature = crypto.createHash('sha256').update(message).digest('base64')
//     .replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');

const query = new URLSearchParams({st: signature, ts: timestamp, e: lifetime});
console.log(`https://example.com${path}?${query}`);
```

### Python

```python
import hashlib
import time
from urllib.parse import urlencode

secret = "my_secret_key"
path = "/files/top_secret.pdf"
timestamp = int(time.time())
lifetime = 60
message = f"{path}|{timestamp}|{lifetime}|{secret}".encode("utf-8")
signature = hashlib.sha256(message).hexdigest()

# Base64URL alternative:
# import base64
# signature = base64.urlsafe_b64encode(hashlib.sha256(message).digest()).rstrip(b"=").decode("ascii")

query = urlencode({"st": signature, "ts": timestamp, "e": lifetime})
print(f"https://example.com{path}?{query}")
```

### Bash

```bash
#!/usr/bin/env bash

secret='my_secret_key'
path='/files/top_secret.pdf'
timestamp=$(date +%s)
lifetime=60
message="$path|$timestamp|$lifetime|$secret"
signature=$(printf '%s' "$message" | openssl dgst -sha256 | awk '{print $NF}')

# Base64URL alternative:
# signature=$(printf '%s' "$message" | openssl dgst -sha256 -binary | openssl base64 -A | tr '/+' '_-' | tr -d '=')

printf '%s\n' "https://example.com$path?st=$signature&ts=$timestamp&e=$lifetime"
```

## URL signing examples

The following examples use MD5 and a server-configured validity period of 1800 seconds. Include one configuration in a dedicated `server {}`, replace `REPLACE_WITH_YOUR_SECRET`, and set the document root or content handler.

`path` below is the original resource path, beginning with `/` and excluding the query string and authentication prefixes. The examples sign its escaped form from `$request_uri`, preserving existing percent escapes. Query parameters are not included in the digest.

| Type | Signed URL | MD5 input | Timestamp |
| :--- | :--- | :--- | :--- |
| [A](examples/type-a.conf) | `/path?auth_key=time-rand-uid-hash` | `path + "-" + time + "-" + rand + "-" + uid + "-" + key` | Decimal Unix seconds |
| [B](examples/type-b.conf) | `/time/hash/path` | `key + time + path` | `YYYYMMDDHHMM`, GMT |
| [C](examples/type-c.conf) | `/hash/time/path` | `key + path + time` | Hexadecimal Unix seconds |
| [D](examples/type-d.conf) | `/path?sign=hash&time=time` | `key + path + time` | Decimal Unix seconds by default |

### Type A

The `auth_key` value contains four hyphen-separated fields. `rand` is alphanumeric, such as a UUID without hyphens; `uid` is numeric and defaults to `0` in the generator. The signature covers all three fields and the resource path. Duplicate `auth_key` parameters are rejected.

### Type B

The timestamp uses GMT and minute precision. The configuration parses it with `format=%Y%m%d%H%M timezone=gmt`. After verification, the timestamp and digest are removed from the path.

### Type C

The digest precedes the hexadecimal timestamp in the path. The timestamp's original letter case participates in the digest. Both authentication segments are removed after verification.

### Type D

The default query parameter names are `sign` and `time`. Duplicate occurrences are rejected. For hexadecimal timestamps, change `format=%s` to `format=%x` and use `--hex-time` when generating links.

For the query-string form of Type C, use Type D with hexadecimal timestamps and rename `sign` and `time` to `KEY1` and `KEY2` in the configuration and generated URL.

### Generate links

[`examples/sign-url.py`](examples/sign-url.py) uses the Python standard library. It encodes non-ASCII paths and preserves existing percent escapes and query parameters.

```sh
python3 examples/sign-url.py a 'https://example.com/files/video.mp4' --key REPLACE_WITH_YOUR_SECRET
python3 examples/sign-url.py b 'https://example.com/files/video.mp4' --key REPLACE_WITH_YOUR_SECRET
python3 examples/sign-url.py c 'https://example.com/files/video.mp4' --key REPLACE_WITH_YOUR_SECRET
python3 examples/sign-url.py d 'https://example.com/files/video.mp4' --key REPLACE_WITH_YOUR_SECRET
```

Use `--timestamp` to set the Unix timestamp explicitly. Type B formats it in GMT and drops the seconds. A link expires at the represented timestamp plus the configured validity period; `1800` is not embedded in the signed URL.

Removing authentication query parameters before forwarding or generating cache keys is optional and is not included in these examples.

## Tests

The integration tests require Perl, the `nginx-tests` harness, and an nginx binary built with this module. Run from the module directory:

```sh
TEST_NGINX_BINARY=/path/to/nginx \
PERL5LIB=/path/to/nginx-tests/lib \
prove -v t/*.t
```

Tests for conditional configuration are skipped when `ngx_expr_module` is unavailable. For a dynamic build, also set `TEST_NGINX_GLOBALS='load_module /path/to/ngx_http_secure_link_hash_module.so;'`.

The [CI workflow](.github/workflows/test.yml) covers static and dynamic builds, builds with and without `ngx_expr_module`, and AddressSanitizer/UndefinedBehaviorSanitizer checks.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for version history and breaking changes.

## Contributing

Submit issues and pull requests to the [GitHub repository](https://github.com/HanadaLee/ngx_http_secure_link_hash_module).

## License

Licensed under the [BSD 2-Clause License](LICENSE).

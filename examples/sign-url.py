#!/usr/bin/env python3

import argparse
from datetime import datetime, timezone
import hashlib
import re
import time
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit


def sign_url(kind, url, key, timestamp=None, rand="0", uid="0", hex_time=False):
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc or parts.fragment:
        raise ValueError("use an HTTP or HTTPS URL without a fragment")
    if not key:
        raise ValueError("the key must not be empty")
    if kind not in ("a", "b", "c", "d"):
        raise ValueError("unknown signing type")
    if hex_time and kind != "d":
        raise ValueError("--hex-time is only used with Type D")

    timestamp = int(time.time()) if timestamp is None else timestamp
    if timestamp <= 0:
        raise ValueError("the timestamp must be positive")

    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parts.query, safe="=&%/:;+,-._~!$'()*@?")
    reserved = {"auth_key"} if kind == "a" else {"sign", "time"} if kind == "d" else set()
    if any(name.lower() in reserved for name, value in parse_qsl(query, keep_blank_values=True)):
        raise ValueError("the URL already contains authentication parameters")

    if kind == "a":
        if not re.fullmatch(r"[A-Za-z0-9]+", rand) or not re.fullmatch(r"[0-9]+", uid):
            raise ValueError("use an alphanumeric rand and a numeric uid")
        stamp = str(timestamp)
        if len(stamp) != 10:
            raise ValueError("Type A requires a ten-digit Unix timestamp")
        message = f"{path}-{stamp}-{rand}-{uid}-{key}"
    elif kind == "b":
        stamp = datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y%m%d%H%M")
        message = f"{key}{stamp}{path}"
    else:
        stamp = format(timestamp, "x") if kind == "c" or hex_time else str(timestamp)
        message = f"{key}{path}{stamp}"

    digest = hashlib.md5(message.encode("utf-8")).hexdigest()
    if kind == "a":
        auth = urlencode({"auth_key": f"{stamp}-{rand}-{uid}-{digest}"})
        query = f"{query}&{auth}" if query else auth
    elif kind == "b":
        path = f"/{stamp}/{digest}{path}"
    elif kind == "c":
        path = f"/{digest}/{stamp}{path}"
    else:
        auth = urlencode({"sign": digest, "time": stamp})
        query = f"{query}&{auth}" if query else auth

    return urlunsplit((parts.scheme, parts.netloc, path, query, ""))


def main():
    parser = argparse.ArgumentParser(description="Generate a Type A, B, C or D signed URL.")
    parser.add_argument("type", choices=("a", "b", "c", "d"))
    parser.add_argument("url")
    parser.add_argument("--key", required=True)
    parser.add_argument("--timestamp", type=int, help="Unix seconds; defaults to the current time")
    parser.add_argument("--rand", default="0", help="Type A random field")
    parser.add_argument("--uid", default="0", help="Type A user field")
    parser.add_argument("--hex-time", action="store_true", help="use hexadecimal time for Type D")
    args = parser.parse_args()
    try:
        result = sign_url(args.type, args.url, args.key, args.timestamp, args.rand, args.uid, args.hex_time)
    except (ValueError, OverflowError, OSError) as error:
        parser.error(str(error))
    print(result)


if __name__ == "__main__":
    main()

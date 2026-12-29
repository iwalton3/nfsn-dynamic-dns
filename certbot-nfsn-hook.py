#!/usr/bin/env python3
"""Certbot manual hook that answers DNS-01 challenges through the NearlyFreeSpeech.NET API.

Usage: certbot-nfsn-hook.py auth|cleanup   (run by certbot; see README.md)
"""

# Standard library only, so this one file can be copied to a server and run by root's python.

import configparser
import hashlib
import json
import os
import secrets
import socket
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CONFIG_PATH = os.environ.get("NFSN_CONFIG", "/etc/letsencrypt/nfsn.ini")
API_URL = "https://api.nearlyfreespeech.net"
CHALLENGE = "_acme-challenge"
TTL = 300
PROPAGATION_TIMEOUT = 600
POLL_INTERVAL = 10


class HookError(Exception):
    pass


def load_config(path):
    try:
        with open(path) as f:
            if os.fstat(f.fileno()).st_mode & 0o077:
                raise HookError(f"{path} holds an API key but others can access it; chmod 600 it")
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_file(f)
        section = parser["nfsn"]
        config = {key: section[key].strip() for key in ("login", "api_key", "zone")}
        config["nameservers"] = section["nameservers"].replace(",", " ").split()
    except (OSError, configparser.Error) as e:
        raise HookError(f"could not read {path}: {e}")
    except KeyError as e:
        raise HookError(f"{path} is missing {e}")
    config["zone"] = config["zone"].lower().rstrip(".")
    if not config["nameservers"]:
        raise HookError(f"{path} lists no nameservers")
    return config


def record_name(domain, zone):
    """Name, relative to the zone, of the TXT record that answers for domain."""
    domain = domain.lower().rstrip(".")
    if domain == zone:
        return CHALLENGE
    if domain.endswith("." + zone):
        return f"{CHALLENGE}.{domain[:-len(zone) - 1]}"
    # Hosted elsewhere: its _acme-challenge name must be a CNAME to the zone's own.
    # Sharing one name is fine, the CA accepts any matching TXT record.
    return CHALLENGE


def auth_header(login, api_key, path, body, timestamp=None, salt=None):
    timestamp = timestamp or str(int(time.time()))
    salt = salt or secrets.token_hex(8)
    body_hash = hashlib.sha1(body).hexdigest()
    signed = ";".join((login, timestamp, salt, api_key, path, body_hash))
    return ";".join((login, timestamp, salt, hashlib.sha1(signed.encode()).hexdigest()))


def api_call(config, method, **params):
    path = f"/dns/{config['zone']}/{method}"
    body = urllib.parse.urlencode(params).encode()
    request = urllib.request.Request(API_URL + path, data=body, headers={
        "X-NFSN-Authentication": auth_header(config["login"], config["api_key"], path, body)})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            response.read()
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf8", "replace")
        try:
            parsed = json.loads(detail)
            detail = f"{parsed['error']} {parsed.get('debug', '')}".strip()
        except (ValueError, KeyError, TypeError):
            pass
        raise HookError(f"{method} failed with HTTP {e.code}: {detail}")
    except OSError as e:
        raise HookError(f"{method} failed: {e}")


def recv_exactly(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise OSError("connection closed early")
        data += chunk
    return data


def has_txt(nameserver, fqdn, value):
    """Ask one authoritative nameserver whether fqdn has a TXT record equal to value."""
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in fqdn.split("."))
    query = struct.pack(">6H", secrets.randbits(16), 0, 1, 0, 0, 0) + question + b"\0"
    query += struct.pack(">2H", 16, 1)  # TXT, IN
    # TCP, because several TXT records at one name can overflow a plain UDP reply.
    with socket.create_connection((nameserver, 53), timeout=10) as sock:
        sock.sendall(struct.pack(">H", len(query)) + query)
        size, = struct.unpack(">H", recv_exactly(sock, 2))
        reply = recv_exactly(sock, size)
    # TXT strings are never compressed on the wire: a length byte, then the text.
    encoded = value.encode("ascii")
    return bytes([len(encoded)]) + encoded in reply


def wait_for_txt(nameservers, fqdn, value):
    deadline = time.monotonic() + PROPAGATION_TIMEOUT
    pending = {ns: "record not there yet" for ns in nameservers}
    while True:
        for ns in list(pending):
            try:
                if has_txt(ns, fqdn, value):
                    del pending[ns]
            except OSError as e:
                pending[ns] = str(e)
        if not pending:
            return
        if time.monotonic() >= deadline:
            problems = "; ".join(f"{ns}: {why}" for ns, why in pending.items())
            raise HookError(f"{fqdn} not live after {PROPAGATION_TIMEOUT}s ({problems})")
        time.sleep(POLL_INTERVAL)


def main(argv):
    if len(argv) != 2 or argv[1] not in ("auth", "cleanup"):
        raise HookError("usage: certbot-nfsn-hook.py auth|cleanup")
    try:
        domain, validation = os.environ["CERTBOT_DOMAIN"], os.environ["CERTBOT_VALIDATION"]
    except KeyError as e:
        raise HookError(f"{e} is not set; this is meant to be run by certbot")
    if "CERTBOT_TOKEN" in os.environ:
        raise HookError("got an HTTP-01 challenge; run certbot with --preferred-challenges dns")

    config = load_config(CONFIG_PATH)
    name = record_name(domain, config["zone"])
    if argv[1] == "auth":
        api_call(config, "addRR", name=name, type="TXT", data=validation, ttl=TTL)
        wait_for_txt(config["nameservers"], f"{name}.{config['zone']}", validation)
    else:
        api_call(config, "removeRR", name=name, type="TXT", data=validation)


if __name__ == "__main__":
    try:
        main(sys.argv)
    except HookError as e:
        sys.exit(f"certbot-nfsn-hook: {e}")

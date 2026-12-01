"""Imported VPN subscriptions.

Parses an uploaded WireGuard config, works out where it can exit, and wires one
exit up as the tunnel's upstream on the `wgup` interface. Only keys, addresses,
DNS and the endpoint are read from a config: PreUp/PostUp and similar script
hooks are ignored and never run.
"""
import ipaddress
import json
import os
import random
import re
import socket
import subprocess
import tempfile
import time
import urllib.request

IFACE = "wgup"
CONF = "/run/wgup.conf"
TABLE = "100"  # the routing table client traffic is looked up in (see start.sh)
MAX_CONFIG_BYTES = 16 * 1024

# Mullvad accepts one account key on every server, so a single config unlocks
# all of them. The server list is public and needs no account.
MULLVAD_RELAYS_URL = "https://api.mullvad.net/app/v1/relays"
MULLVAD_CACHE = "/data/mullvad_relays.json"
MULLVAD_PORT = 51820
MULLVAD_MAX_AGE = 24 * 3600

KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")
HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")


class ConfigError(ValueError):
    """The uploaded file is not a WireGuard config this app can use."""


def run(*cmd, check=True):
    return subprocess.run(cmd, capture_output=True, text=True, check=check).stdout.strip()


# --- Reading a config ---------------------------------------------------------


def parse_config(text):
    """Returns the parts of a WireGuard client config needed to connect."""
    if len(text.encode()) > MAX_CONFIG_BYTES:
        raise ConfigError("That file is too large to be a WireGuard config")
    interface, peers, section = {}, [], None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("["):
            section = line.strip("[] ").lower()
            if section == "peer":
                peers.append({})
        elif "=" in line:
            key, value = (part.strip() for part in line.split("=", 1))
            key = key.lower()
            target = interface if section == "interface" else peers[-1] if section == "peer" else None
            if target is None:
                continue
            # Address and DNS may be spread over several lines.
            if key in ("address", "dns") and key in target:
                value = f"{target[key]},{value}"
            target[key] = value

    if not interface or len(peers) != 1:
        raise ConfigError("Expected a WireGuard config with one [Interface] and one [Peer]")
    peer = peers[0]
    for label, key in (("PrivateKey", interface.get("privatekey")), ("PublicKey", peer.get("publickey"))):
        if not key or not KEY_RE.match(key):
            raise ConfigError(f"The config has no valid {label}")
    psk = peer.get("presharedkey")
    if psk and not KEY_RE.match(psk):
        raise ConfigError("The config's PresharedKey is not valid")

    try:
        addresses = [
            str(ipaddress.ip_interface(a.strip()))
            for a in interface.get("address", "").split(",")
            if a.strip()
        ]
    except ValueError:
        raise ConfigError("The config's Address is not valid") from None
    if not addresses:
        raise ConfigError("The config has no Address")

    dns = []
    for entry in interface.get("dns", "").split(","):
        try:
            dns.append(str(ipaddress.ip_address(entry.strip())))
        except ValueError:
            pass  # search domains are allowed there too; they are not needed

    endpoint = peer.get("endpoint", "")
    match = re.match(r"^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$", endpoint) or re.match(
        r"^([^:\[\]\s]+):(\d{1,5})$", endpoint
    )
    if not match:
        raise ConfigError("The config has no valid Endpoint")
    host, port = match.group(1), int(match.group(2))
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if not HOST_RE.match(host):
            raise ConfigError("The config's Endpoint is not valid") from None
    if not 1 <= port <= 65535:
        raise ConfigError("The config's Endpoint port is not valid")

    return {
        "private": interface["privatekey"],
        "addresses": addresses,
        "dns": dns,
        "peer": {"public": peer["publickey"], "psk": psk or None, "host": host, "port": port},
    }


# --- Mullvad's server list ----------------------------------------------------


def load_mullvad(refresh=False):
    """Mullvad's relay list, from the cache unless it is stale. None if unavailable."""
    try:
        fresh = time.time() - os.path.getmtime(MULLVAD_CACHE) < MULLVAD_MAX_AGE
    except OSError:
        fresh = False
    if refresh or not fresh:
        try:
            with urllib.request.urlopen(MULLVAD_RELAYS_URL, timeout=20) as response:
                data = json.load(response)
            slim = {
                "locations": data["locations"],
                "relays": [
                    {k: r[k] for k in ("hostname", "location", "public_key", "ipv4_addr_in", "ipv6_addr_in")}
                    for r in data["wireguard"]["relays"]
                    if r.get("active") and r.get("ipv6_addr_in")
                ],
            }
            fd, tmp = tempfile.mkstemp(dir="/data")
            with os.fdopen(fd, "w") as f:
                json.dump(slim, f)
            os.replace(tmp, MULLVAD_CACHE)
            return slim
        except (OSError, ValueError, KeyError):
            pass  # fall back to whatever was cached before
    try:
        with open(MULLVAD_CACHE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def is_mullvad(parsed, mullvad):
    if not mullvad:
        return False
    peer = parsed["peer"]
    return any(
        r["public_key"] == peer["public"] or peer["host"] in (r["ipv4_addr_in"], r["ipv6_addr_in"])
        for r in mullvad["relays"]
    )


# --- Where each imported config can exit ---------------------------------------


def exits_for(config, mullvad):
    """The places one imported config can exit, each a dict with an `id`.

    A Mullvad config yields one exit per city, each backed by several servers.
    Any other config yields the single server written in the file.
    """
    if config["provider"] == "mullvad" and mullvad:
        by_city = {}
        for relay in mullvad["relays"]:
            by_city.setdefault(relay["location"], []).append(relay)
        exits = []
        for code, relays in sorted(by_city.items()):
            place = mullvad["locations"].get(code)
            if not place:
                continue
            exits.append(
                {
                    "id": f"{config['id']}:{code}",
                    "config": config["id"],
                    "name": config["name"],
                    "city": place["city"],
                    "country": code[:2].upper(),
                    "lat": place["latitude"],
                    "lon": place["longitude"],
                    "servers": [
                        {
                            "label": r["hostname"],
                            "public": r["public_key"],
                            "psk": None,
                            "host": r["ipv6_addr_in"],  # the tunnel leaves home over IPv6
                            "port": MULLVAD_PORT,
                        }
                        for r in relays
                    ],
                }
            )
        return exits
    peer = config["peer"]
    return [
        {
            "id": f"{config['id']}:self",
            "config": config["id"],
            "name": config["name"],
            "city": config["name"],
            "country": config.get("country"),
            "lat": None,
            "lon": None,
            "servers": [{"label": peer["host"], **peer}],
        }
    ]


def pick_server(exit_, avoid=None):
    """A random server for an exit, steering clear of one that just failed."""
    servers = [s for s in exit_["servers"] if s["label"] != avoid] or exit_["servers"]
    return random.choice(servers)


# --- Plumbing -------------------------------------------------------------------


def resolve(host):
    """An address for the endpoint, IPv6 when the provider offers it."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    for family in (socket.AF_INET6, socket.AF_INET):
        try:
            return socket.getaddrinfo(host, None, family, socket.SOCK_DGRAM)[0][4][0]
        except OSError:
            continue
    raise OSError(f"cannot resolve {host}")


def is_up():
    return subprocess.run(["ip", "link", "show", IFACE], capture_output=True).returncode == 0


def connect(config, server):
    """Brings up `wgup` to `server` and sends all client traffic into it."""
    address = resolve(server["host"])
    endpoint = f"[{address}]:{server['port']}" if ":" in address else f"{address}:{server['port']}"
    lines = [
        "[Interface]",
        f"PrivateKey = {config['private']}",
        "",
        "[Peer]",
        f"PublicKey = {server['public']}",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        f"Endpoint = {endpoint}",
        "PersistentKeepalive = 25",
    ]
    if server.get("psk"):
        lines.append(f"PresharedKey = {server['psk']}")

    # Backstops first: if the interface ever vanishes, client traffic is refused
    # rather than quietly leaving through the home connection.
    run("ip", "route", "replace", "unreachable", "default", "metric", "9999", "table", TABLE)
    run("ip", "-6", "route", "replace", "unreachable", "default", "metric", "9999", "table", TABLE)
    if f"lookup {TABLE}" not in run("ip", "-6", "rule"):
        run("ip", "-6", "rule", "add", "iif", "wg0", "lookup", TABLE)

    run("ip", "link", "del", IFACE, check=False)
    run("ip", "link", "add", IFACE, "type", "wireguard")
    with open(CONF, "w") as f:
        f.write("\n".join(lines) + "\n")
    run("wg", "setconf", IFACE, CONF)
    has_v6 = False
    for addr in config["addresses"]:
        interface = ipaddress.ip_interface(addr)
        if interface.version == 6:
            has_v6 = True
            run("ip", "-6", "addr", "add", addr, "dev", IFACE, "nodad")
        else:
            run("ip", "addr", "add", addr, "dev", IFACE)
    run("ip", "link", "set", IFACE, "mtu", "1420", "up")

    run("ip", "route", "replace", "default", "dev", IFACE, "table", TABLE)
    if has_v6:
        run("ip", "-6", "route", "replace", "default", "dev", IFACE, "table", TABLE)
    # Low-priority main-table routes: unused by normal traffic, but they let the
    # health check (a socket bound to this interface) and the provider's DNS work.
    run("ip", "route", "replace", "default", "dev", IFACE, "metric", "4096")
    if has_v6:
        run("ip", "-6", "route", "replace", "default", "dev", IFACE, "metric", "4096")
    for dns in config["dns"]:
        family = "-6" if ":" in dns else "-4"
        if family == "-4" or has_v6:
            run("ip", family, "route", "replace", dns, "dev", IFACE)


def disconnect():
    """Removes the VPN upstream and its routing, leaving table 100 empty of it."""
    run("ip", "link", "del", IFACE, check=False)
    run("ip", "-6", "rule", "del", "iif", "wg0", "lookup", TABLE, check=False)
    run("ip", "-6", "route", "flush", "table", TABLE, check=False)
    run("ip", "route", "del", "unreachable", "default", "metric", "9999", "table", TABLE, check=False)


def usable_dns(config):
    """The provider's DNS servers that are reachable through the tunnel."""
    has_v6 = any(":" in a for a in config["addresses"])
    return [d for d in config["dns"] if ":" not in d or has_v6]


def handshake_age():
    """Seconds since the VPN server last answered, or None if it never has."""
    try:
        stamp = int(run("wg", "show", IFACE, "latest-handshakes").split()[-1])
    except (subprocess.CalledProcessError, ValueError, IndexError):
        return None
    return None if stamp == 0 else max(0, int(time.time()) - stamp)

import hmac
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
from urllib.parse import urlparse

from flask import Flask, Response, abort, jsonify, render_template, request
from waitress import serve

import vpn
from tayga_conf import render as render_tayga

LAN_IP = os.environ["LAN_IP"]
LAN_CIDR = ipaddress.ip_network(os.environ["LAN_CIDR"])
WG_PORT = int(os.environ["WG_PORT"])
WEB_PASSWORD = os.environ["WEB_PASSWORD"]

STATE_FILE = "/data/state.json"
TAYGA_CONF = "/run/tayga.conf"
WG_CONF = "/run/wg0.conf"
LISTEN_PORT = 51830
DNS_UPSTREAMS = ["2606:4700:4700::1111", "2001:4860:4860::8888"]
CHECK_INTERVAL = 30
FAILURES_BEFORE_SWITCH = 2
HANDSHAKE_FRESH_SECONDS = 180
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,12}$")
VPN_NAME_RE = re.compile(r"^[A-Za-z0-9 ._-]{1,24}$")
MAX_VPN_CONFIGS = 20
VPN_STALE_SECONDS = 180
VPN_FAILURES_BEFORE_RETRY = 3
EXITS_REFRESH_SECONDS = 6 * 3600

# Public, volunteer-run NAT64 gateways (see nat64.xyz). `country` is where the
# operator hosts it; where websites think it is comes from the live check.
GATEWAYS = [
    {"id": "nl-ams", "name": "nat64.net", "city": "Amsterdam", "country": "NL",
     "lat": 52.37, "lon": 4.90, "prefix": "2a00:1098:2b::1:0:0/96"},
    {"id": "uk-lon", "name": "nat64.net", "city": "London", "country": "GB",
     "lat": 51.51, "lon": -0.13, "prefix": "2a00:1098:2c::5:0:0/96"},
    {"id": "de-nue", "name": "nat64.net", "city": "Nuremberg", "country": "DE",
     "lat": 49.45, "lon": 11.08, "prefix": "2a01:4f8:c2c:123f:64:5::/96"},
    {"id": "de-fra", "name": "level66", "city": "Frankfurt", "country": "DE",
     "lat": 50.11, "lon": 8.68, "prefix": "2001:67c:2960:6464::/96"},
    {"id": "fi-hel", "name": "nat64.net", "city": "Helsinki", "country": "FI",
     "lat": 60.17, "lon": 24.94, "prefix": "2a01:4f9:c010:3f02:64::/96"},
    {"id": "fi-tre", "name": "Trex", "city": "Tampere", "country": "FI",
     "lat": 61.50, "lon": 23.76, "prefix": "2001:67c:2b0:db32:0:1::/96"},
    {"id": "us-fmt", "name": "ZTVI", "city": "Fremont", "country": "US",
     "lat": 37.55, "lon": -121.99, "prefix": "2602:fc59:b0:64::/96"},
    {"id": "us-chi", "name": "ZTVI", "city": "Chicago", "country": "US",
     "lat": 41.88, "lon": -87.63, "prefix": "2602:fc59:11:64::/96"},
]
GATEWAY_BY_ID = {g["id"]: g for g in GATEWAYS}
DOWN = {"ok": False, "ip": None, "ms": None, "loc": None}

os.umask(0o077)
app = Flask(__name__, template_folder="templates")
# The map and flags are requested with a per-start version tag (see index()), so
# browsers may keep them for a long time without ever showing a stale copy.
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 7 * 24 * 3600
STARTED = str(int(time.time()))
state_lock = threading.Lock()
status_lock = threading.Lock()
status = {
    "ipv6": dict(DOWN),
    "probes": {},  # gateway id -> latest check result
    "vpn": dict(DOWN),  # what the active VPN exit looks like from outside
}
processes = {}

# Where traffic exits right now and what the user asked for. An exit is a free
# NAT64 gateway (IPv4 only; IPv6 leaves natively) or a location of an imported
# VPN (everything goes through it). `pinned` is an exit id, a country code, or
# None for automatic. All of this, and starting the helper processes, is
# guarded by gateway_lock.
gateway_lock = threading.RLock()
gateway = {"active": None, "pinned": None, "failures": 0, "server": None}
vpn_configs = {}  # config id -> imported config
vpn_exits = {}  # exit id -> exit (see vpn.exits_for)
dns_upstreams = list(DNS_UPSTREAMS)
wake = threading.Event()


def run(*cmd, stdin=None):
    return subprocess.run(
        cmd, input=stdin, capture_output=True, text=True, check=True
    ).stdout.strip()


# --- Persistent state -------------------------------------------------------


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return {"server_private": run("wg", "genkey"), "devices": []}


def save_state(state):
    fd, tmp = tempfile.mkstemp(dir="/data")
    with os.fdopen(fd, "w") as f:
        json.dump(state, f, indent=1)
    os.replace(tmp, STATE_FILE)


def new_device(state, name):
    used = {d["host"] for d in state["devices"]}
    host = next((h for h in range(2, 255) if h not in used), None)
    if host is None:
        abort(409, "No free tunnel addresses left")
    private = run("wg", "genkey")
    device = {
        "id": uuid.uuid4().hex,
        "name": name,
        "host": host,
        "private": private,
        "public": run("wg", "pubkey", stdin=private),
        "psk": run("wg", "genpsk"),
    }
    state["devices"].append(device)
    return device


# --- WireGuard --------------------------------------------------------------


def apply_wireguard(state):
    lines = [
        "[Interface]",
        f"PrivateKey = {state['server_private']}",
        f"ListenPort = {LISTEN_PORT}",
    ]
    for d in state["devices"]:
        lines += [
            "",
            "[Peer]",
            f"PublicKey = {d['public']}",
            f"PresharedKey = {d['psk']}",
            f"AllowedIPs = 10.66.0.{d['host']}/32, 2001:db8:66::{d['host']:x}/128",
        ]
    with open(WG_CONF, "w") as f:
        f.write("\n".join(lines) + "\n")
    run("wg", "syncconf", "wg0", WG_CONF)


def client_allowed_ips():
    """Everything except the home LAN, which stays on the normal network."""
    remaining = [ipaddress.ip_network("0.0.0.0/0")]
    remaining = [
        part
        for net in remaining
        for part in (net.address_exclude(LAN_CIDR) if LAN_CIDR.subnet_of(net) else [net])
    ]
    # Two halves instead of ::/0: the Windows app enables its kill switch for any
    # /0 route, and that switch blocks the LAN we are deliberately excluding.
    return ", ".join(str(n) for n in sorted(remaining)) + ", ::/1, 8000::/1"


def client_config(state, device):
    server_public = run("wg", "pubkey", stdin=state["server_private"])
    return (
        "[Interface]\n"
        f"PrivateKey = {device['private']}\n"
        f"Address = 10.66.0.{device['host']}/32, 2001:db8:66::{device['host']:x}/128\n"
        "DNS = 10.66.0.1, 2001:db8:66::1\n"
        "MTU = 1400\n"
        "\n"
        "[Peer]\n"
        f"PublicKey = {server_public}\n"
        f"PresharedKey = {device['psk']}\n"
        f"AllowedIPs = {client_allowed_ips()}\n"
        f"Endpoint = {LAN_IP}:{WG_PORT}\n"
        "PersistentKeepalive = 25\n"
    )


def peer_stats():
    stats = {}
    for line in run("wg", "show", "wg0", "dump").splitlines()[1:]:
        fields = line.split("\t")
        stats[fields[0]] = {
            "endpoint": fields[2],
            "handshake": int(fields[4]),
            "rx": int(fields[5]),
            "tx": int(fields[6]),
        }
    return stats


# --- Connectivity checks and helper processes -------------------------------


def cloudflare_trace(address, device=None):
    """What Cloudflare sees when reached through `address`: public ip, the
    country it places that ip in, and the round-trip time. With `device`, the
    request is forced out through that network interface."""
    context = ssl.create_default_context()
    started = time.monotonic()
    raw = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM)
    with raw:
        raw.settimeout(6)
        if device:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
        raw.connect((address, 443))
        with context.wrap_socket(raw, server_hostname="one.one.one.one") as tls:
            tls.sendall(
                b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\n"
                b"Connection: close\r\n\r\n"
            )
            body = b""
            while chunk := tls.recv(4096):
                body += chunk
    fields = dict(re.findall(r"^(\w+)=(.*)$", body.decode("ascii", "replace"), re.M))
    if "ip" not in fields:
        raise OSError("no ip in trace response")
    return {
        "ok": True,
        "ip": fields["ip"].strip(),
        "ms": round((time.monotonic() - started) * 1000),
        "loc": fields.get("loc", "").strip() or None,
    }


def embed_ipv4(prefix, ipv4):
    base = ipaddress.ip_network(prefix).network_address.packed[:12]
    return str(ipaddress.IPv6Address(base + ipaddress.IPv4Address(ipv4).packed))


def check_gateway(prefix):
    return cloudflare_trace(embed_ipv4(prefix, "1.1.1.1"))


def stop(name):
    process = processes.pop(name, None)
    if process and process.poll() is None:
        process.terminate()
        process.wait(timeout=5)


def start_tayga(prefix):
    stop("tayga")
    with open(TAYGA_CONF, "w") as f:
        f.write(render_tayga(prefix))
    processes["tayga"] = subprocess.Popen(["tayga", "-n", "-c", TAYGA_CONF])


def start_dnsmasq():
    servers = [f"--server={s}" for s in dns_upstreams]
    processes["dnsmasq"] = subprocess.Popen(
        [
            "dnsmasq",
            "--keep-in-foreground",
            "--no-resolv",
            "--no-hosts",
            "--bind-interfaces",
            "--listen-address=10.66.0.1,2001:db8:66::1",
            "--except-interface=lo",
            "--cache-size=2000",
            "--user=root",
            *servers,
        ]
    )


def probe_gateways():
    """Checks every gateway at once, so one slow gateway cannot stall the rest."""
    results = {}

    def probe(gw):
        try:
            results[gw["id"]] = check_gateway(gw["prefix"])
        except OSError:
            results[gw["id"]] = dict(DOWN)

    threads = [threading.Thread(target=probe, args=(gw,)) for gw in GATEWAYS]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def set_dns(servers):
    """Points the tunnel's resolver at `servers`, dropping its cache."""
    global dns_upstreams
    if servers != dns_upstreams:
        dns_upstreams = list(servers)
        stop("dnsmasq")
        start_dnsmasq()


def rebuild_exits(state, refresh=False):
    """Recomputes where the imported VPN configs can exit."""
    configs = state.get("vpn", [])
    mullvad = None
    if any(c["provider"] == "mullvad" for c in configs):
        mullvad = vpn.load_mullvad(refresh)
    exits = {e["id"]: e for c in configs for e in vpn.exits_for(c, mullvad)}
    with gateway_lock:
        vpn_configs.clear()
        vpn_configs.update({c["id"]: c for c in configs})
        vpn_exits.clear()
        vpn_exits.update(exits)


def candidates(choice):
    """The exit ids that satisfy the user's choice. Empty for automatic.

    A country means any exit there, and an imported VPN is preferred over a
    free gateway because it carries IPv6 as well.
    """
    if choice in GATEWAY_BY_ID or choice in vpn_exits:
        return [choice]
    if not isinstance(choice, str) or not vpn.COUNTRY_RE.match(choice):
        return []
    paid = [i for i, e in vpn_exits.items() if e["country"] == choice]
    return paid or [g["id"] for g in GATEWAYS if g["country"] == choice]


def leave_vpn():
    """Back to the free-gateway path: IPv4 into the translator, IPv6 natively."""
    vpn.disconnect()
    run("ip", "route", "replace", "default", "dev", "clat", "table", "100")
    set_dns(DNS_UPSTREAMS)
    gateway.update(active=None, server=None, failures=0)
    with status_lock:
        status["vpn"] = dict(DOWN)


def use_gateway(gateway_id):
    with gateway_lock:
        if gateway["active"] is not None and gateway["active"] not in GATEWAY_BY_ID:
            leave_vpn()
        start_tayga(GATEWAY_BY_ID[gateway_id]["prefix"])
        gateway.update(active=gateway_id, server=None, failures=0)


def use_vpn(exit_id, avoid=None):
    """Sends all client traffic through one server of an imported VPN."""
    with gateway_lock:
        exit_ = vpn_exits[exit_id]
        config = vpn_configs[exit_["config"]]
        server = vpn.pick_server(exit_, avoid)
        stop("tayga")
        gateway.update(active=exit_id, server=server["label"], failures=0)
        with status_lock:
            status["vpn"] = dict(DOWN)
        try:
            vpn.connect(config, server)
        except (OSError, subprocess.CalledProcessError) as error:
            # Left as is: client traffic is refused, and the monitor retries.
            print(f"VPN connect to {server['label']} failed: {error}", flush=True)
            return
        set_dns(vpn.usable_dns(config) or DNS_UPSTREAMS)


def reconcile_vpn(wanted):
    """Keeps the chosen VPN connected. There is deliberately no fallback to a
    free gateway: a VPN that is down blocks traffic instead of exposing it."""
    active = gateway["active"]
    if active not in wanted or not vpn.is_up():
        use_vpn(active if active in wanted else random.choice(wanted))
        return
    age = vpn.handshake_age()
    if age is not None and age < VPN_STALE_SECONDS:
        gateway["failures"] = 0
        return
    gateway["failures"] += 1
    alternatives = sum(len(vpn_exits[i]["servers"]) for i in wanted) > 1
    if gateway["failures"] >= VPN_FAILURES_BEFORE_RETRY and alternatives:
        use_vpn(random.choice(wanted), avoid=gateway["server"])


def reconcile(results):
    """Picks the exit to use given the latest checks.

    The user's choice wins whenever it works. For free gateways that means the
    chosen one, or the fastest in the chosen country; if none of those work, or
    in automatic mode, the current gateway is kept while healthy and otherwise
    replaced by the fastest working one, so IPv4 stays up.
    """
    with gateway_lock:
        def ok(gateway_id):
            return gateway_id is not None and results[gateway_id]["ok"]

        def fastest(ids):
            return min(ids, key=lambda i: results[i]["ms"])

        chosen = candidates(gateway["pinned"])
        if chosen and chosen[0] in vpn_exits:
            reconcile_vpn(chosen)
            return
        if gateway["active"] is not None and gateway["active"] not in GATEWAY_BY_ID:
            leave_vpn()

        active = gateway["active"]
        tayga = processes.get("tayga")
        tayga_alive = tayga is not None and tayga.poll() is None
        wanted = [i for i in chosen if ok(i)]

        if wanted:
            # Stay on the current gateway while it qualifies, to avoid flapping.
            if active not in wanted:
                use_gateway(fastest(wanted))
            elif not tayga_alive:
                use_gateway(active)
            gateway["failures"] = 0
        elif ok(active):
            gateway["failures"] = 0
            if not tayga_alive:
                use_gateway(active)
        else:
            gateway["failures"] += 1
            if active is None or not tayga_alive or gateway["failures"] >= FAILURES_BEFORE_SWITCH:
                working = [g["id"] for g in GATEWAYS if ok(g["id"])]
                if working:
                    use_gateway(fastest(working))


def check_vpn():
    """Looks at the active VPN exit from outside and records what it sees."""
    with gateway_lock:
        exit_ = vpn_exits.get(gateway["active"])
    if exit_ is None:
        return
    try:
        seen = cloudflare_trace("1.1.1.1", device=vpn.IFACE)
    except OSError:
        seen = dict(DOWN)
    with status_lock:
        status["vpn"] = seen
    # A config that is not Mullvad's says nothing about where its server is;
    # the first successful check tells us, so the map can show it.
    if seen["ok"] and seen["loc"] and exit_["country"] is None:
        with state_lock:
            state = load_state()
            for config in state.get("vpn", []):
                if config["id"] == exit_["config"]:
                    config["country"] = seen["loc"]
            save_state(state)
            rebuild_exits(state)


def monitor():
    next_refresh = time.monotonic() + EXITS_REFRESH_SECONDS
    while True:
        wake.clear()
        with gateway_lock:
            if processes.get("dnsmasq") is None or processes["dnsmasq"].poll() is not None:
                start_dnsmasq()
        try:
            ipv6 = cloudflare_trace("2606:4700:4700::1111")
        except OSError:
            ipv6 = dict(DOWN)
        results = probe_gateways()
        with status_lock:
            status["ipv6"] = ipv6
            status["probes"] = results
        if time.monotonic() >= next_refresh:
            next_refresh = time.monotonic() + EXITS_REFRESH_SECONDS
            with state_lock:
                rebuild_exits(load_state())  # picks up changes to the provider's server list
        try:
            reconcile(results)
            check_vpn()
        except Exception as error:  # the monitor must outlive any one bad cycle
            print(f"monitor: {error!r}", flush=True)
        wake.wait(CHECK_INTERVAL)


# --- Web app ----------------------------------------------------------------


@app.before_request
def guard():
    auth = request.authorization
    supplied = (auth.password or "") if auth and auth.type == "basic" else ""
    if not hmac.compare_digest(supplied.encode(), WEB_PASSWORD.encode()):
        return Response(
            "Password required",
            401,
            {"WWW-Authenticate": 'Basic realm="IPv6 tunnel"'},
        )
    # Browsers attach Basic credentials to cross-site requests too.
    if request.method != "GET":
        origin = request.headers.get("Origin")
        if origin and urlparse(origin).netloc != request.host:
            abort(403)


@app.get("/")
def index():
    return render_template("index.html", version=STARTED)


@app.get("/api/status")
def api_status():
    with state_lock:
        devices = load_state()["devices"]
    stats = peer_stats()
    now = int(time.time())
    listed = []
    for d in devices:
        peer = stats.get(d["public"], {})
        handshake = peer.get("handshake", 0)
        listed.append(
            {
                "id": d["id"],
                "name": d["name"],
                "address": f"10.66.0.{d['host']}",
                "connected": handshake > 0 and now - handshake < HANDSHAKE_FRESH_SECONDS,
                "rx": peer.get("rx", 0),
                "tx": peer.get("tx", 0),
            }
        )
    with status_lock:
        snapshot = json.loads(json.dumps(status))
    with gateway_lock:
        active, pinned, server = gateway["active"], gateway["pinned"], gateway["server"]
        exits = [
            {k: e[k] for k in ("id", "config", "name", "city", "country", "lat", "lon")}
            | {"servers": len(e["servers"])}
            for e in vpn_exits.values()
        ]
        configs = [
            {"id": c["id"], "name": c["name"], "provider": c["provider"],
             "country": c.get("country"), "locations": sum(e["config"] == c["id"] for e in exits)}
            for c in vpn_configs.values()
        ]
    probes = snapshot["probes"]
    gateways = [
        {k: g[k] for k in ("id", "name", "city", "country", "lat", "lon")}
        | {"checked": g["id"] in probes}
        | probes.get(g["id"], DOWN)
        for g in GATEWAYS
    ]
    return jsonify(
        {
            "ipv6": snapshot["ipv6"],
            "gateways": gateways,
            "exits": exits,
            "configs": configs,
            "vpn": snapshot["vpn"] | {"server": server},
            "active": active,
            "pinned": pinned,
            "devices": listed,
            "lan": str(LAN_CIDR),
        }
    )


@app.put("/api/gateway")
def choose_gateway():
    """Body {"id": X}: an exit id, a country code, or null for automatic."""
    choice = (request.get_json(silent=True) or {}).get("id")
    with gateway_lock:
        options = candidates(choice)
    if choice is not None and not options:
        abort(400, "Unknown exit or country")
    with state_lock:
        state = load_state()
        state["gateway"] = choice
        save_state(state)
    with status_lock:
        probes = dict(status["probes"])
    with gateway_lock:
        gateway["pinned"] = choice
        if options and gateway["active"] not in options:
            # Switch right away rather than at the next check.
            if options[0] in vpn_exits:
                use_vpn(random.choice(options))
            else:
                working = [i for i in options if probes.get(i, DOWN)["ok"]]
                use_gateway(min(working, key=lambda i: probes[i]["ms"]) if working else options[0])
    wake.set()
    return "", 204


@app.post("/api/vpn")
def import_vpn():
    """Body {"config": <WireGuard config text>, "name": ..., "country": ...}."""
    body = request.get_json(silent=True) or {}
    text, name, country = body.get("config"), body.get("name") or "", body.get("country")
    if not isinstance(text, str) or not isinstance(name, str):
        return jsonify({"error": "No config was sent"}), 400
    try:
        parsed = vpn.parse_config(text)
    except vpn.ConfigError as error:
        return jsonify({"error": str(error)}), 400
    provider = "mullvad" if vpn.is_mullvad(parsed, vpn.load_mullvad()) else "generic"
    name = name.strip() or ("Mullvad" if provider == "mullvad" else "VPN")
    if not VPN_NAME_RE.match(name):
        return jsonify({"error": "Use 1 to 24 letters, digits, spaces, . - or _ for the name"}), 400
    if not (isinstance(country, str) and vpn.COUNTRY_RE.match(country)):
        country = None  # found out on first connect

    with state_lock:
        state = load_state()
        configs = state.setdefault("vpn", [])
        if len(configs) >= MAX_VPN_CONFIGS:
            return jsonify({"error": "Remove a VPN before adding another"}), 409
        same_account = [c for c in configs if c["private"] == parsed["private"]]
        if any(c["provider"] == "mullvad" == provider or c["peer"] == parsed["peer"] for c in same_account):
            return jsonify({"error": "That VPN is already imported"}), 409
        taken = {c["name"] for c in configs}
        base, n = name, 2
        while name in taken:
            name, n = f"{base[:21]} {n}", n + 1
        config = {"id": uuid.uuid4().hex[:8], "name": name, "provider": provider,
                  "country": country, **parsed}
        configs.append(config)
        save_state(state)
        rebuild_exits(state)
    with gateway_lock:
        locations = sum(e["config"] == config["id"] for e in vpn_exits.values())
    return jsonify({"id": config["id"], "provider": provider, "locations": locations}), 201


@app.patch("/api/vpn/<config_id>")
def edit_vpn(config_id):
    """Body may carry "name" and, for a single-server VPN, "country"."""
    body = request.get_json(silent=True) or {}
    with state_lock:
        state = load_state()
        config = next((c for c in state.get("vpn", []) if c["id"] == config_id), None)
        if config is None:
            abort(404)
        if "name" in body:
            name = body["name"].strip() if isinstance(body["name"], str) else ""
            if not VPN_NAME_RE.match(name):
                return jsonify({"error": "Use 1 to 24 letters, digits, spaces, . - or _ for the name"}), 400
            if any(c["name"] == name and c is not config for c in state["vpn"]):
                return jsonify({"error": "Another VPN already has that name"}), 409
            config["name"] = name
        # Mullvad locations come from its server list, so only others carry a country.
        if "country" in body and config["provider"] != "mullvad":
            country = body["country"]
            if country is not None and not (isinstance(country, str) and vpn.COUNTRY_RE.match(country)):
                return jsonify({"error": "Unknown country"}), 400
            config["country"] = country
        save_state(state)
        rebuild_exits(state)
    wake.set()
    return "", 204


@app.delete("/api/vpn/<config_id>")
def remove_vpn(config_id):
    with state_lock:
        state = load_state()
        kept = [c for c in state.get("vpn", []) if c["id"] != config_id]
        if len(kept) == len(state.get("vpn", [])):
            abort(404)
        state["vpn"] = kept
        # A choice that pointed at this VPN goes back to automatic.
        if str(state.get("gateway") or "").startswith(config_id + ":"):
            state["gateway"] = None
        save_state(state)
        rebuild_exits(state)
        with gateway_lock:
            gateway["pinned"] = state.get("gateway")
            if str(gateway["active"] or "").startswith(config_id + ":"):
                leave_vpn()
    wake.set()
    return "", 204


@app.post("/api/devices")
def add_device():
    name = (request.get_json(silent=True) or {}).get("name", "")
    if not isinstance(name, str) or not NAME_RE.match(name):
        abort(400, "Use 1-12 letters, digits, - or _")
    with state_lock:
        state = load_state()
        if any(d["name"] == name for d in state["devices"]):
            abort(409, "That name is already in use")
        device = new_device(state, name)
        save_state(state)
        apply_wireguard(state)
    return jsonify({"id": device["id"]}), 201


@app.delete("/api/devices/<device_id>")
def delete_device(device_id):
    with state_lock:
        state = load_state()
        kept = [d for d in state["devices"] if d["id"] != device_id]
        if len(kept) == len(state["devices"]):
            abort(404)
        state["devices"] = kept
        save_state(state)
        apply_wireguard(state)
    return "", 204


@app.get("/devices/<device_id>/config")
def download_config(device_id):
    with state_lock:
        state = load_state()
    device = next((d for d in state["devices"] if d["id"] == device_id), None)
    if device is None:
        abort(404)
    filename = f"v6-{device['name']}.conf"
    return Response(
        client_config(state, device),
        mimetype="text/plain",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def main():
    with state_lock:
        state = load_state()
        if not state["devices"]:
            new_device(state, "my-pc")
        rebuild_exits(state)
        if candidates(state.get("gateway")):
            gateway["pinned"] = state["gateway"]
        save_state(state)
        apply_wireguard(state)
    threading.Thread(target=monitor, daemon=True).start()
    serve(app, host="0.0.0.0", port=8080, threads=4)


if __name__ == "__main__":
    main()

# tunnelServer

A WireGuard VPN server in a Docker container. Clients get
full IPv4 and IPv6 access:

- **IPv6** traffic leaves the host directly.
- **IPv4** traffic is translated to IPv6 (Tayga) and sent out through a free
  public NAT64 gateway. The server picks a working gateway automatically, or you
  can pin a location.
- Optionally, import a WireGuard config from a VPN provider (e.g. Mullvad), and
  all client traffic exits through that VPN instead.

A small password-protected web UI lets you add client devices, download their
configs, pick the exit location on a map and manage imported VPNs.

## Setup

Requirements: Docker with Compose, and an IPv6-capable host with `/dev/net/tun`.

```sh
cp .env.example .env   # then edit the values
docker compose up -d --build
```

| Variable       | Meaning                                         |
| -------------- | ----------------------------------------------- |
| `LAN_IP`       | Host LAN address the ports are bound to         |
| `LAN_CIDR`     | Your LAN subnet                                 |
| `WG_PORT`      | WireGuard UDP port exposed on the host          |
| `WEB_PORT`     | Web UI port exposed on the host                 |
| `WEB_PASSWORD` | Password for the web UI (HTTP basic auth)       |

Open `http://<LAN_IP>:<WEB_PORT>` to add a device and get its WireGuard config.

Both ports are bound to the LAN address only. To use the tunnel from outside
your network, forward `WG_PORT` (UDP) on your router.

## Data

Server and device keys are stored in `data/state.json`. This folder is
git-ignored. Back it up, and don't share it.

"""Renders a Tayga config for a NAT64 prefix. Run directly to print one."""
import sys


def render(prefix):
    return (
        "tun-device clat\n"
        "ipv4-addr 192.0.0.2\n"
        "ipv6-addr fd66:7475:6e6c:c1a7::2\n"
        f"prefix {prefix}\n"
        "map 192.0.0.1 fd66:7475:6e6c:c1a7::1\n"
        "data-dir /run/tayga\n"
    )


if __name__ == "__main__":
    sys.stdout.write(render(sys.argv[1]))

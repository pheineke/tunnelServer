FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      wireguard-tools iproute2 iptables tayga dnsmasq-base \
      python3-flask python3-waitress ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY app/ /app/
RUN chmod +x /app/start.sh

EXPOSE 51830/udp 8080/tcp
CMD ["/app/start.sh"]

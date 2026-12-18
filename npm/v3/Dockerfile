FROM debian:bookworm-slim

RUN apt-get update -qq \
    && apt-get install -y --no-install-recommends ca-certificates nftables iptables ipset \
    && apt-get clean \
    && find /var/lib/apt/lists -type f -delete

COPY .kind/bin/npm-v3-agent /usr/local/bin/npm-v3-agent

ENTRYPOINT ["/usr/local/bin/npm-v3-agent"]

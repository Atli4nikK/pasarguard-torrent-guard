FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends bash iptables && rm -rf /var/lib/apt/lists/*
WORKDIR /work
COPY node/torrent-guard.sh node/torrent-guard.sh
COPY tests/firewall_sandbox.py tests/firewall_sandbox.py
COPY tests/proxy_sandbox.py tests/proxy_sandbox.py
ENV TORRENT_GUARD_SANDBOX=1
CMD ["python", "tests/firewall_sandbox.py"]

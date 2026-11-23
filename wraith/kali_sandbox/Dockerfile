FROM kalilinux/kali-rolling

# Prevent prompts during installation
ENV DEBIAN_FRONTEND=noninteractive

# Update and install core tools
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    python3-venv \
    nmap \
    nuclei \
    sqlmap \
    hydra \
    metasploit-framework \
    curl \
    git \
    nodejs \
    npm \
    build-essential \
    chromium \
    # Phase 1.9 scanner toolkit. All five ship in Kali; the other three
    # (jwt_tool, Corsy, ghauri) are not packaged there and are cloned below.
    nikto \
    commix \
    xsstrike \
    arjun \
    dalfox \
    ffuf \
    feroxbuster \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip3 install --no-cache-dir --break-system-packages -r requirements.txt

# Phase 1.9 tools that Kali does not package. Each is cloned to /opt and its
# script or console entrypoint is referenced by the web tools server. The
# clones are depth-1 (build-time freeze), which is deterministic enough for a
# throwaway scanner image: the scanners report a missing binary as
# "inconclusive", so a changed upstream is a verdict that says "nothing", never
# a verdict that says "clean".
#
# jwt_tool: ticarpi/jwt_tool. Python 3, stdlib + termcolor, plus pycryptodomex
# for its asymmetric signing/verification modes. Without pycryptodomex the tool
# imports but refuses to run, which reads as "no verdict" instead of "clean".
# The clones get the same 3-attempt retry the recon tool images use: a single
# flaky fetch under concurrent rebuild load must not fail the whole build.
RUN for i in 1 2 3; do \
        git clone --depth 1 --branch v2.3.0 https://github.com/ticarpi/jwt_tool.git /opt/jwt_tool && break \
        || { [ "$i" -lt 3 ] && sleep 5 || exit 1; }; \
    done \
    && pip3 install --no-cache-dir --break-system-packages termcolor requests pycryptodomex

# jwt_tool 2.3.0 generates its config by writing keys that contain a colon, which
# Python 3.13+ configparser rejects. Ship a valid config instead so the first run
# never calls createConfig(); it is copied into the runtime user's home below.
COPY jwtconf.ini /opt/jwt_tool/jwtconf.ini

# Corsy: s0md3v/Corsy. Python 3 port needs requests and urllib3.
RUN for i in 1 2 3; do \
        git clone --depth 1 https://github.com/s0md3v/Corsy.git /opt/Corsy && break \
        || { [ "$i" -lt 3 ] && sleep 5 || exit 1; }; \
    done \
    && pip3 install --no-cache-dir --break-system-packages requests urllib3

# ghauri: r0oth3x49/ghauri (SQLi testing). Pip-installed from the checkout so
# the `ghauri` console entrypoint lands on PATH.
RUN for i in 1 2 3; do \
        git clone --depth 1 https://github.com/r0oth3x49/ghauri.git /opt/ghauri && break \
        || { [ "$i" -lt 3 ] && sleep 5 || exit 1; }; \
    done \
    && (test ! -f /opt/ghauri/requirements.txt \
        || pip3 install --no-cache-dir --break-system-packages -r /opt/ghauri/requirements.txt) \
    && pip3 install --no-cache-dir --break-system-packages /opt/ghauri

RUN for i in 1 2 3; do \
        rm -rf /opt/domscan \
        && git init /opt/domscan \
        && git -C /opt/domscan remote add origin https://github.com/lauritzh/domscan.git \
        && git -C /opt/domscan fetch --depth 1 origin a7f7f8edf84f5dd3cfd5d7684555b41b40252f37 \
        && git -C /opt/domscan checkout FETCH_HEAD \
        && break \
        || { [ "$i" -lt 3 ] && sleep 5 || exit 1; }; \
    done \
    && PUPPETEER_SKIP_DOWNLOAD=true npm --prefix /opt/domscan ci --legacy-peer-deps --no-audit --no-fund

RUN for i in 1 2 3; do \
        rm -rf /opt/domdig \
        && git init /opt/domdig \
        && git -C /opt/domdig remote add origin https://github.com/fcavallarin/domdig.git \
        && git -C /opt/domdig fetch --depth 1 origin 8400a72c134e644fd74f632aa5c0dac526327163 \
        && git -C /opt/domdig checkout FETCH_HEAD \
        && break \
        || { [ "$i" -lt 3 ] && sleep 5 || exit 1; }; \
    done \
    && PUPPETEER_SKIP_DOWNLOAD=true npm --prefix /opt/domdig ci --legacy-peer-deps --no-audit --no-fund \
    && python3 -c "from pathlib import Path; p=Path('/opt/domdig/domdig.js'); s=p.read_text(); old='setTimeout(function(){'; assert old in s; p.write_text(s.replace(old, 'setTimeout(() => {', 1))"

ENV PUPPETEER_EXECUTABLE_PATH=/usr/bin/chromium

# Grant nmap the file capabilities it needs for SYN (raw-socket) scans. The
# sandbox runs as the unprivileged `wraith` user, and Docker drops
# NET_RAW/NET_ADMIN from the default capability set, so a plain `cap_add` is not
# enough on its own: a non-root process only gets a capability into its
# *effective* set via file capabilities on the binary. The caps go on
# /usr/lib/nmap/nmap (the real binary), not the /usr/bin/nmap wrapper script —
# file capabilities do not carry across the wrapper's `exec`, so capping the
# script would grant them to the sh interpreter and drop them again on exec.
# This is its own layer, placed before `COPY . .`, so it reuses the cached
# heavy toolchain layers above and is not invalidated by source edits below.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libcap2-bin \
    && rm -rf /var/lib/apt/lists/* \
    && setcap cap_net_raw,cap_net_admin+ep /usr/lib/nmap/nmap

COPY . .

# Default command starts the main MCP server

  # Runs as a non-root user. This is the highest-risk container in the stack.
  RUN useradd --create-home --uid 10002 --shell /usr/sbin/nologin wraith \
      && mkdir -p /home/wraith/.jwt_tool \
      && cp /opt/jwt_tool/jwtconf.ini /home/wraith/.jwt_tool/jwtconf.ini \
      && chown -R wraith:wraith /home/wraith/.jwt_tool

  USER wraith
CMD ["python3", "-m", "mcp_servers.main"]

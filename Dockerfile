# syntax=docker/dockerfile:1
#
# Multi-stage build: `docker compose up -d --build` (or `docker build .`) produces
# the complete image from source. No prebuilt binary in the build context is needed,
# so a fresh `git clone` builds — dist/ is git-ignored and is no longer required.
#
#   frontend (web) -> Go binary with embedded UI (build) -> runtime image
#
# The Go binary is produced by build.sh with the same flags the release workflow's
# binaries job uses, so the image binary and the published release binary come from
# one source.

# ---------------------------------------------------------------- frontend ---
# Pinned to the Node 22 line the CI/release workflows use. On the build platform
# only; the frontend static export is architecture-independent.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build:static

# ------------------------------------------------------------- Go binary ---
# Pinned to the Go 1.26 line (matches go.mod and the release binaries job). The
# binary is CGO-free, so this stage runs on the build platform and cross-compiles
# to $TARGETARCH without QEMU.
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Reuse the frontend built above; build.sh skips its own frontend step.
COPY --from=web /src/web/out ./server/webui/dist
ARG BARTEX_VERSION=dev
ARG TARGETOS
ARG TARGETARCH
# Same flags as the release binaries job (BARTEX_COMPRESS=0, -trimpath,
# -X main.version), driven through build.sh so there is one build path.
RUN BARTEX_SKIP_FRONTEND=1 \
    BARTEX_SKIP_NPM_CI=1 \
    BARTEX_COMPRESS=0 \
    BARTEX_OUTPUT=/out/bartex \
    BARTEX_BUILD_VERSION="${BARTEX_VERSION}" \
    bash ./build.sh --target "${TARGETOS:-linux}/${TARGETARCH:-amd64}"

# ------------------------------------------------------- third-party tools ---
# Web-recon toolbox (drost-community take 1, #100): pinned release binaries, staged
# on the build platform and copied into /usr/local/bin of the runtime image so hunt
# workers can run them directly through their Bash tool. Versions pinned per tool;
# upgrade deliberately. Each archive is verified against the checksums file of its
# own GitHub release (exact asset name, sha256). That file comes from the same
# release channel as the archive, so it catches corrupted or swapped downloads and
# moved tags, not a compromised publisher. sqlmap has no release binaries: it is a
# shallow clone of a pinned tag, checked against the expected commit.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS tools
ARG TARGETARCH
ARG NUCLEI_VERSION=v3.11.1
ARG HTTPX_VERSION=v1.12.0
ARG SUBFINDER_VERSION=v2.17.0
ARG KATANA_VERSION=v1.8.0
ARG FFUF_VERSION=v2.3.0
ARG DALFOX_VERSION=v3.2.4
ARG SQLMAP_VERSION=1.9.9
ARG SQLMAP_COMMIT=cceda39208b5aad478de2c3f731df4239d9881f6
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git unzip \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) PD_ARCH=amd64; FFUF_ARCH=amd64; DALFOX_ARCH=x86_64 ;; \
      arm64) PD_ARCH=arm64; FFUF_ARCH=arm64; DALFOX_ARCH=aarch64 ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out; \
    fetch() { base="$1"; asset="$2"; sums="$3"; name="$4"; \
      rm -rf /tmp/t; mkdir -p /tmp/t/x; \
      curl -fsSL "$base/$asset" -o "/tmp/t/$asset"; \
      curl -fsSL "$base/$sums" -o /tmp/t/sums.txt; \
      want="$(awk -v a="$asset" '$2 == a || $2 == "*" a { print $1 }' /tmp/t/sums.txt)"; \
      if [ -z "$want" ]; then echo "no checksum entry for $asset" >&2; exit 1; fi; \
      got="$(sha256sum "/tmp/t/$asset" | cut -d' ' -f1)"; \
      if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
      case "$asset" in *.zip) unzip -q "/tmp/t/$asset" -d /tmp/t/x ;; *) tar -xzf "/tmp/t/$asset" -C /tmp/t/x ;; esac; \
      find /tmp/t/x -type f -name "$name" -exec install -m 0755 {} /out/ \; ; \
      [ -x "/out/$name" ] || { echo "$name not found in $asset" >&2; exit 1; }; \
      rm -rf /tmp/t; }; \
    gh="https://github.com"; \
    fetch "$gh/projectdiscovery/nuclei/releases/download/$NUCLEI_VERSION" \
      "nuclei_${NUCLEI_VERSION#v}_linux_${PD_ARCH}.zip" "nuclei_${NUCLEI_VERSION#v}_checksums.txt" nuclei; \
    fetch "$gh/projectdiscovery/httpx/releases/download/$HTTPX_VERSION" \
      "httpx_${HTTPX_VERSION#v}_linux_${PD_ARCH}.zip" "httpx_${HTTPX_VERSION#v}_checksums.txt" httpx; \
    fetch "$gh/projectdiscovery/subfinder/releases/download/$SUBFINDER_VERSION" \
      "subfinder_${SUBFINDER_VERSION#v}_linux_${PD_ARCH}.zip" "subfinder_${SUBFINDER_VERSION#v}_checksums.txt" subfinder; \
    fetch "$gh/projectdiscovery/katana/releases/download/$KATANA_VERSION" \
      "katana_${KATANA_VERSION#v}_linux_${PD_ARCH}.zip" "katana-${KATANA_VERSION#v}-checksums.txt" katana; \
    fetch "$gh/ffuf/ffuf/releases/download/$FFUF_VERSION" \
      "ffuf_${FFUF_VERSION#v}_linux_${FFUF_ARCH}.tar.gz" "ffuf_${FFUF_VERSION#v}_checksums.txt" ffuf; \
    fetch "$gh/hahwul/dalfox/releases/download/$DALFOX_VERSION" \
      "dalfox-${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz" "dalfox-${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz.sha256" dalfox; \
    git clone --quiet --depth 1 --branch "$SQLMAP_VERSION" https://github.com/sqlmapproject/sqlmap /opt/sqlmap; \
    commit="$(git -C /opt/sqlmap rev-parse HEAD)"; \
    if [ "$commit" != "$SQLMAP_COMMIT" ]; then echo "sqlmap commit mismatch: want $SQLMAP_COMMIT got $commit" >&2; exit 1; fi; \
    rm -rf /opt/sqlmap/.git

# ---------------------------------------------------------------- runtime ---
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# Common tools: ripgrep / curl / vim, plus a set of recon staples (add/remove as needed).
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip xz-utils \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && rm -rf /var/lib/apt/lists/*
# Node 22 from the official nodejs.org tarball, verified against its SHASUMS256.txt:
# bookworm's apt nodejs is 18, Playwright requires >=20, and 20 is end-of-life.
# 22 matches the CI and release workflows.
ARG NODE_VERSION=22.23.4
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) NODE_ARCH=x64 ;; \
      arm64) NODE_ARCH=arm64 ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    base="https://nodejs.org/dist/v${NODE_VERSION}"; \
    asset="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"; \
    curl -fsSL "$base/$asset" -o "/tmp/$asset"; \
    curl -fsSL "$base/SHASUMS256.txt" -o /tmp/SHASUMS256.txt; \
    want="$(awk -v a="$asset" '$2 == a { print $1 }' /tmp/SHASUMS256.txt)"; \
    if [ -z "$want" ]; then echo "no checksum entry for $asset" >&2; exit 1; fi; \
    got="$(sha256sum "/tmp/$asset" | cut -d' ' -f1)"; \
    if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
    tar -xJf "/tmp/$asset" -C /usr/local --strip-components=1 --no-same-owner; \
    rm -f "/tmp/$asset" /tmp/SHASUMS256.txt; \
    node --version; npm --version
# Pinned, checksum-verified recon binaries and the sqlmap checkout from the tools stage.
COPY --from=tools /out/ /usr/local/bin/
COPY --from=tools /opt/sqlmap /opt/sqlmap
RUN set -eux; \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap; \
    nuclei -version >/dev/null; httpx -version; subfinder -version; katana -version; \
    ffuf -V >/dev/null; dalfox --version >/dev/null; sqlmap --version >/dev/null

# bbot recursive recon orchestrator (#117): blacklanternsecurity/bbot, AGPL-3.0
# (same license as BARTEX; standalone CLI dependency, not linked code). Pinned
# version, own venv to isolate from the image python. Module dependencies are
# preinstalled (--install-all-deps) so scans never need pip at runtime, which
# would fail under a program's egress allowlist.
ARG BBOT_VERSION=3.0.2
# arm64: bbot's Chrome and retirejs's Node are x86-64; use native builds.
RUN set -eux; \
    python -m venv /opt/bbot; \
    /opt/bbot/bin/pip install --no-cache-dir "bbot==${BBOT_VERSION}"; \
    ln -s /opt/bbot/bin/bbot /usr/local/bin/bbot; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends chromium; \
      rm -rf /var/lib/apt/lists/*; \
      bbot_dir="$(/opt/bbot/bin/python -c 'import bbot, os; print(os.path.dirname(bbot.__file__))')"; \
      sed -i 's/linux-x64/linux-arm64/g' "$bbot_dir/modules/retirejs.py"; \
    fi; \
    bbot -y --install-all-deps; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      printf '\nmodules:\n  gowitness:\n    chrome_path: /usr/bin/chromium\n' >> /root/.config/bbot/bbot.yml; \
    fi; \
    bbot --version >/dev/null; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs >/dev/null 2>&1 || true; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs --no-color >/tmp/bbot-dry.log 2>&1 || true; \
    ! grep -qE "Installing|ERRR|CRITICAL" /tmp/bbot-dry.log || { cat /tmp/bbot-dry.log; exit 1; }


# Pacu AWS assessment framework — Barrier Networks fork (barrier-networks/pacu),
# AGPL-compatible BSD-3. Own venv to isolate from the image python; pinned to a
# commit so a moved tag/branch cannot change what ships. Used by the cloud-recon
# skill for credentialed AWS enumeration (its *__enum* and iam__privesc_scan
# --scan-only modules); exploitation/persistence/exfil modules run only under an
# engagement that explicitly authorises them and the platform approval gate.
ARG PACU_COMMIT=a8ad42d46853356c8f00cf670cbb705454c9c817
RUN set -eux; \
    python -m venv /opt/pacu; \
    /opt/pacu/bin/pip install --no-cache-dir "git+https://github.com/barrier-networks/pacu.git@${PACU_COMMIT}"; \
    ln -s /opt/pacu/bin/pacu /usr/local/bin/pacu; \
    pacu --version >/dev/null


# Cloud posture and exposure tools for the cloud-recon skill and the server-side
# cloud runs (server/pacu_run.go, server/azure_run.go). Each is pinned.
#   prowler     posture checks for AWS and Azure (Apache-2.0), own venv
#   aws         AWS CLI v1, for agents' read-only posture review, own venv
#   cloud_enum  anonymous multi-cloud resource-name enumeration, pinned to a commit
#   azurehound  Entra ID and Azure role-assignment collector (GPL-3.0), release
#               binary verified against the checksum published with the release
ARG PROWLER_VERSION=5.53.0
ARG AWSCLI_VERSION=1.46.3
ARG CLOUD_ENUM_COMMIT=21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19
ARG AZUREHOUND_VERSION=v3.1.3
ARG AZUREHOUND_SHA256_AMD64=b814116a9850658ef36be54c3f8e2d1560a0560ca377052206defac064e5a68d
ARG AZUREHOUND_SHA256_ARM64=e41b5fe366fc47e4e9fb3d0454177843f6d92fcea56b400af0a256e9bcc55afa
RUN set -eux; \
    python -m venv /opt/prowler; \
    /opt/prowler/bin/pip install --no-cache-dir "prowler==${PROWLER_VERSION}"; \
    ln -s /opt/prowler/bin/prowler /usr/local/bin/prowler; \
    prowler --version >/dev/null; \
    python -m venv /opt/awscli; \
    /opt/awscli/bin/pip install --no-cache-dir "awscli==${AWSCLI_VERSION}"; \
    ln -s /opt/awscli/bin/aws /usr/local/bin/aws; \
    aws --version >/dev/null; \
    python -m venv /opt/cloud_enum; \
    /opt/cloud_enum/bin/pip install --no-cache-dir "git+https://github.com/initstring/cloud_enum.git@${CLOUD_ENUM_COMMIT}"; \
    ln -s /opt/cloud_enum/bin/cloud_enum /usr/local/bin/cloud_enum; \
    cloud_enum --help >/dev/null; \
    arch="${TARGETARCH:-amd64}"; \
    if [ "$arch" = "arm64" ]; then sum="${AZUREHOUND_SHA256_ARM64}"; else sum="${AZUREHOUND_SHA256_AMD64}"; fi; \
    curl -fsSL -o /tmp/azurehound.zip "https://github.com/SpecterOps/AzureHound/releases/download/${AZUREHOUND_VERSION}/AzureHound_${AZUREHOUND_VERSION}_linux_${arch}.zip"; \
    echo "${sum}  /tmp/azurehound.zip" | sha256sum -c -; \
    python -c "import zipfile; z = zipfile.ZipFile('/tmp/azurehound.zip'); open('/usr/local/bin/azurehound', 'wb').write(z.read(next(n for n in z.namelist() if n.split('/')[-1] == 'azurehound')))"; \
    chmod 0755 /usr/local/bin/azurehound; \
    rm /tmp/azurehound.zip; \
    azurehound --version >/dev/null

# CloudFox (MIT): read-only AWS situational awareness for the Cloud Assessment
# run: reachable endpoints, role trusts, secrets left in configuration. Release
# binary, verified by checksum.
ARG CLOUDFOX_VERSION=v2.0.5
ARG CLOUDFOX_SHA256_AMD64=3cdc5a1a94ff14eb8df04d3dc8f9eca7db232a1315ceb8a7de26e4cb13e32fd5
ARG CLOUDFOX_SHA256_ARM64=fcebd90329a8bb2f61c00cfb131572a44483251da532f1363a0ceb56541cd4ca
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    if [ "$arch" = "arm64" ]; then sum="${CLOUDFOX_SHA256_ARM64}"; else sum="${CLOUDFOX_SHA256_AMD64}"; fi; \
    curl -fsSL -o /tmp/cloudfox.zip "https://github.com/BishopFox/cloudfox/releases/download/${CLOUDFOX_VERSION}/cloudfox-linux-${arch}.zip"; \
    echo "${sum}  /tmp/cloudfox.zip" | sha256sum -c -; \
    python -c "import zipfile; z = zipfile.ZipFile('/tmp/cloudfox.zip'); open('/usr/local/bin/cloudfox', 'wb').write(z.read(next(n for n in z.namelist() if n.split('/')[-1] == 'cloudfox')))"; \
    chmod 0755 /usr/local/bin/cloudfox; \
    rm /tmp/cloudfox.zip; \
    cloudfox --version >/dev/null

# Carlito has Calibri's metrics: the client report's PDF is set in it, per the
# Barrier brand guidelines, since Calibri itself cannot be shipped.
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-crosextra-carlito \
    && rm -rf /var/lib/apt/lists/*


# Preinstall Playwright MCP and CLI (globally) so no npx network download is needed at runtime.
# @playwright/mcp: browser MCP runs directly via `npx @playwright/mcp` (installed globally, no -y/@latest needed).
# @playwright/cli: provides playwright-cli, verified with --help right after install.
# Then install playwright (browser management) and preinstall chromium plus its system
# dependencies via --with-deps, so MCP/CLI work on first start inside the container
# without downloading browsers over the network. All three are pinned; upgrade deliberately.
ARG PLAYWRIGHT_MCP_VERSION=0.0.83
ARG PLAYWRIGHT_CLI_VERSION=0.1.22
ARG PLAYWRIGHT_VERSION=1.64.1
RUN npm install -g "@playwright/mcp@${PLAYWRIGHT_MCP_VERSION}" "@playwright/cli@${PLAYWRIGHT_CLI_VERSION}" "playwright@${PLAYWRIGHT_VERSION}" \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

# OpenAI Codex CLI: the default external-harness backend, driven in whole-task
# mode through the governed BARTEX Tools MCP server. Authenticated from the UI
# (System → Harness) via device-code or an API key; credentials live in
# CODEX_HOME, which is a persisted volume so a rebuild keeps the login.
ARG CODEX_VERSION=0.170.0
RUN npm install -g "@openai/codex@${CODEX_VERSION}" && codex --version
ENV CODEX_HOME=/app/codex-home
# BARTEX runs inside this container, which is the harness's isolation boundary
# (the design doc's "run with the CLI's own sandbox off inside a container"
# path): the launcher may spawn the CLI without a per-process OS sandbox here,
# with egress still forced through the recording proxy. On a bare host this stays
# unset and the launcher requires a real sandbox (macOS Seatbelt).
ENV BARTEX_HARNESS_ALLOW_UNSANDBOXED=1
RUN mkdir -p /app/codex-home

WORKDIR /app
# Binary compiled from source in the build stage above.
COPY --from=build /out/bartex /app/bartex
# Daemon startup script: relaunches the process after a crash and forwards SIGTERM
# to bartex — docker stop only signals PID 1; without forwarding, bartex never receives it,
# cannot shut down gracefully, and is hard-killed by SIGKILL after 10 seconds.
COPY start.sh /app/start.sh
RUN chmod +x /app/bartex /app/start.sh && mkdir -p /app/keys
COPY skills/ /app/skills/
# persistence points: data/ (traffic index, task files, transcripts), keys/ (jwt.key, secret.key, via BARTEX_JWT_KEY_DIR),
# and codex-home/ (Codex CLI auth.json, so a rebuild keeps the harness login).
VOLUME ["/app/data", "/app/keys", "/app/codex-home"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]

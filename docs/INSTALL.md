# Installing and Configuring Wazuh MCP Server on Linux

This guide explains how to install **INFOKOM-KI Wazuh MCP Server** on Ubuntu/Debian, configure `config.env`, run it with `systemd`, and test connectivity. Because the `main` branch can change, review the scripts again before running them on a production server.

- Repository: <https://github.com/INFOKOM-KI/Wazuh-MCP-Server>
- Installer: <https://github.com/INFOKOM-KI/Wazuh-MCP-Server/blob/main/setup.sh>
- README/configuration overview: <https://github.com/INFOKOM-KI/Wazuh-MCP-Server/blob/main/README.md>
- Entry point: <https://github.com/INFOKOM-KI/Wazuh-MCP-Server/blob/main/main.py>
- Python dependencies: <https://github.com/INFOKOM-KI/Wazuh-MCP-Server/blob/main/requirements.txt>

> **Important:** `WAZUH_INDEXER_URL` and `WAZUH_INDEXER_PASSWORD` must be set for the Indexer configuration to be valid. The Wazuh Manager API is optional. `setup.sh` creates `config.env` with many examples commented out; lines beginning with `#` are inactive. Enable only the options you need, and retain the default security settings wherever possible.

## 1. Choose the architecture and transport mode

| Mode | When to choose it | Recommendation |
|---|---|---|
| `stdio` | The MCP client runs locally or connects to the server over SSH and uses stdin/stdout | Simplest option; no need to expose an MCP HTTP port. Suitable for Claude Desktop over SSH. |
| `streamable_http` | The server runs as a persistent service and clients connect through an HTTP endpoint | Use `systemd`, an API key, a restricted firewall, and TLS through a reverse proxy/VPN for network access. |

The repository default is `stdio` (`MCP_TRANSPORT`); a production deployment runs `streamable_http` behind `systemd`, bound to loopback. The examples below use **Streamable HTTP bound only to `127.0.0.1:8000`**, with the service running as a non-root system user. A reverse proxy or VPN can be used when the client runs on another machine. If you only need SSH/stdio, see Section 12.

Two operations need HTTP whatever else a stdio deployment can do: rebuilding the case index (`blueteam_rag_ingest(source="cases")`) and recording an investigation verdict. Both need an authenticated caller holding `wazuh:write`, and a stdio identity is read-only no matter how `BLUETEAM_STDIO_PRINCIPAL` is set. Retrieval, reporting and the other ingest sources work in either mode.

### 1.1 MCP protocol and VirusTotal sharing

The server pins `mcp>=1.28.1,<1.29.0` and uses its bundled FastMCP. Any protocol
revision the SDK negotiates works, because no tool calls MCP elicitation. A
client's approval-dialog support therefore does not change tool behavior.

- VirusTotal sharing is authorized once through
  `BLUETEAM_VIRUSTOTAL_IOC_SHARING` (default `false`). When unset, every lookup returns
  `consent_required` before cache, quota, and transport.
- The per-indicator dialog was removed because an MCP host serves one
  elicitation at a time: two concurrent lookups raced for it and the second
  failed with `elicitation_error`. `tests/test_virustotal_sharing_policy.py`
  fails the build if `elicit` or `elicit_form` reappears under `mcp_server/`.
- Only public indicators are sent. RFC 1918, loopback, link-local, CGNAT, ULA,
  reserved, and unspecified addresses return `bad_request` before cache and quota.
- `BLUETEAM_EXTERNAL_ENRICHMENT=false` (default) stops every provider client before
  a DNS lookup: standalone tools, aggregate, curated report, and the provider
  helpers, including GreyNoise Community and NetAPI, which need no key. An API key alone
  never authorizes transmission.
- Only indicators with Wazuh provenance are sent: `engine_a`, `verdict`,
  `webshell_check`, or `wazuh_alerts`, together with the evidence keys those
  procedures record. For an IP the aggregate and standalone tools
  read the alert semantics: source direction, level 7 or higher, no noise group,
  and level 10, a MITRE technique, or an attack group. A domain needs an analyst
  verdict or a trusted tool finding; a file hash has no verified attacker-side
  alert field. Missing evidence returns `not_attacker_ioc`; an unreachable Indexer
  returns `provenance_unchecked`. Keep `BLUETEAM_ATTACKER_REGISTRY` set so the
  evidence survives a restart.
- `stdio` and stateful `streamable_http` are supported. Do not set
  `stateless_http=true` unless the client also holds no session state.

## 2. Prerequisites

Prepare the following:

- Ubuntu/Debian with Python **3.11 or newer**.
- `sudo` privileges and internet access to retrieve the repository/packages during installation.
- `rsync` for the source mirror. `setup.sh` installs it when missing and stops with an error when it is still absent.
- Connectivity from the MCP Server to the Wazuh Indexer (usually TCP port `9200`).
- Indexer account credentials that comply with your organization's policies. If available, create a service account with the minimum permissions needed to read the required indices/alerts.
- Wazuh Manager API (usually TCP port `55000`) for features that manage or read Manager data, agents, rules, and configuration.
- Disk space for the virtual environment, logs, SQLite/JSONL state, and caches. Unless disabled, the default installation downloads a reranker model of approximately 1 GB.

Check the OS and Python version:

```bash
cat /etc/os-release
python3 --version
```

If Python is older than 3.11, do not continue with that interpreter. The easiest option is to use an Ubuntu/Debian release that provides Python 3.11+ from a supported OS repository. Avoid forcibly replacing the system's `/usr/bin/python3`.

## 3. Install system packages and clone the repository

```bash
sudo apt-get update
sudo apt-get install -y git curl ca-certificates python3 python3-pip python3-venv

git clone https://github.com/INFOKOM-KI/Wazuh-MCP-Server.git
cd Wazuh-MCP-Server

git status --short
git rev-parse --short HEAD
```

Record the installed commit to make auditing and rollback easier. Before running the installer, review `setup.sh`, especially on a production server. The installer requires `python3`, `python3-pip`, `python3-venv` and `rsync`, and stops when those fail to install; a failed `apt-get update` also stops it rather than falling back to stale package indexes. It also attempts to install `tcpdump`, `fail2ban`, `rkhunter`, `chkrootkit`, `lynis`, `net-tools`, `iproute2`, `procps`, and `openssh-server` one package at a time, so one unavailable package does not block the rest, and reports the ones that failed: tools that depend on a missing package report `unavailable`. It also attempts to enable the SSH service and grant packet-capture capabilities to `tcpdump`. Check whether these actions comply with your host-hardening policies.

## 4. Create a service account before installation

`setup.sh` does not automatically create a service account. For `systemd` mode, create a dedicated account without interactive login:

```bash
getent passwd blueteam-mcp >/dev/null || \
  sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin blueteam-mcp

id blueteam-mcp
```

Do not run the server as `root` unless necessary. This account will be used by the `systemd` unit, while the source code and virtual environment remain managed by `root`.

Create locations for state/logs/exports used by the example configuration:

```bash
sudo install -d -o blueteam-mcp -g blueteam-mcp -m 0750 /var/log/blue-team-mcp
sudo install -d -o blueteam-mcp -g blueteam-mcp -m 0750 /var/log/blue-team-mcp/exports
```

If the `blueteam-mcp` account already exists, do not create a duplicate account. Also check whether state directories from an existing installation contain data that must be preserved.

## 5. Run `setup.sh`

### 5.1 Standard installation

Run the script from the repository root containing `setup.sh`, `main.py`, `requirements.txt`, and the `mcp_server/` directory:

```bash
sudo bash setup.sh
```

The script generally does the following:

1. Installs the OS packages listed in Section 3.
2. Copies `main.py`, `mcp_server/`, and `requirements.txt` to `/opt/blue-team-mcp`.
3. Creates a virtual environment at `/opt/blue-team-mcp/venv` and installs Python dependencies.
4. Attempts to run `pip-audit` if it can be installed.
5. Sets up the reranker model unless disabled.
6. Creates `/opt/blue-team-mcp/config.env` if the file does not already exist.
7. Synchronizes the model variables to `config.env` and `/opt/blue-team-mcp/.env`.
8. Creates the `/usr/local/bin/mcp-server-blueteam` wrapper and a legacy compatibility wrapper.
9. Attempts to enable SSH and grant capabilities to `tcpdump`.

**The installer does not overwrite an existing `config.env`.** During updates, review the script output to see which files were preserved, and review new configuration options that may have been added in the source-code version.

### 5.2 Choose whether to download the reranker model

Reranking is enabled by default, and the installer attempts to download `BAAI/bge-reranker-base` (approximately 1 GB) to the local cache. The model is intended to run offline afterward. If the host has limited bandwidth/disk space or you want to start with lexical search only, run the installation below instead of the standard installation command:

```bash
sudo env BLUETEAM_RERANK_ENABLED=false bash setup.sh
```

With this option, the server does not bootstrap the default model, and search can still use lexical/BM25 ranking along the supported path. Do not set `BLUETEAM_RERANK_ENABLED=true` again until a compatible model is available and has passed validation. The model name must be supported by the `fastembed` cross-encoder registry or registered as a custom model according to the project implementation.

### 5.3 Installation features are opt-in

Do not enable optional packages or models unless needed. Select them when running the installer, for example:

```bash
# Example: convert Office documents/digital PDFs to Markdown, without downloading an OCR model
sudo env BLUETEAM_INSTALL_MARKITDOWN=1 bash setup.sh

# Example: Sigma conversion support with pySigma/OpenSearch backend
sudo env BLUETEAM_INSTALL_SIGMA=1 bash setup.sh

# Example: alert clustering using HDBSCAN/scikit-learn
sudo env BLUETEAM_INSTALL_CLUSTER=1 bash setup.sh

# Example: HMM forecast (additional dependencies)
sudo env BLUETEAM_INSTALL_FORECAST=1 bash setup.sh
```

Optional flags available in `setup.sh` include:

| Flag | Effect | Notes |
|---|---|---|
| `BLUETEAM_INSTALL_MARKITDOWN=1` | Installs conversion of local documents/datasets to Markdown | Does not require an OCR model; scanned/image-only files still require an OCR path. |
| `BLUETEAM_INSTALL_MARKER=1` | Installs Marker for PDF/document conversion | Heavy. Installs pinned CPU PyTorch/torchvision versions. OCR for scanned pages requires the `llama-server` binary from llama.cpp and an additional OCR model. |
| `BLUETEAM_PREWARM_MARKER=1` | Requests Marker model prewarming through the installer path | Enable only after approving the large Surya model download and its disk/bandwidth requirements. |
| `BLUETEAM_INSTALL_SIGMA=1` | Installs pySigma and the OpenSearch backend | Required for Sigma conversion functions; basic authoring/validation may be available without the conversion backend. |
| `BLUETEAM_INSTALL_CLUSTER=1` | Installs dependencies for clustering/HDBSCAN | After installation, clustering must still be enabled with `BLUETEAM_CLUSTER_ENABLED=true`. |
| `BLUETEAM_INSTALL_FORECAST=1` | Installs additional HMM/forecast dependencies | Forecasting remains disabled until `BLUETEAM_FORECAST_ENABLED=true`. |
| `BLUETEAM_INSTALL_LAYA=1` | Installs the Laya backend stack | Requires an already-provided/pinned model; it does not automatically download model weights when the tool is called. |
| `BLUETEAM_INSTALL_SETFIT=1` | Installs SetFit and CPU PyTorch | Requires validated model artifacts and the correct path/hash. |

If several features are required for the initial installation, combine their flags in one `sudo env ... bash setup.sh` invocation. If `config.env` does not yet exist, pass installation flags through the environment as shown above; the installer cannot read them from a file that has not been created yet.

## 6. `config.env` configuration: location, format, and permissions

The main runtime configuration file is:

```text
/opt/blue-team-mcp/config.env
```

Open it with an editor:

```bash
sudo nano /opt/blue-team-mcp/config.env
```

### 6.1 Correct format

`config.env` is sourced first by the shell wrapper; `.env` is sourced after
it and takes precedence. Both are sourced as shell, and the installer's
template writes every setting as `export NAME="value"`. Keep the `export`:
the wrapper re-exports a fixed list of keys, so a setting written without it
reaches the server only when that key is on the list.

```bash
export VARIABLE_NAME="value"
```

Commented lines are inactive. To change an existing example, remove the leading `#` and replace the value. Empty variable values do not automatically make an integration functional.

Practical rules:

- Use `https://` URLs for services that support TLS.
- There is no need to add a trailing `/` to the MISP URL; Wazuh URLs that end in a slash are normalized for some configurations.
- Boolean values are read as `true`/`false` (many configurations also accept `1`/`yes`); use `true` or `false` consistently.
- Separate multiple category names, tools, domains, IPs, or Origins with commas where specified in the variable comments. Do not guess delimiters. Check the relevant reference below.
- Avoid unescaped quote characters in passwords. Test that the file can be *sourced* before restarting the service.
- Never commit `config.env`, share it in a public issue, or include secrets in logs/screenshots.

Each `setup.sh` run merges the current template into `config.env`. New parameters are
appended as commented examples, existing values are preserved, active `config.env`
values are mirrored into `.env`, and `.env`-only keys known to the template are added
to `config.env`. Backups are written as `config.env.bak` and `.env.bak`. A conflicting
`.env` value is replaced by the `config.env` value and reported. Parameters no
longer in the template are left untouched; remove them manually if the service
rejects them. Review the merge output after an upgrade before restarting the service.

Validate the shell syntax without displaying secrets:

```bash
sudo bash -n /opt/blue-team-mcp/config.env
```

This command checks shell syntax; it does not validate whether credentials or configuration values are correct.

### 6.2 File permissions (must be tightened)

`setup.sh` creates the initial file with permissions that are not sufficiently restrictive for a file that will contain secrets. After adding credentials, set the ownership and mode correctly:

```bash
sudo chown root:blueteam-mcp /opt/blue-team-mcp/config.env
sudo chmod 640 /opt/blue-team-mcp/config.env
sudo chown root:root /opt/blue-team-mcp
sudo chmod 755 /opt/blue-team-mcp
```

Mode `640` means only `root` and members of the `blueteam-mcp` group can read the configuration. The `systemd` account must belong to that group (the user/group settings in the unit in Section 9 ensure the effective group is used). Do not use `chmod 644` for a file containing passwords/API keys. Since the directory and virtual environment are managed by root, the service user must not be able to modify the source code.

## 7. Minimum required configuration

### 7.1 Wazuh Indexer (required)

The Indexer/OpenSearch is the primary source of alert/event data. For a normal installation, set at least the following variables:

```bash
export WAZUH_INDEXER_URL="https://wazuh-indexer.example.internal:9200"
export WAZUH_INDEXER_USER="<indexer_readonly_user>"
export WAZUH_INDEXER_PASSWORD="<indexer_password>"
export WAZUH_INDEXER_VERIFY_SSL="true"
export WAZUH_INDEXER_MAX_SIZE="10000"
```

Replace the host, username, and password. `WAZUH_INDEXER_MAX_SIZE` sets the page size limit for search results; a large value can increase memory usage and response size.

| Variable | Required? | Meaning |
|---|---|---|
| `WAZUH_INDEXER_URL` | **Yes** | Base Indexer URL, usually `https://HOST:9200`. |
| `WAZUH_INDEXER_USER` | Required for authentication | The setup default is `admin`; when available, use a dedicated account with minimum required permissions. |
| `WAZUH_INDEXER_PASSWORD` | **Yes** | Indexer account password. Startup validation fails if it is empty. |
| `WAZUH_INDEXER_VERIFY_SSL` | Strongly recommended: `true` | Validates the Indexer server certificate. |
| `WAZUH_INDEXER_MAX_SIZE` | Optional | Maximum number of documents per search page; default is `10000`. |
| `BLUETEAM_INDEXER_CACHE_TTL` | Optional | Indexer aggregation cache/deduplication interval in seconds; default is `30`; `0` disables the cache. |

### 7.2 Wazuh Manager API

The Manager API is used by tools that interact with Manager endpoints, such as agent data, rules, and configuration. Set these variables only if the address and credentials are available:

```bash
export WAZUH_API_URL="https://wazuh-manager.example.internal:55000"
export WAZUH_API_USER="wazuh-wui"
export WAZUH_API_PASSWORD="<manager_api_password>"
export WAZUH_API_VERIFY_SSL="true"
```

| Variable | Meaning |
|---|---|
| `WAZUH_API_URL` | Manager API URL. If empty, the Manager API is not configured. |
| `WAZUH_API_USER` | Default is `wazuh-wui`; use an appropriate account and do not assume the default user fits every installation. |
| `WAZUH_API_PASSWORD` | Required if `WAZUH_API_URL` is set. |
| `WAZUH_API_VERIFY_SSL` | Default is `true`; disable it only for lab testing that genuinely uses a self-signed certificate, not as a permanent solution. |

Do not confuse the Indexer password with the Manager API password; they belong to separate services and authentication systems.

### 7.3 TLS/CA

Keep `WAZUH_INDEXER_VERIFY_SSL=true` and `WAZUH_API_VERIFY_SSL=true`. If the certificate is signed by an internal CA, install the correct root/intermediate certificate in the OS trust store and run `sudo update-ca-certificates` (on distributions that use this command). Disabling TLS verification can make the connection vulnerable to man-in-the-middle attacks.

Test DNS/routing/port connectivity without exposing secrets:

```bash
getent hosts wazuh-indexer.example.internal
curl -I --max-time 5 https://wazuh-indexer.example.internal:9200/
```

A `401` response from the endpoint can mean the server is reachable but authentication has not been provided. This is different from a DNS or TLS failure. Do not send credentials to an untrusted URL.

## 8. Runtime security configuration and MCP HTTP

### 8.1 Production baseline

Use the following baseline in `config.env`, adjusting `MCP_API_KEY` if using HTTP:

```bash
# Local HTTP mode; the systemd service in Section 9 also sets the CLI transport/host/port
export MCP_TRANSPORT="streamable_http"
export MCP_HOST="127.0.0.1"
export MCP_PORT="8000"

# Set this to a generated token; do not use this placeholder literally
export MCP_API_KEY="btm_REPLACE_WITH_A_REAL_TOKEN"
export MCP_API_KEY_SCOPES="wazuh:read"

# Reduce the risk from tools that can change state or the host during initial deployment
export WAZUH_READ_ONLY="true"
export WAZUH_DISABLED_CATEGORIES=""
export WAZUH_DISABLED_TOOLS=""

# Inbound HTTP hardening (optional)
export BLUETEAM_HTTP_RATE_LIMIT="60"
export BLUETEAM_ALLOWED_ORIGINS=""

# Logging
export LOG_LEVEL="INFO"
export BLUE_TEAM_MCP_SERVER_NAME="blue_team_mcp"
```

Generate a random token:

```bash
python3 -c 'import secrets; print("btm_" + secrets.token_urlsafe(32))'
```

Copy the result into `MCP_API_KEY` in the configuration file. Do not store the token only in shell history or put it in a URL query string.

| Variable | Value/meaning |
|---|---|
| `MCP_TRANSPORT` | `stdio` or `streamable_http`; default is `stdio`. |
| `MCP_HOST` | Default is `127.0.0.1`. Binding to a non-loopback address requires `MCP_API_KEY`; the program refuses to start if the key is missing. |
| `MCP_PORT` | Default is `8000`; choose an available port. |
| `MCP_API_KEY` | Pre-shared key for authenticating HTTP clients. When set, authentication applies to all HTTP requests, including loopback requests. |
| `MCP_API_KEY_SCOPES` | Default is `wazuh:read`. An example write-capable scope is `wazuh:read wazuh:write`; use it only if necessary and approved. External AbuseIPDB reporting needs the separate `threatintel:report` scope; `wazuh:write` does not grant it. |
| `BLUETEAM_HTTP_RATE_LIMIT` | HTTP request limit per minute per client IP; example: `60`. `0` disables this limit. |
| `BLUETEAM_ALLOWED_ORIGINS` | Exact allowed Origin values, separated by commas. Loopback is always allowed. Set this only to Origins actually used by browser clients; it is not the MCP endpoint URL. |
| `WAZUH_READ_ONLY` | Reduces the set of registered tools, including host-forensics/Fail2ban/AbuseIPDB categories in the current implementation. Set it explicitly: the installer wrapper currently falls back to `false` if the variable is unset. This is not a substitute for the HTTP `wazuh:read` scope or least-privilege permissions on the Wazuh account. |
| `WAZUH_DISABLED_CATEGORIES` | Tool categories to disable, separated by commas. Use category names recognized by the repository version. |
| `WAZUH_DISABLED_TOOLS` | Specific tool names that must not be registered, separated by commas. For example, `blueteam_abuseipdb_report` removes the reporting tool while leaving the read-only check tool available. |
| `LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING`, or `ERROR`; use `INFO` normally and `DEBUG` only during investigations. |
| `BLUE_TEAM_MCP_SERVER_NAME` | Name displayed by the MCP server; use lowercase to avoid casing differences. Default is `blue_team_mcp`. |

> Do not bind the server to `0.0.0.0` merely to make it accessible to remote clients. A safer option is to keep loopback binding and provide HTTPS through a reverse proxy or VPN. If direct binding is necessary, use a specific private IP, require an API key, restrict the firewall to client IPs, and do not expose the port to the internet.

### 8.2 Read-only mode and tool permissions

For an initial SOC deployment, explicitly set:

```bash
export WAZUH_READ_ONLY="true"
export MCP_API_KEY_SCOPES="wazuh:read"
```

The number of active tools varies with the repository version and gating. The tool count does not prove that the Indexer/Manager API integration is working. Over HTTP, the `wazuh:read` scope is a per-request access control that is separate from tool registration. Do not assume HTTP scopes apply to stdio. If a workflow genuinely requires write operations, first evaluate the specific tool, Wazuh account permissions, audit trail, operator approval, and potential impact. Do not enable all permissions merely to eliminate an error.

### 8.3 Input limits, responses, timeouts, and filesystem access

```bash
export BLUETEAM_CHARACTER_LIMIT="100000"
export BLUETEAM_MAX_INPUT_FILE_MB="1024"
export HTTP_TIMEOUT="30"
export BLUETEAM_RATE_LIMIT="0"
export BLUETEAM_ALLOWED_PATHS="/var:/etc:/home:/opt:/usr"
export BLUETEAM_CAPTURE_DIR="/tmp"
```

- `BLUETEAM_CHARACTER_LIMIT`: maximum number of characters in a tool response before truncation; this is not the input-file size limit.
- `BLUETEAM_MAX_INPUT_FILE_MB`: maximum document file size processed; the default `1024` means 1 GB. Increase it only after evaluating the need and host memory.
- `HTTP_TIMEOUT`: general timeout per upstream request in seconds; default is `30`. Some providers may use longer provider-specific timeouts.
- `BLUETEAM_RATE_LIMIT`: global per-minute limit for certain destructive tools (for example, Fail2ban unban and `tcpdump` capture); default `0` means this additional limit is disabled. It is different from `BLUETEAM_HTTP_RATE_LIMIT`, which limits HTTP requests per client IP.
- `BLUETEAM_ALLOWED_PATHS`: allowed path prefixes, separated by colons (`:`), not commas.
- `BLUETEAM_CAPTURE_DIR`: capture output directory; default is `/tmp`. Restrict access to capture results because they may contain sensitive data.

### 8.4 PII redaction and forensic features

Keep the following redaction and forensic gates for the baseline:

```bash
export BLUETEAM_REDACT_PII="true"
export BLUETEAM_REDACT_EMAILS="true"
export BLUETEAM_REDACT_DOMAINS="true"
export BLUETEAM_REDACT_LOCATIONS="true"
export BLUETEAM_REDACTION_POLICY="protect_victim"
export BLUETEAM_REDACT_SALT="REPLACE_WITH_A_RANDOM_VALUE_PER_DEPLOYMENT"

# Adjust to your organization's domains; do not retain example/project domains if irrelevant
export BLUETEAM_OWNED_DOMAINS="example.go.id"
export ALLOWED_INTERNAL_DOMAINS=""
export BLUETEAM_ALLOW_FORENSIC_BYPASS="false"
export BLUETEAM_ALLOW_IDENTITY_REVEAL="false"
export BLUETEAM_ALLOW_RUNTIME_DOMAINS="false"
export BLUETEAM_ALLOW_UNTRUNCATED="false"
```

| Variable | Description |
|---|---|
| `BLUETEAM_REDACT_PII` | Enables the redaction pipeline. Keep it `true` unless a change has been approved and tested. |
| `BLUETEAM_REDACT_EMAILS`, `BLUETEAM_REDACT_DOMAINS`, `BLUETEAM_REDACT_LOCATIONS` | Redaction controls for the associated data types. Default is `true`. |
| `BLUETEAM_REDACTION_POLICY` | The installer wrapper defaults this to `protect_victim` (the code default is `full`). `protect_victim` masks victim-owned indicators while preserving attacker IOCs, and the server falls back to `full` if `BLUETEAM_OWNED_DOMAINS` is empty. `full` is more conservative; `raw` is only for forensic scenarios that pass the `BLUETEAM_ALLOW_FORENSIC_BYPASS=true` and `BLUETEAM_FORENSIC_TOKEN` gates. Do not use `raw` for normal operations. |
| `BLUETEAM_OWNED_DOMAINS` | Organization-owned domains, used in redaction/forensic/STIX context. The script's default is tailored to the original project deployment and must be reviewed/replaced. Separate domains with commas. |
| `ALLOWED_INTERNAL_DOMAINS` | Allowlist of internal domains permitted by webshell checks to access non-public addresses. Empty is safer by default; add only domains you own or are authorized to test. |
| `BLUETEAM_REDACT_SALT` | Deployment-specific salt used to hash certain email/path fields. Replace the example with a unique random value; do not reuse the placeholder. |
| `BLUETEAM_ALLOW_FORENSIC_BYPASS` | Allows raw/unmasked forensic bypass in certain paths. Keep `false` unless a specific procedure and approval exist. |
| `BLUETEAM_FORENSIC_TOKEN` | Additional secret for forensic/identity-reveal features; protect it as a credential. Never use an example value. |
| `BLUETEAM_ALLOW_IDENTITY_REVEAL` | Allows identity fields to be revealed when requested by a relevant tool; default is `false`. |
| `BLUETEAM_ALLOW_RUNTIME_DOMAINS` | Allows runtime changes to owned domains; default is `false`. |
| `BLUETEAM_ALLOW_UNTRUNCATED` | Allows untruncated forensic mode for supported workflows; default is `false`. |

Do not enable identity bypass, raw export, or untruncated responses on a shared server for convenience. Review operator access, storage, retention, and auditing before changing these gates.

## 9. Run as a `systemd` service

The following example uses HTTP bound to loopback. Make sure `MCP_API_KEY` is set in `config.env`, then prepare the state directories and permissions:

```bash
sudo install -d -o blueteam-mcp -g blueteam-mcp -m 0750 /var/log/blue-team-mcp /var/log/blue-team-mcp/exports
sudo chown root:blueteam-mcp /opt/blue-team-mcp/config.env
sudo chmod 640 /opt/blue-team-mcp/config.env
```

Create the unit file:

```bash
sudo nano /etc/systemd/system/blue-team-mcp.service
```

Add the following:

```ini
[Unit]
Description=Blue Team Wazuh MCP Server
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=blueteam-mcp
Group=blueteam-mcp
WorkingDirectory=/opt/blue-team-mcp
ExecStart=/usr/local/bin/mcp-server-blueteam --transport streamable_http --host 127.0.0.1 --port 8000
Restart=on-failure
RestartSec=5
UMask=0077
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/log/blue-team-mcp
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

`ExecStart` passes the transport, host, and port arguments to `main.py` through the wrapper. Wazuh variables, the API key, redaction options, and other settings are read from `config.env` by the wrapper. If you enable a database or state stored outside `/var/log/blue-team-mcp`, create the directory with minimum necessary permissions and add that path to `ReadWritePaths`. Do not grant runtime write access to the application code or virtual environment.

Enable the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now blue-team-mcp
sudo systemctl status blue-team-mcp --no-pager
```

View the logs:

```bash
sudo journalctl -u blue-team-mcp -n 100 --no-pager
sudo journalctl -u blue-team-mcp -f
```

Make sure the listener is bound only to loopback:

```bash
sudo ss -lntp | grep ':8000'
```

The expected result is `127.0.0.1:8000`, not `0.0.0.0:8000`. If there is a permission error when reading `config.env`, make sure the service uses the `blueteam-mcp` group and that the file is owned by `root:blueteam-mcp` with mode `640`.

## 10. Test the endpoint and authentication

With the example above, the MCP endpoint is `http://127.0.0.1:8000/mcp`. If `MCP_API_KEY` is set, every HTTP request, including loopback requests, must send a bearer token. Test the handshake:

```bash
read -rsp 'MCP API key: ' MCP_API_KEY; echo
curl -i -X POST http://127.0.0.1:8000/mcp \
  -H "Authorization: Bearer ${MCP_API_KEY}" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"linux-smoke-test","version":"1.0"}}}'
unset MCP_API_KEY
```

The handshake tests only the transport and authentication. It does not prove that the Wazuh Indexer or Manager API can be used successfully. After the handshake succeeds, call a read-only MCP tool that reads alerts/indices and verify its results. Do not expose the token in screenshots, debug output, or tickets.

## 11. Access the server from another computer

### 11.1 HTTPS reverse proxy or VPN (recommended)

Keep MCP bound to `127.0.0.1:8000`, then terminate TLS at a reverse proxy that supports HTTP streaming and forwards the `Authorization` header. Clients must access the external HTTPS URL on the proxy, not the server's loopback URL. Keep the MCP API key and restrict proxy access through a firewall/VPN.

### 11.2 Bind to a private interface

If a reverse proxy/VPN is unavailable, use a specific private IP for `MCP_HOST` or `--host`, for example `10.10.10.20`, rather than `0.0.0.0` when that is not necessary. Make sure the key is set. Restrict the firewall to the analyst workstation's IP, for example:

```bash
sudo ufw allow from 10.10.10.50 to 10.10.10.20 port 8000 proto tcp
sudo ufw status verbose
```

Adjust the rule to the UFW syntax supported by your distribution and local firewall policy. Do not open the MCP port to all sources or expose the server directly to the public internet without adequate TLS and access controls.

## 12. Connect an MCP client

### 12.1 Streamable HTTP client

Use the endpoint:

```text
https://mcp.example.go.id/mcp
```

This URL is an example of your reverse proxy, not a universal URL. Configure `Authorization: Bearer <MCP_API_KEY>` through the MCP client's header/secret settings. If the client runs on the same server and there is no reverse proxy, the address can be `http://127.0.0.1:8000/mcp`.

### 12.2 Claude Desktop over SSH/stdio

If the client must launch the server over SSH, the server must run in `stdio` mode. Because the default `MCP_TRANSPORT` is `stdio`, make sure no other configuration forces HTTP. Example Claude Desktop configuration on the analyst's computer:

```json
{
  "mcpServers": {
    "blue-team-mcp": {
      "command": "ssh",
      "args": [
        "-i",
        "/home/ANALYST/.ssh/id_ed25519",
        "mcp-user@DEFENDER_HOST",
        "mcp-server-blueteam"
      ]
    }
  }
}
```

The stdio identity is read-only. Retrieval and reporting work; rebuilding the case index and recording verdicts do not, because both require an authenticated HTTP caller holding `wazuh:write`. When an analyst needs those, run them against the `streamable_http` service instead of the SSH-launched one.

Replace the key path, username, and hostname. Install the workstation's public key for the remote account. The SSH account must be able to run `/usr/local/bin/mcp-server-blueteam` and read `/opt/blue-team-mcp/config.env`; because this file contains secrets, do not grant access to an overly broad group. Use a dedicated account and restrict interactive/login access according to server policy. Do not log in as root.

## 13. Optional feature configuration guide

**You do not need to configure all of the settings in `config.env`.** Enable only features whose dependencies are installed, state paths are ready, and functionality and risks have been reviewed.

### 13.1 Threat-intelligence API keys

Each provider is independent. Without a key, some tools remain available, but authenticated provider functionality will be limited. Add only keys you actually have:

```bash
export CROWDSEC_API_KEY="<key>"
export THREATFOX_API_KEY="<key>"
export OTX_API_KEY="<key>"
export URLHAUS_API_KEY="<key>"
export ABUSEIPDB_API_KEY="<key>"
# Reporting is off by default. Enable only after approval, and keep dry_run=true for previews.
export BLUETEAM_ABUSEIPDB_REPORTING_ENABLED="false"
export BLUETEAM_ABUSEIPDB_EXCLUDE=""          # comma-separated IPs/CIDRs never reported
export ABUSEIPDB_CACHE_TTL="900"
export BLUETEAM_ABUSEIPDB_REPORT_MIN_INTERVAL="1.0"
export BLUETEAM_ABUSEIPDB_REPORT_MAX_PER_CALL="50"
# Public API defaults: 4 requests/min, 500/day, 3600s cache.
# VirusTotal is closed at budget 0. Normal startup never creates state. With a
# positive budget, the wrapper enables AUTOINIT and the first request creates it;
# set AUTOINIT=false to require explicit init. Create it with:
# python -m mcp_server.threat_intel.virustotal_quota init --state ... --budget ... --hours ...
# --rate ... --daily ...  The state is 0600 SQLite and shared by server processes.
# The CLI is a local administrative command, not an MCP tool; run it as the service user.
# The state directory must not be group or world writable; the state file is 0600.
# Missing, corrupt, or policy-mismatched state fails closed. An expired arm window is
# renewed from the stored policy when AUTO_REARM is true (default); set it false to
# require an operator `rearm` after every window. Use policy, rearm, migrate,
# and prune for explicit policy changes, a new window, legacy adoption, and retention.
# Public API use is limited to permitted noncommercial or academic work.
# Commercial or government use requires a Private API agreement; the published terms also
# prohibit business workflows that do not contribute new files. Confirm the agreement before
# arming a SOC alert-enrichment deployment. A key alone does not prove entitlement.
export VIRUSTOTAL_API_KEY="<key>"
export BLUETEAM_VIRUSTOTAL_BUDGET="0"
export BLUETEAM_VIRUSTOTAL_BUDGET_HOURS="8"
export BLUETEAM_VIRUSTOTAL_AUTO_REARM="true"   # false = operator rearm after every window
export BLUETEAM_VIRUSTOTAL_IOC_SHARING="false"  # opt-in: true sends verified attacker IOCs to VirusTotal
export BLUETEAM_EXTERNAL_ENRICHMENT="false"     # opt-in: true allows outbound provider lookups
export BLUETEAM_VIRUSTOTAL_ATTRIBUTION_EXCLUDE=""  # IPs/CIDRs never sent to VirusTotal
export BLUETEAM_VIRUSTOTAL_STATE="/var/log/blue-team-mcp/virustotal_quota.db"
export VIRUSTOTAL_ALLOWED_HOSTS="www.virustotal.com"
export VIRUSTOTAL_MAX_RESPONSE_BYTES="2000000"
export VIRUSTOTAL_CACHE_TTL="3600"
export VIRUSTOTAL_RATE_PER_MINUTE="4"
export VIRUSTOTAL_DAILY_LIMIT="500"
export HUDSONROCK_API_KEY="<key>"
export RAPIDAPI_KEY="<key>"
export NVD_API_KEY="<key>"
export GITHUB_TOKEN="<token>"
```

- GreyNoise Community can be used without an API key for supported community tools.
- NetAPI needs no API key. The aggregate checks public IPv4 addresses and domains against its
  honeypot attacker list and malware / phishing domain list (`NETAPI_BASE_URL`, default
  `https://netapi.com/api-json/`; `NETAPI_CACHE_TTL`, default 900s). Published limits are
  30 requests per minute and 1,000 per day per client IP; the client keeps under both. Data
  by NetAPI (https://netapi.com/), licensed CC BY 4.0.
- `NVD_API_KEY` helps increase the NVD CVE-enrichment quota.
- `GITHUB_TOKEN` is optional; it can increase GitHub rate limits and enable search functions that require a token.
- Set `NETRA_API_KEY` and `ARGUS_API_KEY` only if you have authorized access. `ARGUS_BASE_URL` must point to your legitimate service endpoint.
- `MISP_URL` and `MISP_API_KEY` must be configured together. **If `MISP_URL` is set while `MISP_API_KEY` is empty, the server fails configuration validation.** Use a read-only MISP key and set `MISP_VERIFYCERT=true`.

Example MISP configuration:

```bash
export MISP_URL="https://misp.example.go.id"
export MISP_API_KEY="<misp_readonly_key>"
export MISP_VERIFYCERT="true"
export MISP_CACHE_TTL="900"
export MISP_MIN_INTERVAL="1"
export MISP_MAX_CONCURRENT="2"
export MISP_TIMEOUT="20"
```

### 13.2 Provider quotas, pacing, caching, and base URLs

RapidAPI shares a single account-wide quota pool. The default call budget is `0`, so RapidAPI calls are rejected until an operator enables a budget for a specific need. Example settings:

```bash
export BLUETEAM_RAPIDAPI_BUDGET="0"
export BLUETEAM_RAPIDAPI_BUDGET_HOURS="8"
export BLUETEAM_RAPIDAPI_MONTHLY_CAP="100"
export BLUETEAM_RAPIDAPI_RAW_WHOIS="true"
export BLUETEAM_RAPIDAPI_MIN_INTERVAL="0.25"
export BLUETEAM_RAPIDAPI_CACHE="/var/log/blue-team-mcp/rapidapi_state.jsonl"
export RAPIDAPI_CACHE_TTL="604800"

export NETRA_VERIFY_SSL="true"
export NETRA_MIN_INTERVAL="30"
export ARGUS_VERIFY_SSL="true"
export ARGUS_MIN_INTERVAL="30"
export SANGFOR_MIN_INTERVAL="5"
export SANGFOR_BLOCKLIST_URL="https://blocklist.example.internal/path"
export SANGFOR_BLOCKLIST_TOKEN="<token_if_required>"
export SANGFOR_BLOCKLIST_TIMEOUT="15"
export SANGFOR_BLOCKLIST_VERIFY_SSL="true"
```

`BLUETEAM_RAPIDAPI_BUDGET` deliberately fails closed. Do not increase it substantially without understanding the quota impact. `BLUETEAM_RAPIDAPI_BUDGET_HOURS` limits the budget window; `BLUETEAM_RAPIDAPI_MONTHLY_CAP` is the shared monthly ceiling for the account.

General cache TTLs:

| Variable | Default | Unit/usage |
|---|---:|---|
| `CROWDSEC_CACHE_TTL` | `900` | Seconds. |
| `THREATFOX_CACHE_TTL` | `900` | Seconds. |
| `OTX_CACHE_TTL` | `1800` | Seconds. |
| `URLHAUS_CACHE_TTL` | `1800` | Seconds. |
| `RAPIDAPI_CACHE_TTL` | `604800` | Seconds (7 days). |
| `BLUETEAM_GRAPH_CACHE_TTL` | `60` | Seconds for attack-graph cache. |
| `BLUETEAM_INDEXER_CACHE_TTL` | `30` | Seconds to avoid repeated identical Indexer aggregations; `0` disables the cache. |

Set `SANGFOR_BLOCKLIST_URL` and `SANGFOR_BLOCKLIST_TOKEN` only if your organization uses a compatible blocklist service; do not copy the example endpoint as an active value. `SANGFOR_BLOCKLIST_VERIFY_SSL` should be `true`, and the token must be stored as a secret. Provider base URLs usually do not need to be changed. For an internal proxy/mirror, the script provides `GREYNOISE_BASE_URL`, `CROWDSEC_BASE_URL`, `THREATFOX_BASE_URL`, `OTX_BASE_URL`, `URLHAUS_BASE_URL`, `ABUSEIPDB_BASE_URL`, `VIRUSTOTAL_BASE_URL`, `NETRA_BASE_URL`, `RDAP_BASE_URL`, `CRTSH_BASE_URL`, `HUDSONROCK_BASE_URL`, and specific settings such as `ARGUS_BASE_URL`/`SANGFOR_BLOCKLIST_URL`. Change these only if the alternative endpoint is compatible and trusted. `VIRUSTOTAL_BASE_URL` must be HTTPS on port 443, use a hostname listed in `VIRUSTOTAL_ALLOWED_HOSTS`, and end at `/api/v3`; IP literals, userinfo, queries, fragments, and unexpected ports are rejected before transport.

### 13.3 Controlled live VirusTotal validation

The live validator is an operator-run command. It is not an MCP tool, is not
collected by the unit tests, and never runs automatically. It uses the normal
`lookup` path, so the quota reservation, state policy, cache, and 429 handling
remain in force.

```bash
# Replace the placeholders with public addresses you are authorized to query.
# This may consume one reserved IPv4 request and one IPv6 request; cache hits consume none.
python -m mcp_server.threat_intel.virustotal_live \
  --ip <PUBLIC_TEST_IPV4> --ipv6 <PUBLIC_TEST_IPV6> \
  --confirm-live --attacker-ioc
```

Requirements:

- `VIRUSTOTAL_API_KEY` must be configured; if it is not, the command reports
  `live validation not performed` and exits without a request.
- The quota state must already exist and its policy must match the service
  environment. The command never calls `init`, `policy`, or `rearm`, and never
  renews an expired window: a closed window surfaces as `arm_expired`.
- The operator supplies the test addresses. Private, loopback, link-local,
  multicast, reserved, documentation, and other non-public addresses are
  rejected before transport.
- `--confirm-live` is mandatory. Without it, no lookup is attempted.
- `--attacker-ioc` is mandatory too. It records a human attestation in the
  separate `operator_cli` class, writes its own audit entry, and never satisfies
  the automated Wazuh provenance gate. Without it the command reports
  `attacker_ioc_attestation_required` and sends nothing. The MCP
  paths share one policy: `BLUETEAM_VIRUSTOTAL_IOC_SHARING` (default false) covers
  the aggregate, the batch alert-IP tool, and the standalone domain/hash tools;
  the curated report also needs `include_virustotal=true`. Sharing off returns
  `consent_required` before cache, quota, and transport, and a non-public
  address returns `bad_request` at the same point. There is no per-indicator
  dialog: an MCP host serves one approval prompt at a time, so concurrent
  lookups collided and the second failed with `elicitation_error`. The batch tool
  reports `census_complete` and `unseen_candidates`; an incomplete census is not
  a total, and raising `bucket_limit` or narrowing the window widens the census.
  It also reports `correction_limit` and `counts_exact`; exact counts cover up to
  200 observed buckets, and an incomplete correction is never described as exact.
  A cached result needs no new approval.
- VirusTotal documents that queried IoCs are scanned and added to its dataset,
  where they become accessible to the community. Do not query confidential
  organizational indicators. A public address is not automatically
  non-sensitive; choose the test address accordingly.
- The output includes HTTP status, detection counts, normalized fields,
  retrieval timestamp, cache age and expiry state, quota before and after, and
  whether the result came from the API or the local cache. A cache hit is labeled
  `source: cache`; `live_api_observed=false` means every success came from cache.
  It never prints the API key.
- The command does not read or modify Wazuh configuration.

Do not run this procedure without operator approval and an allocated quota
window. The unit tests use mocks and temporary state only.

### 13.4 MITRE ATT&CK STIX and STIX export

MITRE ATT&CK STIX is used for ATT&CK enrichment/knowledge. In general, keep the default URL unless you provide a local mirror:

```bash
export MITRE_ATTACK_STIX="https://raw.githubusercontent.com/mitre-attack/attack-stix-data/refs/heads/master/enterprise-attack/enterprise-attack.json"
export BLUETEAM_STIX_CACHE="/var/log/blue-team-mcp/mitre_enterprise_attack.json"
export BLUETEAM_STIX_MAX_AGE_DAYS="7"
export BLUETEAM_STIX_MAX_MB="100"
export BLUETEAM_STIX_RETRY_S="60"
```

Parameters such as `BLUETEAM_STIX_MAX_AGE_DAYS`, `BLUETEAM_STIX_MAX_MB`, and `BLUETEAM_STIX_RETRY_S` limit cache age, download size, and retry delay. For installations with restricted egress, use an approved local mirror file and ensure the service has the correct read permissions.

STIX 2.1 export outside the perimeter is disabled by default. Enable it only after the indicator-sharing process has been reviewed:

```bash
export BLUETEAM_STIX_EGRESS_ENABLED="false"
export BLUETEAM_STIX_IDENTITY_NAME="Organization Name"
export BLUETEAM_STIX_IDENTITY_SECTORS="government"
export BLUETEAM_STIX_IDENTITY_CONTACT="csirt@example.go.id"
export BLUETEAM_STIX_DEFAULT_TLP="AMBER"
export BLUETEAM_STIX_NAMESPACE=""
export BLUETEAM_STIX_MARKINGS_FILE=""
```

Setting `BLUETEAM_STIX_EGRESS_ENABLED=true` requires a correct organization identity and `BLUETEAM_OWNED_DOMAINS`. Review TLP classification, the fields to be shared, and data-owner approval. Do not enable export outside the perimeter before review.

### 13.5 Audit logs, history, and persistence

State paths must be absolute and writable by the service. Example:

```bash
export BLUETEAM_AUDIT_LOG="/var/log/blue-team-mcp/audit.log"
export BLUETEAM_INVESTIGATION_HISTORY="/var/log/blue-team-mcp/investigation_history.jsonl"
export BLUETEAM_INVESTIGATION_HISTORY_MAX_ENTRIES="10000"
export BLUETEAM_EXPORT_DIR="/var/log/blue-team-mcp/exports"

export BLUETEAM_IOC_STORE="/var/log/blue-team-mcp/ioc_store.jsonl"
export BLUETEAM_IOC_STORE_MAX="50000"
export BLUETEAM_IOC_STORE_TTL="7776000"
export BLUETEAM_ATTACKER_REGISTRY="/var/log/blue-team-mcp/attacker_registry.jsonl"
export BLUETEAM_ATTACKER_REGISTRY_TTL="604800"
export BLUETEAM_ATTACKER_REGISTRY_MAX="10000"
export BLUETEAM_FALSE_POSITIVE_KB="/var/log/blue-team-mcp/false_positive_kb.jsonl"
export BLUETEAM_FALSE_POSITIVE_TTL="2592000"
export BLUETEAM_FALSE_POSITIVE_MAX="5000"
export BLUETEAM_CASE_STORE="/var/log/blue-team-mcp/cases.jsonl"
export BLUETEAM_CASE_MAX="500"
export BLUETEAM_CAMPAIGN_SNAPSHOTS="/var/log/blue-team-mcp/campaign_snapshots.jsonl"
export BLUETEAM_CMDB_FILE="/var/log/blue-team-mcp/cmdb_inventory.json"
export BLUETEAM_AUTO_PROMOTE_IPS="false"
```

TTL units are seconds: `7776000` = 90 days, `604800` = 7 days, and `2592000` = 30 days. Some stores contain IP addresses, investigation notes, or sensitive derived data. Restrict access and back up the data; retention and deletion policies must follow your organization's policies.

`BLUETEAM_EXPORT_RETENTION_DAYS` controls retention of export artifacts where the relevant feature supports it; the default `0` means no automatic retention is requested through this setting. `BLUETEAM_AUTO_PROMOTE_IPS=false` preserves human review before IPs from high-confidence clusters are automatically registered. Do not change it to `true` without testing and operator approval. Define data-cleanup procedures explicitly.

### 13.6 LangGraph thread persistence and investigation memory

These two options serve different purposes; do not enable them without understanding what data will be persisted.

```bash
# LangGraph: opt-in; if unset, this path does not provide durable persistence
export BLUETEAM_LANGGRAPH_DB="/var/log/blue-team-mcp/langgraph.db"
export BLUETEAM_LANGGRAPH_NODE_TIMEOUT="120"

# Analyst decision memory: both variables below are required to enable the feature
export BLUETEAM_MEM_ENABLED="true"
export BLUETEAM_MEM_DB="/var/log/blue-team-mcp/memory.db"
export BLUETEAM_MEM_MAX_UNITS_PER_SUBJECT="50"
export BLUETEAM_MEM_TTL="7776000"
```

Memory is two mechanisms with separate switches that share one file. Enabling one does
not enable the other.

| | Investigation memory | Result memory and stored analyses |
|---|---|---|
| Switch | `BLUETEAM_MEM_ENABLED` | `BLUETEAM_MEMO_ENABLED` |
| File | `BLUETEAM_MEM_DB` | `BLUETEAM_MEM_DB` (same file) |
| Also required | nothing further | `BLUETEAM_DATA_NAMESPACE` |
| What it holds | prior analyst decisions and their reasons, per subject IP | tool results captured for reuse, and the analyses built from them |
| Read tools | `blueteam_memory_recall` | `blueteam_memory_fetch`, `_search`, `_digest` |

```bash
# Result memory (opt-in, separate switch from investigation memory)
export BLUETEAM_MEMO_ENABLED="true"
export BLUETEAM_DATA_NAMESPACE="wazuh-prod"   # required with memo; no hostname fallback
export BLUETEAM_TENANT_ID="default"
export BLUETEAM_MEMO_TTL_SECONDS="300"
export BLUETEAM_ANALYSIS_TTL_SECONDS="7776000"
export BLUETEAM_MEMO_MAX_ROWS="2000"
export BLUETEAM_PAYLOAD_MAX_BYTES="131072"
export BLUETEAM_MEMO_DB_BUSY_MS="250"
export BLUETEAM_MEMO_INGEST_LAG_SECONDS="900"
# stdio only: a process-level label, not a credential (see below)
export BLUETEAM_STDIO_PRINCIPAL="analyst-workstation"
```

**Turning the switch on does not create data.** A tool must declare its result cacheable
for anything to be stored. Until a tool does, the read tools answer `disabled` or `empty`
and the file only holds a schema. Result caching, analysis storage and semantic retrieval
are separate capabilities; do not treat an enabled flag as proof that any of them is
working.

**Filesystem contract.** `BLUETEAM_MEM_DB` must be an absolute path. At startup the
server:

- creates a missing directory `0700` and a new database file `0600`, and
- refuses to start, with the remedy in the message, if an existing file is group/world
  accessible, owned by another user, 0 bytes, not a SQLite database, a symlink, or a
  directory; or if the parent directory is not writable by the service user.

The server never chmods, chowns, replaces, initialises or repairs an existing database.
Memory holds investigation history, so set `chmod 600` and the right owner yourself
rather than relying on the defaults. A `-wal`/`-shm` pair beside the file is left exactly
as found: the check reads the header and opens the database immutably, so it takes no
locks, writes no read marks and never checkpoints or creates a sidecar. The directory
must still be writable for the service user, because SQLite needs to create its journal
there once the server starts writing.

**Capacity is not storage size.** `BLUETEAM_MEMO_MAX_ROWS` is a per-partition admission
limit on reader-visible snapshots. At the limit a new capture is refused with
`status="capacity"` in the audit log and nothing is evicted or deleted; the original tool
call still returns its real result. Expired rows do not count against the limit, because
readers cannot see them already. They are removed from disk only by an explicit
maintenance run, so the file can grow past the limit until that happens. Do not read the
knob as a disk quota.

**Two zero-TTL conventions, deliberately opposite.** `BLUETEAM_MEM_TTL=0` keeps
investigation units forever. `BLUETEAM_MEMO_TTL_SECONDS=0` is rejected at startup: a
snapshot row would be written already expired, so the cache could store and never serve.
`BLUETEAM_ANALYSIS_TTL_SECONDS=0` writes an analysis that is immediately expired, which
is only useful in tests.

**Identity on each transport.** Over HTTP, an authenticated API key identifies the
caller and its partition. Over stdio there is no request to authenticate, so memory stays
off unless `BLUETEAM_STDIO_PRINCIPAL` names the process. That value is a label hashed into
the partition, not a credential: every client sharing the process shares it, and stdio
holds read scope only. Do not describe it as per-analyst isolation.

**Investigation Memory is team memory in this deployment.** The first supported
topology is one HTTP server process, one shared API key, one SOC team. Every unit is
shared by everyone holding that credential, and a decision recorded through it is stored
as advisory provenance (`mcp-principal`), never as a verified individual analyst: one key
cannot tell two people apart. That advisory label is about **authorship, not about
effects**: an authorized caller's verdict still writes the history entry, the investigation
memory record, the attacker registry, the false-positive KB and the case verdict. Anyone
holding the shared key with `wazuh:write` is trusted to invoke those operations in T2; the
label only stops the result from being read as a verified individual analyst decision.
Do not run two differently authenticated processes against one `BLUETEAM_MEM_DB`;
per-analyst unit isolation does not exist yet. Investigation Memory
writes are refused on stdio, with or without `BLUETEAM_STDIO_PRINCIPAL`, because stdio is
read-only, and they require `wazuh:write` on HTTP: a read-only credential can investigate
but cannot record a verdict. The workflow tools carry the same gate - `record_verdict=true`
on `blueteam_investigation_workflow` or `blueteam_playbook_run` is refused for a read-only
credential, while the workflow itself still runs with `record_verdict=false`. Result Memory
keeps its per-principal partition, so rotating the API key starts a new Result Memory
partition while the shared Investigation Memory units stay readable.

**Semantic retrieval (L3) is a separate capability and is off by default.**
`BLUETEAM_RAG_ENABLED=true` alone is not enough. It also needs `BLUETEAM_RAG_DB` (its own
SQLite file, never the memory file), the embedding model already present on disk under
`BLUETEAM_RAG_CACHE_PATH`, the model name in `BLUETEAM_RAG_MODEL` present in fastembed's
embedding registry, and fastembed installed. Embeddings run in-process with
`local_files_only=True`, so no query or document text leaves the host; only an explicit
`BLUETEAM_RAG_ALLOW_DOWNLOAD=true` permits a download. Headroom in
`BLUETEAM_RAG_MAX_CHUNKS` matters because a capped corpus rejects chunks. Separately, the
reranker is enabled by default and refuses to boot without fastembed, so a host without
it needs `BLUETEAM_RERANK_ENABLED=false`.

**Timeouts differ between the two paths.** Investigation-memory writes use a fixed 5 s
SQLite lock wait; the result path uses `BLUETEAM_MEMO_DB_BUSY_MS` (default 250 ms) so a
locked cache fails fast rather than stalling a tool call.

### 13.7 Local case RAG and reranker

**Local case RAG is disabled by default.** RAG uses a local SQLite database for cases, confirmed false positives, or playbooks. Its main settings are:

```bash
export BLUETEAM_RAG_ENABLED="false"
export BLUETEAM_RAG_DB="/opt/blue-team-mcp/rag.db"
export BLUETEAM_RAG_MODEL="BAAI/bge-small-en-v1.5"
export BLUETEAM_RAG_CACHE_PATH="/opt/blue-team-mcp/rag-cache"
export BLUETEAM_RAG_ALLOW_DOWNLOAD="false"
export BLUETEAM_RAG_MAX_CANDIDATES="100"
export BLUETEAM_RAG_TOP_K="10"
export BLUETEAM_RAG_MAX_CHUNKS="50000"
export BLUETEAM_RAG_CHUNK_CHARS="1200"
export BLUETEAM_RAG_CHUNK_OVERLAP="200"
export BLUETEAM_RAG_CHUNK_STRATEGY="sentences"
export BLUETEAM_RAG_VECTOR_WEIGHT="1.0"
export BLUETEAM_RAG_MODEL_SHA256=""
export BLUETEAM_RAG_PARENT_CHILD="false"
export BLUETEAM_RAG_QUERY_NORMALIZE="false"
```

- `BLUETEAM_RAG_ENABLED=true` requires `BLUETEAM_RAG_DB` to be an absolute path; the server rejects the configuration if that path is missing.
- The embedding model is not automatically downloaded by the default runtime configuration. Prepare/cache the model locally through an approved deployment process before enabling RAG, then verify the matching hash. `BLUETEAM_RAG_ALLOW_DOWNLOAD=false` and offline mode prevent runtime downloads.
- `MAX_CANDIDATES` controls the initial candidate set; `TOP_K` controls the number of final results; `MAX_CHUNKS` limits the corpus size.
- `CHUNK_CHARS`/`CHUNK_OVERLAP` control text segmentation. Depending on the implementation, `CHUNK_STRATEGY` can be `sentences`, `paragraphs`, or `length`.
- `VECTOR_WEIGHT=1.0` means vector-only retrieval; values below `1.0` mix in lexical scores according to the project's logic.
- `PARENT_CHILD` and `QUERY_NORMALIZE` are retrieval options that are disabled by default. Test retrieval quality on representative data before enabling them.

Access model. Retrieval is scoped to the security partition derived from the authenticated caller plus the transitional `default` bucket, and the filter is applied before scoring. A generic query never returns case records; those need `case_id`, and asking for `sources=["cases"]` without one returns `case_scope_required`. A caller with no authenticated identity gets `generic_scope_required` rather than the whole corpus. `default` holds PDF and pre-partition corpora, so it is a legacy location and not a boundary: this is single-team scoping for the shared-key deployment, not multi-tenant isolation, and anything written to `default` is readable by any identity-bound caller.

Rebuilding the case index requires an authenticated HTTP caller holding `wazuh:write`, the same rule Investigation Memory writes follow above. `BLUETEAM_STDIO_PRINCIPAL` does not grant it, because a stdio identity is read-only. Both derived corpora (`cases`, `false_positives`) are replaced inside one transaction, so a failed embed or insert leaves the previous rows in place; a replacement also refuses when the label holds a partition outside the caller's target and `default`. Run `blueteam_rag_ingest` again after editing cases or replacing a PDF, because nothing invalidates the index automatically.

Reranker settings:

```bash
export BLUETEAM_RERANK_ENABLED="true"
export BLUETEAM_RERANK_MODEL="BAAI/bge-reranker-base"
export BLUETEAM_RERANK_CACHE_PATH="/opt/blue-team-mcp/rerank-cache"
export BLUETEAM_RERANK_MAX_CANDIDATES="100"
export BLUETEAM_RERANK_MODEL_SHA256=""
export BLUETEAM_RERANK_ALLOW_DOWNLOAD="false"
export BLUETEAM_RERANK_NORMALIZE="false"
```

The default setup downloads and pins the local reranker model. `BLUETEAM_RERANK_MODEL_PATH` is used when you provide a local model snapshot (including `config.json`, `onnx/model.onnx`, and tokenizer files). `BLUETEAM_RERANK_MODEL_SHA256` is the ONNX integrity pin when set. Do not change the model name based only on similar naming; an unknown model will cause startup validation to fail rather than silently falling back.

### 13.8 Clustering, forecasting, and source forecasting

HDBSCAN clustering and some forecasting features are disabled by default, and some require optional installation dependencies. Install them first using the flags in Section 5.3, then enable the corresponding configuration.

**Clustering:**

```bash
export BLUETEAM_CLUSTER_ENABLED="false"
export BLUETEAM_CLUSTER_STORE="/var/log/blue-team-mcp/clusters.db"
export BLUETEAM_CLUSTER_STORE_MAX="20000"
export BLUETEAM_CLUSTER_TTL="86400"
export BLUETEAM_CLUSTER_MAX_FITS="100"
export BLUETEAM_CLUSTER_MIN_SIZE="5"
export BLUETEAM_CLUSTER_MIN_SAMPLES="3"
export BLUETEAM_CLUSTER_ASSIGN_FACTOR="1.0"
export BLUETEAM_CLUSTER_LINEAGE_MIN_FITS="2"
export BLUETEAM_CLUSTER_LINEAGE_MATCH_FACTOR="1.5"
export BLUETEAM_CLUSTER_LINEAGE_MIN_POINTS="3"
export BLUETEAM_CLUSTER_LINEAGE_SHIFT_Z="2.5"
export BLUETEAM_CLUSTER_LINEAGE_TACTIC_SHIFT="0.25"
```

**Tactic-sequence forecasting** (the `HMM` parameters require the optional HMM dependency):

```bash
export BLUETEAM_FORECAST_ENABLED="false"
export BLUETEAM_FORECAST_STORE="/var/log/blue-team-mcp/forecast.db"
export BLUETEAM_FORECAST_STORE_MAX="200000"
export BLUETEAM_FORECAST_RETENTION_DAYS="365"
export BLUETEAM_FORECAST_ALPHA="1.0"
export BLUETEAM_FORECAST_MIN_SEQUENCES="5"
export BLUETEAM_FORECAST_MIN_TRANSITIONS="20"
export BLUETEAM_FORECAST_MIN_SUPPORT="3"
export BLUETEAM_FORECAST_HMM_COMPONENTS="4"
export BLUETEAM_FORECAST_HMM_MIN_SEQUENCES="15"
export BLUETEAM_FORECAST_HMM_ITER="50"
export BLUETEAM_FORECAST_HMM_SEED="42"
export BLUETEAM_FORECAST_VOLUME_MIN_BUCKETS="48"
export BLUETEAM_FORECAST_VOLUME_COMPONENTS="3"
export BLUETEAM_FORECAST_VOLUME_HORIZON="24"
export BLUETEAM_FORECAST_VOLUME_CONTEXT="24"
export BLUETEAM_FORECAST_FETCH_PAGE_SIZE="1000"
export BLUETEAM_FORECAST_MAX_HITS="100000"
export BLUETEAM_FORECAST_REQUIRE_COMPLETE_CORPUS="false"
```

**Observed-source forecasting** estimates candidate sources that have been observed; it is not actor attribution. The store contains sensitive data or data closely related to PII:

```bash
export BLUETEAM_SOURCE_FORECAST_ENABLED="false"
export BLUETEAM_SOURCE_STORE="/var/log/blue-team-mcp/source.db"
export BLUETEAM_SOURCE_HISTORY_DAYS="90"
export BLUETEAM_SOURCE_MAX_ROWS="200000"
export BLUETEAM_SOURCE_RETENTION_DAYS="365"
export BLUETEAM_SOURCE_MIN_OBSERVATIONS="20"
export BLUETEAM_SOURCE_MIN_TRANSITIONS="5"
export BLUETEAM_SOURCE_HALF_LIFE_DAYS="14"
export BLUETEAM_SOURCE_MAX_CANDIDATES="10"
export BLUETEAM_SOURCE_NETBLOCK_V4="24"
export BLUETEAM_SOURCE_NETBLOCK_V6="64"
export BLUETEAM_SOURCE_INCLUDE_INTERNAL="false"
export BLUETEAM_SOURCE_MIN_GEO_COVERAGE="0.2"
export BLUETEAM_SOURCE_REQUIRE_COMPLETE_CORPUS="true"
export BLUETEAM_SOURCE_EVAL_HORIZON_MINUTES="1440"
export BLUETEAM_SOURCE_EVAL_STEP_DAYS="1"
export BLUETEAM_SOURCE_EVAL_MIN_TRAIN_OBSERVATIONS="100"
```

Enabling source forecasting requires an absolute `BLUETEAM_SOURCE_STORE` path and data that meets the configured thresholds. Do not infer an actor's identity from forecasts or statistical correlations alone.

### 13.9 Laya/ONNX/SetFit incident labeling

Incident labeling does not become a full model-based labeler simply by setting `BLUETEAM_LAYA_ENABLED=true`. The backend, dependencies, artifacts, paths, and hashes must all match:

```bash
export BLUETEAM_LAYA_ENABLED="false"
export BLUETEAM_LAYA_BACKEND="onnx"
export BLUETEAM_LAYA_MODEL_PATH=""
export BLUETEAM_LAYA_MODEL_SHA256=""
export BLUETEAM_LAYA_ALLOW_DOWNLOAD="false"
export BLUETEAM_LAYA_CONFIDENCE_FLOOR="0.6"
export BLUETEAM_LAYA_TEMPERATURE=""
export BLUETEAM_LAYA_MAX_LEN="1024"
export BLUETEAM_LAYA_MAX_CONCURRENCY="1"
```

- The `onnx` backend uses the embedding model used by RAG; make sure the required artifacts are actually available.
- The `laya` backend requires `BLUETEAM_INSTALL_LAYA=1`, local model weights, and a pinned hash.
- The `setfit` backend requires `BLUETEAM_INSTALL_SETFIT=1`, local weights, and a pinned hash.
- `BLUETEAM_LAYA_CONFIDENCE_FLOOR` is the confidence threshold; results below it are marked `uncertain` rather than being forced into a label.
- `BLUETEAM_LAYA_TEMPERATURE` controls probability calibration. The optimal value must be determined from evaluation data, not changed merely to produce more labels.
- Runtime model downloads are disabled by default. Use curated and verified model artifacts, especially on staging/production servers.

### 13.10 Detection engineering / staging rules

The following rule directories are intended for **staging**, not the live paths automatically loaded by Wazuh:

```bash
export BLUETEAM_YARA_RULES_DIR="/opt/yara_rules/yara_staging"
export BLUETEAM_SIGMA_RULES_DIR="/opt/sigma_rules/sigma_staging"
export BLUETEAM_SIGMA_INDEX_PATTERN="wazuh-alerts-*"
export BLUETEAM_SIGMA_MONITOR_INTERVAL="5"
export BLUETEAM_SIGMA_VERIFY_FIELDS="true"
export BLUETEAM_SIGMA_CHECK_EXISTING="true"
```

Recommended workflow: generate → validate → test mappings/overlap → human review → manually promote to the live rules directory through change control. Do not point directly to the live Wazuh directory to bypass review.

### 13.11 Beacon, allowlists, owned domains, and host capture

Additional variables that may be useful:

```bash
export BLUETEAM_BEACON_EXCLUDE_IPS="10.0.0.1,10.0.0.2"
export BLUETEAM_OWNED_DOMAINS="example.go.id,example.org"
export ALLOWED_INTERNAL_DOMAINS="internal.example.go.id"
export BLUETEAM_ALLOWED_PATHS="/var:/etc:/home:/opt:/usr"
export BLUETEAM_CAPTURE_DIR="/tmp"
```

Replace placeholders with the organization's official inventory. Do not put third-party IPs/domains on an allowlist unless authorization and the testing scope explicitly cover them.

### 13.12 Response-size telemetry collection (optional, runs outside the server)

`scripts/collect_response_metrics.py` periodically reads response-size counters from the running server and writes them to daily gzip JSONL files. It is a separate process: it is not a background worker inside the server, it adds no HTTP route, and it stores no payload: only a tool name, character counts and fixed histogram buckets.

**Configuration.** The data directory has no default. The collector refuses to start until an absolute path is set, and never falls back to `/var/lib`, `/tmp` or a home directory.

```bash
export BLUETEAM_METRICS_COLLECTOR_DATA_DIR="/data/monitoring/wazuh-mcp-metrics"  # required, absolute
export BLUETEAM_METRICS_COLLECTOR_ENDPOINT="http://127.0.0.1:8000/mcp"          # required
export BLUETEAM_METRICS_COLLECTOR_INTERVAL="60"          # seconds between collections
export BLUETEAM_METRICS_COLLECTOR_TIMEOUT="10"           # per-request timeout
export BLUETEAM_METRICS_COLLECTOR_RETENTION_DAYS="14"    # daily files older than this are pruned
```

**How the collector finds `config.env`.** It does not inherit the server's environment and it does not search for the file. Pass the path explicitly:

```bash
/opt/blue-team-mcp/venv/bin/python scripts/collect_response_metrics.py \
    --config /opt/blue-team-mcp/config.env --check
```

`--check` validates the configuration and prints the resolved settings without touching the filesystem. The data directory is created, at mode `0700`, only when collection actually starts. Files are written `0600`.

The file is parsed as `KEY=VALUE` data, never sourced or evaluated, so a `config.env` containing shell syntax cannot execute anything.

**Credential.** The same `MCP_API_KEY` the server uses; there is no second credential name. A read-only key is enough. The server applies a write scope only to `tools/call`, never to `resources/read`, so a key issued with `MCP_API_KEY_SCOPES=wazuh:read` can read `metrics://prometheus/json`. The collector takes the key from `MCP_API_KEY` in `config.env`, or from `MCP_API_KEY` in its own environment. It never appears on the command line, in the state file, in the JSONL records, or in the logs.

**Timeout.** `BLUETEAM_METRICS_COLLECTOR_TIMEOUT` bounds the whole exchange, not just the socket read. The MCP transport's own timeout does not cap the wait for a first response: a listener that accepts and stays silent held a cycle for five minutes during testing. The collector therefore wraps the entire initialize-and-read in its own deadline and reports `timed out after Ns` when it fires.

**Scheduling.** One collection per minute, from cron or a systemd timer:

```bash
# /etc/cron.d/blue-team-mcp-metrics
* * * * * mcp-user /opt/blue-team-mcp/venv/bin/python \
  /opt/blue-team-mcp/scripts/collect_response_metrics.py \
  --config /opt/blue-team-mcp/config.env --once
```

**Overlapping runs.** One collector instance per data directory. It takes a non-blocking `flock` on `.collector.lock` for the life of the process, and a second invocation exits `0` printing `{"status": "skipped", "reason": "another collector instance holds the lock"}` without writing anything. Overlap is expected when a cycle runs long, so it is not reported as an error. The lock is released by the kernel when the process ends, including after an exception, and the lock file is never written to.

**A torn daily file.** If the process dies mid-write, the last gzip member can be incomplete. Reading keeps every record that completed before the damage and reports the file under `integrity.problems` in `--report`. The next append repairs that day first, rewriting the file down to its intact records and then appending, because gzip reading stops at a damaged member and anything written after it would otherwise be unreachable. Repair prints `repaired <file>: truncated gzip after N record(s); kept N` on stderr. Completed records are never discarded; only the incomplete tail is.

**Crash recovery.** The daily JSONL is the auditable source; `state.json` is only a checkpoint. Each record carries a `record_id` derived from its timestamp, process instance and kind, and an append is idempotent on that identity. If the collector dies between writing a snapshot and updating its checkpoint, the next start rebuilds the baseline from the last recorded snapshot and says so on stderr; it never resets silently. A missing checkpoint is rebuilt the same way. A corrupt checkpoint is ignored in favour of the records, because the records are what the report reads.

**Reading the data.** `--report` aggregates every daily file and prints per-tool totals, exact maxima, bucket-approximated median and p95, truncation rates, and a coverage block listing expected versus observed cycles, every gap and every process restart. `expected_cycles` and `observed_cycles` differ whenever the collector was down or the server restarted between collections, and a day containing a gap is reported as incomplete rather than complete.

These are character counts, not tokens: no tokenizer is installed, so no token figure is produced anywhere in this path. Percentiles are the upper bound of the histogram bucket that contains the requested rank, so they are approximate to the bucket width; a percentile landing in the overflow bucket reports the limitation instead of an estimate.

## 14. CPU/offline environment variables set by the installer

`setup.sh` synchronizes thread settings to `config.env` and `.env` to limit CPU usage by model pools:

```bash
export USE_TF="0"
export USE_FLAX="0"
export TOKENIZERS_PARALLELISM="false"
export HF_HUB_OFFLINE="1"
export TRANSFORMERS_OFFLINE="1"
export OMP_NUM_THREADS="2"
export MKL_NUM_THREADS="2"
export OPENBLAS_NUM_THREADS="2"
export NUMEXPR_NUM_THREADS="2"
```

A thread setting of `2` is a conservative starting point, not a universal benchmark result. On a small CPU, do not allow multiple models/workers to consume all system threads. `HF_HUB_OFFLINE`/`TRANSFORMERS_OFFLINE` follow the RAG/labeler download permissions in the setup logic. Do not enable runtime downloads unless there is a clear reason, required egress access, and a known target artifact.

## 15. Restart, troubleshooting, updates, and backups

### 15.1 Restart after editing the configuration

```bash
sudo bash -n /opt/blue-team-mcp/config.env
sudo systemctl restart blue-team-mcp
sudo systemctl status blue-team-mcp --no-pager
sudo journalctl -u blue-team-mcp -n 100 --no-pager
```

Not all errors can be detected by `bash -n`. Check application logs for URL/secret validation and dependency errors, but do not publish logs containing sensitive information.

### 15.2 Troubleshooting

| Symptom | Checks |
|---|---|
| Installer fails before completion | Check Python `>=3.11`, DNS, package access, disk space, and `setup.sh` output. Review the optional installation block being executed. |
| Process stalls during reranker bootstrap | Make sure disk space/bandwidth is sufficient, or install with `BLUETEAM_RERANK_ENABLED=false`; do not enable it again until a valid model is available. |
| Startup reports an invalid `WAZUH_INDEXER_URL`/password | Set `WAZUH_INDEXER_URL`, `WAZUH_INDEXER_USER`, and `WAZUH_INDEXER_PASSWORD`; make sure the wrapper reads the file. |
| Server cannot read `config.env` | Check `User=blueteam-mcp`, `Group=blueteam-mcp`, ownership `root:blueteam-mcp`, mode `640`, and group membership. |
| HTTP returns `401 Unauthorized` | The API key is missing/incorrect, or the `Authorization: Bearer ...` header was not sent. If the key is enabled, even loopback requests must send a bearer token. |
| A specific tool returns `403` | Check `MCP_API_KEY_SCOPES`, `WAZUH_READ_ONLY`, `WAZUH_DISABLED_CATEGORIES`, and `WAZUH_DISABLED_TOOLS`. Do not enable write scopes unless needed. |
| Wazuh Indexer cannot be reached | Check DNS, routing, firewall, port `9200`, Indexer account/role, HTTPS URL, and TLS CA. |
| Manager API is inactive while the Indexer works | The Manager API is optional; check URL/port `55000`, username/password, API permissions, firewall, and certificate. |
| MISP causes the server to fail at startup | If `MISP_URL` is set, `MISP_API_KEY` must also be set. Verify the MISP certificate when `MISP_VERIFYCERT=true`. |
| An optional tool reports `unavailable` | Check the dependency installation flag, the runtime `*_ENABLED` flag, absolute paths, store permissions, local model artifacts, and pinned hashes. A runtime flag does not install dependencies by itself. |
| Service cannot write to an export/store | Make sure the parent directory exists, the service can write to it, and the unit's `ReadWritePaths` includes the location if `systemd` hardening is enabled. |
| Changes have no effect | Make sure you edited `/opt/blue-team-mcp/config.env`, the file syntax is valid, and the service was restarted; changing only the repository copy is not enough. |

### 15.3 Update safely

Before updating, back up the configuration file and state data. Run the update from the same clone:

```bash
cd /path/to/Wazuh-MCP-Server
git status --short
git pull --ff-only
# Review changes to setup.sh, requirements.txt, README, and the changelog
sudo bash setup.sh
sudo systemctl restart blue-team-mcp
sudo systemctl status blue-team-mcp --no-pager
```

Do not perform blind updates on a production server. The installer copies new source code to `/opt/blue-team-mcp`, may update dependencies, and preserves the existing `config.env`; review breaking changes and perform a smoke test after updating.

The installer mirrors `mcp_server/` rather than merging into it: a module deleted upstream is also deleted from `/opt/blue-team-mcp/mcp_server/`, and a file hand-edited there is overwritten or removed. Keep local changes in the git clone and rerun `setup.sh`.

## 16. Pre-production checklist

- [ ] Python 3.11+ is installed and the source commit has been recorded.
- [ ] `WAZUH_INDEXER_URL`, username, password, and TLS have been verified successfully.
- [ ] The Manager API is configured only if actually needed.
- [ ] `config.env` contains the correct secrets and has permissions `root:blueteam-mcp` with mode `640`.
- [ ] The unit runs as `blueteam-mcp`, not root.
- [ ] `WAZUH_READ_ONLY=true` and `MCP_API_KEY_SCOPES="wazuh:read"` are used as the baseline.
- [ ] MCP HTTP binds only to loopback; HTTPS/VPN/firewall/API-key controls are in place for remote access.
- [ ] No internal Wazuh or MCP ports are exposed to the internet without an approved security policy.
- [ ] Redaction is enabled; forensic bypass/identity reveal remain disabled unless approved.
- [ ] Owned domains, internal allowlists, and filesystem paths have been customized; examples have not been used without review.
- [ ] Log, state, database, and export directories have appropriate permissions and retention policies.
- [ ] Optional model/ML features are enabled only when dependencies, artifacts, integrity checks, host resources, and evaluations are ready.
- [ ] The MCP handshake has been tested, and the Wazuh connection has then been tested using a read-only tool. `systemd` status alone does not prove the integration works.
- [ ] Backup/rollback and update procedures have been defined.

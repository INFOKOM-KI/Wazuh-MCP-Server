#!/usr/bin/env bash
# Blue Team Wazuh MCP Server Setup Script
# Programmer : NAuliajati (csirt@tangerangkota.go.id)
# © TangerangKota-CSIRT
set -eE

# Any uncaught failure aborts the run and names the command, so a half-applied
# install is never mistaken for a finished one.
trap 'echo "[!] Setup aborted (exit $?): ${BASH_COMMAND} - install may be incomplete." >&2' ERR

INSTALL_DIR="/opt/blue-team-mcp"
SERVICE_USER="blueteam-mcp"

# Relative paths below (main.py, mcp_server/, requirements.txt) resolve against the
# clone, not the caller's cwd.
REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

# Preflight before any package operation: a partial clone must never reach
# rsync --delete, which would empty the installed package tree.
if [[ ! -d "$REPO_ROOT/mcp_server" || ! -f "$REPO_ROOT/main.py" || ! -f "$REPO_ROOT/requirements.txt" ]]; then
  echo "[!] source tree incomplete: need mcp_server/, main.py and requirements.txt under $REPO_ROOT - nothing was changed." >&2
  exit 1
fi

echo "=============================================="
echo "  Blue Team Wazuh MCP Server - Setup"
echo "=============================================="

# Root check
if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo bash setup.sh"
  exit 1
fi

# Install system dependencies
echo "[1/7] Installing system packages..."
# rsync and the interpreter are hard requirements: the mirror and the venv cannot
# run without them. Everything else degrades to "tool reports unavailable".
REQUIRED_PACKAGES=(python3 python3-pip python3-venv rsync)
OPTIONAL_PACKAGES=(tcpdump fail2ban rkhunter chkrootkit lynis net-tools iproute2 procps openssh-server)
apt-get update -qq || {
  echo "[!] apt-get update failed - refusing to install against stale package indexes." >&2
  exit 1
}
if ! apt-get install -y --no-install-recommends "${REQUIRED_PACKAGES[@]}"; then
  echo "[!] required packages failed to install: ${REQUIRED_PACKAGES[*]} - fix the package source and rerun." >&2
  exit 1
fi

for required_bin in python3 rsync; do
  command -v "$required_bin" >/dev/null 2>&1 || {
    echo "[!] required executable missing after install: $required_bin - install it and rerun." >&2
    exit 1
  }
done

# One transaction per package: an unavailable optional package must not block the
# rest of the list.
OPTIONAL_FAILED=()
for optional_pkg in "${OPTIONAL_PACKAGES[@]}"; do
  apt-get install -y --no-install-recommends "$optional_pkg" || OPTIONAL_FAILED+=("$optional_pkg")
done
if (( ${#OPTIONAL_FAILED[@]} )); then
  echo "[!] optional packages unavailable: ${OPTIONAL_FAILED[*]} - tools that need them report unavailable." >&2
fi

echo "[2/7] Creating install directory at $INSTALL_DIR..."
mkdir -p "$INSTALL_DIR"

# Mirror the tree; --delete purges modules and bytecode dropped upstream.
# Safe: nothing writes into mcp_server/ at runtime (state lives in config.env and /var/log).
rsync -rltp --delete --delete-excluded \
  --exclude '__pycache__' --exclude '*.pyc' \
  mcp_server/ "$INSTALL_DIR/mcp_server/"
rsync -rltp main.py requirements.txt "$INSTALL_DIR/"
echo "  synced $(git rev-parse --short HEAD 2>/dev/null || echo 'unknown') -> $INSTALL_DIR"

# Python venv
echo "[3/7] Setting up Python virtual environment..."
python3 -m venv "$INSTALL_DIR/venv"

# Fail here, not on the first tool call, if the entry point or a synced module
# does not parse. -f recompiles over a stale root __pycache__ left by main.py.
"$INSTALL_DIR/venv/bin/python3" -m compileall -f -q \
  "$INSTALL_DIR/main.py" "$INSTALL_DIR/mcp_server"
"$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade pip
"$INSTALL_DIR/venv/bin/pip" install --quiet -r "$INSTALL_DIR/requirements.txt"
# Optional: run pip-audit if available (MAESTRO supply chain)
"$INSTALL_DIR/venv/bin/pip" install --quiet pip-audit 2>/dev/null && \
  "$INSTALL_DIR/venv/bin/pip-audit" 2>/dev/null || true

# pypdf document extraction (blueteam_pdf_extract) - HARD dependency, installed just
# above from requirements.txt (pypdf>=4.0,<7.0). Pure-Python, no torch, no model
# download: it is the only PDF path that works on a default install (MarkItDown is
# opt-in, Marker needs CPU torch). Text + /Info metadata only.
# NEVER install pypdf[image]: the extra pulls Pillow, which reopens the marker/surya
# pillow<11 conflict handled in the Marker block below. Fail fast here instead of on
# the first conversion.
if ! "$INSTALL_DIR/venv/bin/python3" -c "import pypdf; print('[.] pypdf', pypdf.__version__)"; then
  echo "[!] pypdf failed to import after install - check requirements.txt extras." >&2
  exit 1
fi

# TOON response_format (opt-in) - tiny pure-Python encoder from requirements.txt.
# Runtime-optional: a missing module makes that one tool call return an
# 'unavailable' JSON envelope, so warn instead of aborting the install.
"$INSTALL_DIR/venv/bin/python3" -c "import toon_format; print('[.] toon_format', toon_format.__version__)" \
  || echo "[!] toon_format not importable - response_format='toon' will degrade to an 'unavailable' error." >&2

# Reranker model bootstrap.
# ON by default: downloads BAAI/bge-reranker-base (~1.0 GB, MIT) into
# $INSTALL_DIR/rerank-cache and auto-generates the ONNX sha256 pin, so the
# installed server never needs runtime egress. Set BLUETEAM_RERANK_ENABLED=false
# in config.env BEFORE the first run to skip it (~1 GB download); the server then
# ranks lexically only.
# BLUETEAM_RERANK_MODEL must name a model in fastembed's OWN cross-encoder registry.
# Only six exist as of fastembed 0.8.0: BAAI/bge-reranker-base,
# Xenova/ms-marco-MiniLM-L-6-v2, Xenova/ms-marco-MiniLM-L-12-v2,
# jinaai/jina-reranker-v1-tiny-en, jinaai/jina-reranker-v1-turbo-en,
# jinaai/jina-reranker-v2-base-multilingual. BAAI/bge-reranker-v2-m3 is NOT one of
# them: naming it here fails the bootstrap below and the server refuses to start
# (RerankConfig.validate), never a silent downgrade to BM25. The only multilingual
# entry, jina-reranker-v2-base-multilingual, is CC-BY-NC-4.0 and excluded on licence
# grounds (PRD FR-50), which is why the default is bge-reranker-base despite its
# weak Indonesian scores. Runtime download is off by policy, so a model that is not
# cached AND pinned never loads: reranking reports 'unavailable:' and ranks lexically.
# BLUETEAM_RERANK_MODEL_PATH points at a VENDORED model directory already on disk
# (the snapshot_download layout: config.json + onnx/model.onnx + tokenizer files).
# When set, the bootstrap below verifies that layout and pins the ONNX instead of
# downloading anything: this is the vendor-and-pin deployment, and it is the only
# mode with no reachable download path at all. Reproduce the vendored dir with:
#   python3 -c "from huggingface_hub import snapshot_download as d; \
#     d(repo_id='madebyaris/rerank-indonesia', \
#       local_dir='rerank-cache/madebyaris-rerank-indonesia', \
#       allow_patterns=['onnx/*','*.json','*.model'], ignore_patterns=['runpod/*'])"
# Cross-encoders fastembed does not ship are registered at runtime from
# CUSTOM_RERANK_MODELS in mcp_server/core/rerank.py; set the model name here and
# the registration happens before startup validation reads the registry.
# Honors BLUETEAM_RERANK_* from config.env if present. On re-run it
# also syncs the RERANK block into .env (the file the systemd unit loads),
# which fixes the config.env-vs-.env mismatch on existing deployments.
CONFIG_FILE="$INSTALL_DIR/config.env"
ENV_FILE="$INSTALL_DIR/.env"
[[ -f "$CONFIG_FILE" ]] && source "$CONFIG_FILE" || true

# Marker document conversion (blueteam_document_convert) - OPTIONAL install.
# Enable with BLUETEAM_INSTALL_MARKER=1 (env or config.env). BLUETEAM_PREWARM_MARKER=1
# additionally downloads the surya models at install time (needs egress + disk).
#
# VERSION PINS ARE LOCKED - do not float. torch+torchvision must be a matching pair
# from the SAME CPU index (e.g. torch 2.14.x <-> torchvision 0.29.x). A mismatched
# pair makes torchvision's compiled _C extension fail to load; Marker's surya
# fast_layout subprocess then dies at import with "RuntimeError: operator
# torchvision::nms does not exist" and every conversion times out after 300s.
# numpy is capped <2 because numpy 2.x removed np.long (AttributeError inside
# surya/transformers). scikit-learn needs >=1.6.1 (marker-pdf==2.0.0 requires it)
# and <2; scipy <1.14 matches the verified prod stack.
# Verified stack on prod: marker-pdf 2.0.0, surya-ocr 0.22.1, torch 2.14.0+cpu,
# torchvision 0.29.0+cpu. surya 0.22 OCR also spawns the external llama-server
# binary (llama.cpp, NOT pip-installable) - install it on the host and set
# LLAMA_CPP_BINARY in the service env; see the check below.
if [[ "${BLUETEAM_INSTALL_MARKER:-0}" == "1" || "${BLUETEAM_INSTALL_MARKER:-0}" == "true" ]]; then
  echo "[+] Installing Marker document conversion (pinned CPU torch/torchvision)..."
  # pdfplumber (venv orphan / office-tooling transitive) floats Pillow to >=12.2,
  # disjoint with marker/surya's verified pillow<11 pin. Pin it to a release that
  # accepts pillow 10.4 first so the marker install resolves cleanly. If a package
  # hard-requires pdfplumber>=0.11.10, pip aborts here - that package cannot share
  # a venv with marker; move one of them to a separate venv.
  if "$INSTALL_DIR/venv/bin/pip" show pdfplumber >/dev/null 2>&1; then
    echo "[.] Pinning pdfplumber to a Pillow<11-compatible release (0.11.4)..."
    "$INSTALL_DIR/venv/bin/pip" install --quiet "pdfplumber==0.11.4"
  fi
  "$INSTALL_DIR/venv/bin/pip" install --quiet \
    "torch==2.14.0" "torchvision==0.29.0" \
    --index-url https://download.pytorch.org/whl/cpu
  "$INSTALL_DIR/venv/bin/pip" install --quiet \
    "marker-pdf==2.0.0" \
    "numpy<2" "scipy<1.14" "scikit-learn>=1.6.1,<2" "pillow<11"
  # Fail fast at install time instead of on first conversion: the torchvision
  # _C ABI check that a mismatched pair breaks (torch.ops.torchvision.nms).
  if ! "$INSTALL_DIR/venv/bin/python3" -c \
      "import torch, torchvision; torch.ops.torchvision.nms; print('torchvision ABI ok:', torch.__version__, torchvision.__version__)"; then
    echo "[!] torch/torchvision ABI mismatch after install. Fix the pinned pair in setup.sh and re-run." >&2
    exit 1
  fi
  # surya 0.22+ runs OCR (scanned pages) through a VLM backend that spawns the
  # external llama-server (llama.cpp) binary. Warn early instead of failing the
  # first OCR-needing conversion with 'SpawnError: llama-server binary not found'.
  if ! command -v llama-server >/dev/null 2>&1 && [[ -z "${LLAMA_CPP_BINARY:-}" ]]; then
    echo "[!] llama-server (llama.cpp) not found on PATH or LLAMA_CPP_BINARY. OCR conversion" >&2
    echo "    will fail until it is installed. Get the Linux x64 binary from" >&2
    echo "    https://github.com/ggml-org/llama.cpp/releases , symlink llama-server to" >&2
    echo "    /usr/local/bin, and set Environment=\"LLAMA_CPP_BINARY=/usr/local/bin/llama-server\"" >&2
    echo "    in blue-team-mcp.service." >&2
  fi
  if [[ "${BLUETEAM_PREWARM_MARKER:-0}" == "1" || "${BLUETEAM_PREWARM_MARKER:-0}" == "true" ]]; then
    echo "[+] Pre-warming Marker models (first conversion will be fast)..."
    "$INSTALL_DIR/venv/bin/python3" -c "from marker.models import create_model_dict; create_model_dict()"
  fi
else
  echo "[.] Marker document conversion SKIPPED (set BLUETEAM_INSTALL_MARKER=1 to enable)."
fi

# MarkItDown lightweight conversion (blueteam_markitdown_convert) - OPTIONAL.
# Enable with BLUETEAM_INSTALL_MARKITDOWN=1 (env or config.env). Pure-Python
# office/data -> markdown; no torch, no model downloads, no OCR. Local formats:
# pdf (digital text layer), docx, pptx, xlsx, xls, msg, html/htm, csv/json/xml.
# Scanned / image-only PDFs still need the Marker stack above.
if [[ "${BLUETEAM_INSTALL_MARKITDOWN:-0}" == "1" || "${BLUETEAM_INSTALL_MARKITDOWN:-0}" == "true" ]]; then
  echo "[+] Installing MarkItDown document conversion..."
  # Carry the same shared pins as the Marker block: pdfplumber or an unpinned
  # transitive can otherwise float Pillow to >=12 during this install and break
  # marker/surya at runtime (pillow 12.x is disjoint with their <11 pin).
  "$INSTALL_DIR/venv/bin/pip" install --quiet \
    "markitdown[pdf,docx,pptx,xlsx,xls,outlook]" \
    "pillow<11" "numpy<2" "scipy<1.14" "scikit-learn>=1.6.1,<2"
  # Fail fast at install time instead of on first conversion.
  if ! "$INSTALL_DIR/venv/bin/python3" -c "from markitdown import MarkItDown; MarkItDown(); print('MarkItDown ok')"; then
    echo "[!] MarkItDown failed to initialise after install." >&2
    exit 1
  fi
else
  echo "[.] MarkItDown conversion SKIPPED (set BLUETEAM_INSTALL_MARKITDOWN=1 to enable)."
fi

# Sigma rule conversion (blueteam_sigma_rule_convert) - OPTIONAL.
# Enable with BLUETEAM_INSTALL_SIGMA=1 (env or config.env). Pulls pySigma plus the
# OpenSearch backend, which transitively adds jq (cffi/libjq binding), diskcache,
# jinja2, pyparsing and requests (a second HTTP stack alongside httpx).
# Without it, Sigma authoring + validation still work; only conversion errors out.
# No model downloads and no network access at conversion time.
if [[ "${BLUETEAM_INSTALL_SIGMA:-0}" == "1" || "${BLUETEAM_INSTALL_SIGMA:-0}" == "true" ]]; then
  echo "[+] Installing pySigma + OpenSearch backend for Sigma conversion..."
  "$INSTALL_DIR/venv/bin/pip" install --quiet \
    "pysigma>=1.5,<2" "pySigma-backend-opensearch>=2,<3"
  # Fail fast at install time instead of on first conversion. The backend entry
  # point name is opensearch_lucene; a rename upstream must be caught here.
  if ! "$INSTALL_DIR/venv/bin/python3" -c "
from sigma.plugins import InstalledSigmaPlugins
assert 'opensearch_lucene' in InstalledSigmaPlugins.autodiscover().backends
print('pySigma ok')"; then
    echo "[!] pySigma backend opensearch_lucene missing after install." >&2
    exit 1
  fi
else
  echo "[.] Sigma conversion SKIPPED (set BLUETEAM_INSTALL_SIGMA=1 to enable)."
fi

# Alert-entity clustering (blueteam_alert_cluster / _assign) - OPTIONAL install.
# Enable with BLUETEAM_INSTALL_CLUSTER=1 (env or config.env). scikit-learn is the
# only new package: HDBSCAN is sklearn.cluster.HDBSCAN, no compiled extra.
# The feature vector comes from the 3-Sum aggregation the server already runs
# (16 MITRE tactic sums + 4 engine scores), so this path has no embedding model,
# no download and no GPU.
# scikit-learn is pinned to the same range as the Marker block on purpose: two
# blocks installing two different scikit-learns into one venv breaks marker-pdf.
if [[ "${BLUETEAM_INSTALL_CLUSTER:-0}" == "1" || "${BLUETEAM_INSTALL_CLUSTER:-0}" == "true" ]]; then
  echo "[+] Installing scikit-learn for alert-entity clustering..."
  "$INSTALL_DIR/venv/bin/pip" install --quiet "scikit-learn>=1.6.1,<2"
  # Fail fast at install time: without this the first fit answers 'unavailable'.
  if ! "$INSTALL_DIR/venv/bin/python3" -c \
      "from sklearn.cluster import HDBSCAN; HDBSCAN(); print('scikit-learn ok')"; then
    echo "[!] scikit-learn HDBSCAN unavailable after install." >&2
    exit 1
  fi
else
  echo "[.] Alert-entity clustering SKIPPED (set BLUETEAM_INSTALL_CLUSTER=1 to enable)."
fi

# Tactic-sequence forecasting (blueteam_tactic_forecast) OPTIONAL install.
# Enable with BLUETEAM_INSTALL_FORECAST=1 (env or config.env). The default
# Markov estimator is stdlib-only, so this flag only buys the CategoricalHMM
# (kind='hmm'). hmmlearn pulls scipy; the same Marker-pdf resolver constraints
# that bound the scikit-learn block apply, so enable both extras together only
# after a staging install resolves cleanly.
if [[ "${BLUETEAM_INSTALL_FORECAST:-0}" == "1" || "${BLUETEAM_INSTALL_FORECAST:-0}" == "true" ]]; then
  echo "[+] Installing hmmlearn for tactic-sequence forecasting (HMM estimator)..."
  "$INSTALL_DIR/venv/bin/pip" install --quiet "hmmlearn>=0.3.2,<0.4"
  # Fail fast at install time: without this the first kind='hmm' train answers 'unavailable'.
  if ! "$INSTALL_DIR/venv/bin/python3" -c \
      "from hmmlearn.hmm import CategoricalHMM; CategoricalHMM(n_components=2); print('hmmlearn ok')"; then
    echo "[!] hmmlearn CategoricalHMM unavailable after install." >&2
    exit 1
  fi
else
  echo "[.] Tactic forecasting HMM SKIPPED (Markov kind needs no extra; set BLUETEAM_INSTALL_FORECAST=1 for kind='hmm')."
fi

# Laya-Multilingual incident labeling (blueteam_laya_classify) - OPTIONAL install.
# Enable with BLUETEAM_INSTALL_LAYA=1 (env or config.env).
# One input is required, one is defaulted:
#   BLUETEAM_LAYA_PIP_SPEC    distribution to install; defaults to the version this repo
#                             is built against. A guessed name either installs nothing or
#                             installs an unrelated package that happens to share it.
#   BLUETEAM_LAYA_MODEL_PATH  the vendored weights directory (see the vendor block
#                             below); nothing is fetched from the hub here. This script
#                             validates and pins the tree, it never downloads it, because an
#                             unpinned fetch is the thing the pin exists to prevent. Vendor
#                             it first (as the install user):
#                               python3 -c "from huggingface_hub import snapshot_download as d; \
#                                 d(repo_id='convaiinnovations/laya-multilingual', local_dir='/opt/laya-models')"
#                             Use $INSTALL_DIR/venv/bin/python when huggingface_hub is only
#                             installed in the venv. A gated repo needs HF_TOKEN. Copy an
#                             existing tree with tar or `rsync -L`, never a symlink farm:
#                             `find -type f` below skips symlinks and would report an empty
#                             directory. The Hugging Face CLI is equivalent and validates the
#                             download itself (run inside the target directory):
#                               hf download convaiinnovations/laya-multilingual --local-dir ./
# torch comes from the CPU index only: the default wheel pulls CUDA, which is
# multi-GB on a host with no GPU and is the largest thing this block can get wrong.
if [[ "${BLUETEAM_INSTALL_LAYA:-0}" == "1" || "${BLUETEAM_INSTALL_LAYA:-0}" == "true" ]]; then
  LAYA_PIP_SPEC="${BLUETEAM_LAYA_PIP_SPEC:-laya==0.3.21}"
  echo "[+] Installing CPU torch + $LAYA_PIP_SPEC for Laya labeling..."
  "$INSTALL_DIR/venv/bin/pip" install --quiet torch \
    --index-url https://download.pytorch.org/whl/cpu
  "$INSTALL_DIR/venv/bin/pip" install --quiet "$LAYA_PIP_SPEC"
  # Import cost is the risk this catches. USE_TF/USE_FLAX stop transformers from
  # probing a framework Laya does not need; the server must still import it lazily.
  if ! USE_TF=0 USE_FLAX=0 "$INSTALL_DIR/venv/bin/python3" -c "import laya; print('laya ok')"; then
    echo "[!] 'import laya' failed after install. Installed: $LAYA_PIP_SPEC" >&2
    exit 1
  fi
else
  echo "[.] Laya labeling SKIPPED (set BLUETEAM_INSTALL_LAYA=1 to enable)."
fi

# SetFit incident labeling (blueteam_incident_label, backend=setfit) - OPTIONAL.
# Enable with BLUETEAM_INSTALL_SETFIT=1. Training happens once, offline, with
# scripts/train_setfit_labeler.py; this block installs only the CPU inference
# runtime. The trained tree is vendored and pinned exactly like Laya's: the same
# BLUETEAM_LAYA_MODEL_PATH / BLUETEAM_LAYA_MODEL_SHA256 variables carry either
# backend, so the vendor check below needs no second copy.
if [[ "${BLUETEAM_INSTALL_SETFIT:-0}" == "1" || "${BLUETEAM_INSTALL_SETFIT:-0}" == "true" ]]; then
  SETFIT_PIP_SPEC="${BLUETEAM_SETFIT_PIP_SPEC:-setfit>=1.1,<2}"
  echo "[+] Installing CPU torch + $SETFIT_PIP_SPEC for SetFit labeling..."
  "$INSTALL_DIR/venv/bin/pip" install --quiet torch \
    --index-url https://download.pytorch.org/whl/cpu
  # setfit imports datasets at module top level, and pyarrow 26.0.0 refuses numpy<2 at
  # import ("pyarrow requires NumPy 2.0 or newer") while declaring no numpy dependency,
  # so pip reports no conflict with the Marker pin. numpy/scipy keep scipy>=1.14 visible.
  "$INSTALL_DIR/venv/bin/pip" install --quiet \
    "$SETFIT_PIP_SPEC" "pyarrow<26" "numpy<2" "scipy<1.14"
  # Same import-cost probe as Laya: transformers is a transitive dependency and
  # probes TF/Flax unless the env stops it.
  if ! USE_TF=0 USE_FLAX=0 "$INSTALL_DIR/venv/bin/python3" -c "import setfit; print('setfit ok')"; then
    echo "[!] 'import setfit' failed after install. Installed: $SETFIT_PIP_SPEC" >&2
    exit 1
  fi
else
  echo "[.] SetFit labeling SKIPPED (set BLUETEAM_INSTALL_SETFIT=1 to enable)."
fi

# Non-fatal on purpose: the optional blocks share one venv and overlapping pins,
# and an orphan package from an earlier install reports a conflict that has nothing
# to do with this run. Print it, do not block the install on it.
if ! "$INSTALL_DIR/venv/bin/pip" check; then
  echo "[!] pip check reported conflicts above. Verify they do not touch the modules you rely on." >&2
fi

RERANK_ENABLED="${BLUETEAM_RERANK_ENABLED:-true}"
RERANK_MODEL="${BLUETEAM_RERANK_MODEL:-BAAI/bge-reranker-base}"
RERANK_CACHE="${BLUETEAM_RERANK_CACHE_PATH:-$INSTALL_DIR/rerank-cache}"
RERANK_MODEL_PATH="${BLUETEAM_RERANK_MODEL_PATH:-}"
RERANK_SHA="${BLUETEAM_RERANK_MODEL_SHA256:-}"
RERANK_NORMALIZE="${BLUETEAM_RERANK_NORMALIZE:-false}"
RERANK_VENDORED=""

# Vendored model: verify the layout and pin the ONNX. No download is attempted and
# the cache path is irrelevant, so this runs before the bootstrap and suppresses it.
if [[ -n "$RERANK_MODEL_PATH" && ( "$RERANK_ENABLED" == "true" || "$RERANK_ENABLED" == "1" || "$RERANK_ENABLED" == "yes" ) ]]; then
  VENDORED_ONNX="$RERANK_MODEL_PATH/onnx/model.onnx"
  if [[ ! -f "$VENDORED_ONNX" ]]; then
    echo "[!] BLUETEAM_RERANK_MODEL_PATH=$RERANK_MODEL_PATH has no onnx/model.onnx." >&2
    echo "    Vendor the snapshot layout (config.json + onnx/model.onnx + tokenizer files)." >&2
    echo "    The server's RerankConfig.validate() refuses to start on this layout too." >&2
    exit 1
  fi
  VENDORED_SHA=$(sha256sum "$VENDORED_ONNX" | awk '{print $1}')
  echo "[.] Vendored reranker model $RERANK_MODEL at $RERANK_MODEL_PATH (no download)."
  if [[ -n "$RERANK_SHA" ]]; then
    if [[ "$VENDORED_SHA" == "$RERANK_SHA" ]]; then
      echo "  BLUETEAM_RERANK_MODEL_SHA256 verified (matches the vendored ONNX)."
    else
      echo "  WARNING: BLUETEAM_RERANK_MODEL_SHA256 mismatch - vendored file hashes to $VENDORED_SHA."
      echo "  The server refuses to load that file: every rerank call reports"
      echo "  'unavailable: sha256 pin mismatch' and ranks lexically instead."
    fi
  else
    RERANK_SHA="$VENDORED_SHA"
    echo "  Generated BLUETEAM_RERANK_MODEL_SHA256=$VENDORED_SHA"
  fi
  RERANK_VENDORED="1"
fi

if [[ ( "$RERANK_ENABLED" == "true" || "$RERANK_ENABLED" == "1" || "$RERANK_ENABLED" == "yes" ) && -z "$RERANK_VENDORED" ]]; then
  mkdir -p "$RERANK_CACHE"
  echo "[.] Bootstrap reranker model $RERANK_MODEL (~1 GB, one time)..."
  # Resolve the EXACT ONNX file fastembed will load (same path the server's
  # pin check uses: fastembed _model_dir + registry model_file), so a
  # multi-snapshot cache can never pin the wrong file.
  ERR_LOG=$(mktemp)
  if RESOLVED_ONNX=$("$INSTALL_DIR/venv/bin/python3" - "$RERANK_MODEL" "$RERANK_CACHE" 2>"$ERR_LOG" << 'PYEOF'
import os, sys
from pathlib import Path
from fastembed.rerank.cross_encoder import TextCrossEncoder
model, cache = sys.argv[1], sys.argv[2]
# Check the registry BEFORE constructing the encoder: an unsupported name must not
# trigger a download attempt, and the operator needs the supported list, not a bare
# traceback. This is the failure an operator hits by setting bge-reranker-v2-m3.
supported = {m["model"]: m["model_file"] for m in TextCrossEncoder.list_supported_models()}
if model not in supported:
    sys.exit("BLUETEAM_RERANK_MODEL=%r is not in fastembed's cross-encoder registry. "
             "Supported: %s. Note BAAI/bge-reranker-v2-m3 is not one of them."
             % (model, ", ".join(sorted(supported))))
enc = TextCrossEncoder(model_name=model, cache_dir=cache, lazy_load=True)
model_file = supported[model]
# _model_dir lives on the INNER encoder (enc.model) in fastembed 0.5-0.8.
# the outer TextCrossEncoder does not expose it. Fall back to a glob only
# if the attribute is absent (future version tolerance).
inner = getattr(enc, "model", None)
mdir = getattr(inner, "_model_dir", None) if inner is not None else None
if mdir is not None:
    print(os.path.join(str(mdir), model_file))
else:
    cands = sorted(Path(cache).glob("**/snapshots/*/" + model_file))
    if cands:
        print(str(cands[0]))
PYEOF
  ); then
    if [[ -f "$RESOLVED_ONNX" ]]; then
      ACTUAL_SHA=$(sha256sum "$RESOLVED_ONNX" | awk '{print $1}')
      echo "  Reranker model ready: $RESOLVED_ONNX"
      if [[ -n "$RERANK_SHA" ]]; then
        if [[ "$ACTUAL_SHA" == "$RERANK_SHA" ]]; then
          echo "  BLUETEAM_RERANK_MODEL_SHA256 verified (matches cached ONNX)."
        else
          echo "  WARNING: BLUETEAM_RERANK_MODEL_SHA256 mismatch - cached file hashes to $ACTUAL_SHA."
          echo "  The server refuses to load that file: every rerank call reports"
          echo "  'unavailable: sha256 pin mismatch' and ranks lexically instead."
        fi
      else
        RERANK_SHA="$ACTUAL_SHA"
        echo "  Generated BLUETEAM_RERANK_MODEL_SHA256=$ACTUAL_SHA"
      fi
    else
      echo "  WARNING: fastembed resolved $RESOLVED_ONNX but the file is missing."
    fi
  else
    echo "  Reranker model bootstrap skipped:"
    tail -3 "$ERR_LOG" 2>/dev/null | sed 's/^/    /' || true
    echo "  The server needs either a bootstrapped cache or BLUETEAM_RERANK_MODEL_SHA256="
    echo "  unset, otherwise the first rerank call reports 'unavailable:' and ranks lexically."
  fi
  rm -f "$ERR_LOG"
else
  echo "  Reranker disabled (BLUETEAM_RERANK_ENABLED=false) - skipping model bootstrap."
fi

# Embedding model bootstrap (local case RAG: blueteam_rag_ingest/_query/_fp_validate).
# Same contract as the reranker block above: honors BLUETEAM_RAG_* from config.env,
# downloads the model, auto-generates BLUETEAM_RAG_MODEL_SHA256 when unset.
# Why this block is load-bearing: the RAG tools build the embedder with
# local_files_only=True unless BLUETEAM_RAG_ALLOW_DOWNLOAD=true. On a fresh host
# with no cache, every ingest silently stores nothing and every query returns
# "unavailable: model load failed" - which reads as "no similar cases exist".
# Downloading here is what makes the no-runtime-egress default workable.
RAG_ENABLED="${BLUETEAM_RAG_ENABLED:-false}"
RAG_MODEL="${BLUETEAM_RAG_MODEL:-BAAI/bge-small-en-v1.5}"
RAG_CACHE="${BLUETEAM_RAG_CACHE_PATH:-$INSTALL_DIR/rag-cache}"
RAG_DB="${BLUETEAM_RAG_DB:-$INSTALL_DIR/rag.db}"
RAG_SHA="${BLUETEAM_RAG_MODEL_SHA256:-}"
if [[ "$RAG_ENABLED" == "true" || "$RAG_ENABLED" == "1" || "$RAG_ENABLED" == "yes" ]]; then
  # RAG_DB cannot be empty here: the :- expansion above substitutes the default on
  # an unset OR empty value, so this script always provisions a concrete path. That
  # is why the server's "enabled with no DB" ConfigurationError should never fire on
  # an install done through setup.sh - it guards hand-edited env files.
  mkdir -p "$RAG_CACHE"
  RAG_DB_DIR="$(dirname "$RAG_DB")"
  if ! mkdir -p "$RAG_DB_DIR" 2>/dev/null || [[ ! -w "$RAG_DB_DIR" ]]; then
    echo "[!] $RAG_DB_DIR is not writable - blueteam_rag_ingest will fail." >&2
  fi
  # Resolve the EXACT ONNX file fastembed will load (same path the server's pin
  # check uses: fastembed _model_dir + registry model_file), so a multi-snapshot
  # cache can never pin the wrong file. No local_files_only here: this is the one
  # place a download is allowed, so the operator can generate a pin from it.
  ERR_LOG=$(mktemp)
  if RESOLVED_ONNX=$("$INSTALL_DIR/venv/bin/python3" - "$RAG_MODEL" "$RAG_CACHE" 2>"$ERR_LOG" << 'PYEOF'
import os, sys
from pathlib import Path
from fastembed import TextEmbedding
model, cache = sys.argv[1], sys.argv[2]
emb = TextEmbedding(model_name=model, cache_dir=cache, lazy_load=True)
model_file = next(m["model_file"] for m in TextEmbedding.list_supported_models()
                  if m["model"] == model)
# _model_dir lives on the INNER onnx encoder (emb.model), not the outer
# TextEmbedding wrapper - same shape as TextCrossEncoder in the reranker block.
# Fall back to a glob only if the attribute is absent (future version tolerance).
inner = getattr(emb, "model", None)
mdir = getattr(inner, "_model_dir", None) if inner is not None else None
if mdir is not None:
    print(os.path.join(str(mdir), model_file))
else:
    cands = sorted(Path(cache).glob("**/snapshots/*/" + model_file))
    if cands:
        print(str(cands[0]))
PYEOF
  ); then
    if [[ -f "$RESOLVED_ONNX" ]]; then
      ACTUAL_SHA=$(sha256sum "$RESOLVED_ONNX" | awk '{print $1}')
      echo "  RAG embedder ready: $RESOLVED_ONNX"
      if [[ -n "$RAG_SHA" ]]; then
        if [[ "$ACTUAL_SHA" == "$RAG_SHA" ]]; then
          echo "  BLUETEAM_RAG_MODEL_SHA256 verified (matches cached ONNX)."
        else
          echo "  WARNING: BLUETEAM_RAG_MODEL_SHA256 mismatch - cached file hashes to $ACTUAL_SHA."
          echo "  The server will refuse to load the model and the RAG tools will report"
          echo "  'unavailable'; regenerate the pin with sha256sum if the model was updated."
        fi
      else
        RAG_SHA="$ACTUAL_SHA"
        echo "  Generated BLUETEAM_RAG_MODEL_SHA256=$ACTUAL_SHA"
      fi
      echo "  Corpus DB: $RAG_DB (created on first blueteam_rag_ingest; written 0600)"
    else
      echo "  WARNING: fastembed resolved $RESOLVED_ONNX but the file is missing."
    fi
  else
    echo "  Embedding model bootstrap skipped:"
    tail -3 "$ERR_LOG" 2>/dev/null | sed 's/^/    /' || true
    echo "  blueteam_rag_* will report 'unavailable: model load failed' until the"
    echo "  model is in $RAG_CACHE, or BLUETEAM_RAG_ALLOW_DOWNLOAD=true is set."
  fi
  rm -f "$ERR_LOG"
else
  echo "  RAG disabled (BLUETEAM_RAG_ENABLED=false) - skipping embedding model bootstrap."
fi

# Laya model: vendored only, never fetched at label time.
# The pin is a sha256 over the tree, built from RELATIVE paths so moving the
# directory does not invalidate it. Rule: one line per file, '<hex>  <relpath>',
# files sorted by relpath, sha256 of that text. The same rule lives in
# mcp_server/label/backends.py::_tree_sha256 and has to reproduce it exactly or
# every load fails the comparison.
LAYA_ENABLED="${BLUETEAM_LAYA_ENABLED:-false}"
LAYA_MODEL_PATH="${BLUETEAM_LAYA_MODEL_PATH:-}"
LAYA_SHA="${BLUETEAM_LAYA_MODEL_SHA256:-}"
# Neutral for the Laya and SetFit checkpoints (neither is calibrated and both
# return an already-softmaxed distribution), sharpening for the onnx cosine
# softmax. An explicit BLUETEAM_LAYA_TEMPERATURE always wins.
LAYA_TEMPERATURE="${BLUETEAM_LAYA_TEMPERATURE:-}"
if [[ -z "$LAYA_TEMPERATURE" ]]; then
  if [[ "${BLUETEAM_LAYA_BACKEND:-onnx}" == "laya" || "${BLUETEAM_LAYA_BACKEND:-onnx}" == "setfit" ]]; then LAYA_TEMPERATURE=1.0; else LAYA_TEMPERATURE=0.05; fi
fi
if [[ -n "$LAYA_MODEL_PATH" ]]; then
  if [[ ! -d "$LAYA_MODEL_PATH" ]]; then
    echo "[!] BLUETEAM_LAYA_MODEL_PATH=$LAYA_MODEL_PATH is not a directory." >&2
    exit 1
  fi
  if [[ -z "$(find "$LAYA_MODEL_PATH" -type f -print -quit)" ]]; then
    echo "[!] BLUETEAM_LAYA_MODEL_PATH=$LAYA_MODEL_PATH is empty - vendor the weights first." >&2
    echo "    Hub repo: convaiinnovations/laya-multilingual" >&2
    exit 1
  fi
  VENDORED_LAYA_SHA=$(cd "$LAYA_MODEL_PATH" && find . -type f -printf '%P\0' | LC_ALL=C sort -z | \
    xargs -0 sha256sum | sha256sum | awk '{print $1}')
  echo "[.] Vendored labeler model at $LAYA_MODEL_PATH (no download)."
  if [[ -n "$LAYA_SHA" ]]; then
    if [[ "$VENDORED_LAYA_SHA" == "$LAYA_SHA" ]]; then
      echo "  BLUETEAM_LAYA_MODEL_SHA256 verified (matches the vendored tree)."
    else
      echo "  WARNING: BLUETEAM_LAYA_MODEL_SHA256 mismatch - the vendored tree hashes to $VENDORED_LAYA_SHA."
      echo "  The server refuses to load those weights: labels stay 'unavailable'."
    fi
  else
    LAYA_SHA="$VENDORED_LAYA_SHA"
    echo "  Generated BLUETEAM_LAYA_MODEL_SHA256=$LAYA_SHA"
  fi
else
  echo "[.] Labeler model not vendored (BLUETEAM_LAYA_MODEL_PATH unset) - labeling stays unavailable."
fi

# Config file for environment variables
CONFIG_FILE="$INSTALL_DIR/config.env"

# The template is generated on every run so an existing config.env can be
# merged with new parameters without overwriting operator values.
config_template() {
  cat << 'CONFIGEOF'
# Blue Team MCP - Environment Variables

# Threat intelligence (optional)
# export THREATFOX_API_KEY="your_key"     # free key: https://threatfox.abuse.ch/api
# export OTX_API_KEY="your_key"           # free key: https://otx.alienvault.com/api
# export URLHAUS_API_KEY="your_key"        # optional key: https://urlhaus.abuse.ch/api/
# export ABUSEIPDB_API_KEY="your_key"     # https://www.abuseipdb.com
# Reporting is an external write, off by default. This list only adds ranges to the
# always-excluded RFC 1918 set; it filters from_alerts harvesting, not explicit srcips.
# Policy: SECURITY.md §4.1f.
# Response headers override this; the reserve keeps interactive capacity.
# export BLUETEAM_ABUSEIPDB_REPORTING_ENABLED="false"
# export BLUETEAM_ABUSEIPDB_EXCLUDE=""          # comma-separated IPs/CIDRs added to the harvest exclusion
# export BLUETEAM_ABUSEIPDB_REPORT_MIN_INTERVAL="1.0"
# export BLUETEAM_ABUSEIPDB_REPORT_MAX_PER_CALL="50"
# export BLUETEAM_ABUSEIPDB_PLAN="premium"         # premium: /16 check-block; standard: /24; invalid -> standard
#                                              # IPv6 check-block is /112 or narrower on either plan (local bound)
# export BLUETEAM_ABUSEIPDB_QUOTA_RESERVE="100"    # refuse before transport at the observed limit
# export BLUETEAM_ABUSEIPDB_BOOTSTRAP_CONCURRENCY="1"  # in-flight limit before the first quota header
# export BLUETEAM_ABUSEIPDB_BOOTSTRAP_BUDGET="5"       # cumulative per-endpoint/per-process before the first header; headerless does not restore
# export ABUSEIPDB_CACHE_TTL="900"
# export VIRUSTOTAL_API_KEY="your_key"    # https://www.virustotal.com
# Budget 0 means closed: startup creates no state, missing or policy-mismatched state
# fails closed, and an expired window renews only when AUTO_REARM is true.
# Public API terms allow noncommercial use only. Policy: SECURITY.md §4.1g.
# export BLUETEAM_VIRUSTOTAL_BUDGET="0"
# export BLUETEAM_VIRUSTOTAL_BUDGET_HOURS="8"
# export BLUETEAM_VIRUSTOTAL_AUTOINIT="true"   # requires BUDGET > 0; the wrapper enables it when armed
# export BLUETEAM_VIRUSTOTAL_AUTO_REARM="true"  # renew an expired window; false = operator rearm only
# export BLUETEAM_VIRUSTOTAL_IOC_SHARING="false" # opt-in: true sends verified attacker IOCs to VirusTotal
# export BLUETEAM_EXTERNAL_ENRICHMENT="false"    # opt-in: true allows outbound provider lookups
# export BLUETEAM_VIRUSTOTAL_ATTRIBUTION_EXCLUDE=""  # IPs/CIDRs never sent to VirusTotal (CDN, WAF, NAT)
# export BLUETEAM_VIRUSTOTAL_STATE="/var/log/blue-team-mcp/virustotal_quota.db"
# export VIRUSTOTAL_ALLOWED_HOSTS="www.virustotal.com"
# export VIRUSTOTAL_MAX_RESPONSE_BYTES="2000000"
# export VIRUSTOTAL_CACHE_TTL="3600"
# export VIRUSTOTAL_RATE_PER_MINUTE="4"
# export VIRUSTOTAL_DAILY_LIMIT="500"
# export CROWDSEC_API_KEY="your_key"      # free tier: https://www.crowdsec.net/en/user/profile
# export RAPIDAPI_KEY="your_key"           # https://rapidapi.com. All products share ONE 100/month pool
#   The RapidAPI budget is fail-closed: leave BLUETEAM_RAPIDAPI_BUDGET at 0 for normal
#   operation and raise it only for a live incident window. Scheduled reports run without it.
# export BLUETEAM_RAPIDAPI_BUDGET="0"          # requests armed for an incident window (0 = refuse everything)
# export BLUETEAM_RAPIDAPI_BUDGET_HOURS="8"    # the window expires on its own after N hours (one shift)
# export BLUETEAM_RAPIDAPI_MONTHLY_CAP="100"   # account-wide hard limit, shared by every product
# export BLUETEAM_RAPIDAPI_RAW_WHOIS="true"    # blueteam_ip_intel_bulk keeps the provider's WHOIS verbatim
# export BLUETEAM_RAPIDAPI_MIN_INTERVAL="0.25" # seconds between RapidAPI requests; set 7.0 where the plan allows one lookup per 7s
#                                             # for abuse escalation; "false" allowlists it.
# export HUDSONROCK_API_KEY="your_key"      # https://cavalier.hudsonrock.com (stealer-log check)
# export NETRA_API_KEY="your_key"         # You should MoU to TangerangKota-CSIRT for secret api key.:)
# export NETRA_VERIFY_SSL="false"         # set to "true" for production / trusted CA
# export NETRA_MIN_INTERVAL="30"          # seconds between Netra lookups (outbound rate limit)

# CVE enrichment (optional - all tools work without keys, at lower rate limits)
# export NVD_API_KEY="your_key"            # free: https://nvd.nist.gov/developers/request-an-api-key (5->50 req/30s)
# export GITHUB_TOKEN="your_token"         # optional: enables Nuclei PoC code-search + higher GitHub rate limit

# Argus Threat Intelligence (optional, TangerangKota-CSIRT)
# export ARGUS_API_KEY="your_key"         # You should MoU to TangerangKota-CSIRT for secret api key.:)
# export ARGUS_BASE_URL="http://<host>:<port>/lookup-jobs"  # full endpoint
# export ARGUS_VERIFY_SSL="false"         # set to "true" for production / trusted CA
# export ARGUS_MIN_INTERVAL="30"          # seconds between Argus lookups (outbound rate limit)

# GreyNoise Community: no API key needed; greynoise_ip_context works out of the box.
# NetAPI: no API key needed; the aggregate checks IPv4 and domains (30/min, 1,000/day; CC BY 4.0).

# MISP threat intelligence (optional, your own sharing instance, READ-ONLY key)
# export MISP_URL="https://misp.example.go.id"     # no trailing slash
# export MISP_API_KEY="your_readonly_key"          # MISP > Administration > List Users, or your profile
# export MISP_VERIFYCERT="true"                    # "false" only for a self-signed internal cert
# export MISP_CACHE_TTL="900"                      # seconds; successful restSearch responses only
# export MISP_MIN_INTERVAL="1"                     # seconds between any two MISP requests
# export MISP_MAX_CONCURRENT="2"                   # in-flight requests
# export MISP_TIMEOUT="20"                         # per-request budget in seconds
# NOTE: setting MISP_URL without MISP_API_KEY stops the server at startup (ConfigurationError).
# No MISP-specific pip package is needed; the tool uses the shared httpx pool.

# External API Base URLs (defaults shown; override for self-hosted mirrors or proxies)
# export GREYNOISE_BASE_URL="https://api.greynoise.io/v3/community"
# export NETAPI_BASE_URL="https://netapi.com/api-json/"
# export CROWDSEC_BASE_URL="https://cti.api.crowdsec.net"
# export THREATFOX_BASE_URL="https://threatfox-api.abuse.ch/api/v1/"
# export OTX_BASE_URL="https://otx.alienvault.com"
# export ABUSEIPDB_BASE_URL="https://api.abuseipdb.com/api/v2"
# export VIRUSTOTAL_BASE_URL="https://www.virustotal.com/api/v3"  # HTTPS, port 443, host in VIRUSTOTAL_ALLOWED_HOSTS, path /api/v3
# export NETRA_BASE_URL="https://netra.fbi.gov:8013/api/v1"
# export RDAP_BASE_URL="https://rdap.org"
# export CRTSH_BASE_URL="https://crt.sh"
# export URLHAUS_BASE_URL="https://urlhaus-api.abuse.ch/v1/"
# export HUDSONROCK_BASE_URL="https://cavalier.hudsonrock.com/api/json/v2"  # stealer-log check
# offensive.agency needs no key. Optional tuning:
# export OFFENSIVE_AGENCY_CACHE_TTL="21600"
# export OFFENSIVE_AGENCY_MAX_RESPONSE_BYTES="2000000"

# Caching TTLs (seconds, defaults shown)
# export CROWDSEC_CACHE_TTL="900"
# export THREATFOX_CACHE_TTL="900"
# export OTX_CACHE_TTL="1800"
# export URLHAUS_CACHE_TTL="1800"
# export RAPIDAPI_CACHE_TTL="604800"      # 7 days: the binding limit is 100 requests/month, not staleness
# export BLUETEAM_RAPIDAPI_CACHE="/var/log/blue-team-mcp/rapidapi_state.jsonl"  # cache + budget counter, survives a restart
# export BLUETEAM_INDEXER_CACHE_TTL="30"     # dedupe identical Indexer aggregations within N seconds; 0 = off
# export BLUETEAM_GRAPH_CACHE_TTL="60"       # attack-graph cache TTL in seconds
# export BLUETEAM_CMDB_FILE="/var/log/blue-team-mcp/cmdb_inventory.json"
# export BLUETEAM_STIX_CACHE="/var/log/blue-team-mcp/mitre_enterprise_attack.json"  # MITRE ATT&CK STIX bundle cache

# MCP transport (optional, default: stdio for SSH usage)
# Uncomment one for a remote HTTP service:
# export MCP_TRANSPORT="streamable_http"
# export MCP_HOST="0.0.0.0"
# export MCP_PORT="8000"

# Inbound auth for remote HTTP (REQUIRED when MCP_HOST is not 127.0.0.1)
# Generate: python3 -c "import secrets; print('btm_' + secrets.token_urlsafe(32))"
# export MCP_API_KEY="btm_<43-char-base64>"
# export MCP_API_KEY_SCOPES="wazuh:read wazuh:write"   # default: wazuh:read (read-only)

# Inbound HTTP hardening (optional, streamable_http only)
# export BLUETEAM_HTTP_RATE_LIMIT="60"          # sliding-window requests/min per client IP; 0 = disabled
# export BLUETEAM_ALLOWED_ORIGINS="https://app.example.com"  # comma-separated exact Origins; loopback always allowed

# Logging level: DEBUG, INFO (default), WARNING, ERROR
# export LOG_LEVEL="INFO"

# Wazuh SIEM (optional)
# export WAZUH_API_URL="https://192.168.1.180:55000"
# export WAZUH_API_USER="wazuh-wui"
# export WAZUH_API_PASSWORD="MyS3cr37P450r.*-"
# export WAZUH_API_VERIFY_SSL="true"   # TLS verification ON by default; disable only for self-signed labs

# Wazuh Indexer / OpenSearch (optional - for HYDRA-DC Windows events, port 9200)
# export WAZUH_INDEXER_URL="https://192.168.1.180:9200"
# export WAZUH_INDEXER_USER="admin"
# export WAZUH_INDEXER_PASSWORD="your_indexer_password"
# export WAZUH_INDEXER_VERIFY_SSL="true"  # TLS verification ON by default; disable only for self-signed labs

# Tool gating (optional, hide write tools or specific categories/tools)
# export WAZUH_READ_ONLY="false"                     # true = block write tools
# export WAZUH_DISABLED_CATEGORIES="host_forensics"  # comma-separated categories
# export WAZUH_DISABLED_TOOLS="tool_name_1,tool_name_2"

# Performance & Response Limits
# export BLUETEAM_CHARACTER_LIMIT="100000"       # max chars per tool response before truncation
# export BLUETEAM_MAX_INPUT_FILE_MB="1024"       # max size per document file (parsing tools + PDF RAG ingest)
# export HTTP_TIMEOUT="30"                       # seconds per upstream request (Netra is pinned at 90s)
# export WAZUH_INDEXER_MAX_SIZE="10000"          # max documents per page in Wazuh Indexer search

# Reranker (two-stage retrieval: BM25 -> cross-encoder rerank, ON at the subsystem level)
# export BLUETEAM_RERANK_ENABLED="true"           # ON by default. Per-tool default differs: semantic_search/rag_query rerank, prompt_route does NOT (BM25 beat both cross-encoders on the 22-prompt harness, 13/22 vs 9/22)
# export BLUETEAM_RERANK_MODEL="BAAI/bge-reranker-base"   # any fastembed registry model, or one from CUSTOM_RERANK_MODELS; bge-reranker-v2-m3 is NOT loadable
#   WARNING: this setting is PROCESS-WIDE, so swapping it also swaps the model behind blueteam_semantic_search
#   and blueteam_rag_query, which rerank by default over English corpora. madebyaris/rerank-indonesia is an
#   Indonesian cross-encoder measured at 0/6 on English routing; treat it as a bench-only experiment
#   (tests/bench_rerank_routing.py --model ... --model-path ...) unless those two tools are measured too.
# export BLUETEAM_RERANK_MODEL_PATH=""            # vendored model dir (config.json + onnx/model.onnx + tokenizer). Set = no download path, ever
# export BLUETEAM_RERANK_CACHE_PATH="/opt/blue-team-mcp/rerank-cache"   # model weights dir (offline after bootstrap)
# export BLUETEAM_RERANK_MAX_CANDIDATES="100"     # hard cap for rerank candidate fan-out (all retrieval callers)
# export BLUETEAM_RERANK_MODEL_SHA256=""          # optional: pin ONNX model SHA-256 (supply-chain integrity)
# export BLUETEAM_RERANK_ALLOW_DOWNLOAD="false"   # false = runtime load is local_files_only; setup.sh is the bootstrap path
# export BLUETEAM_RERANK_NORMALIZE="false"        # false = the raw logit is the sort key. true = rescale to [0,1] then fuse with the lexical leg,
#   which lets blueteam_rag_query's vector_weight reorder the result. Fusion path only: a caller that does not
#   fuse, such as blueteam_rag_fp_validate, keeps raw logits and its min_rerank_score floor keeps its units. Measure before flipping.

# Local case RAG (opt-in; retrieval over cases / confirmed false positives / IR playbooks)
# Enabling this REQUIRES an absolute BLUETEAM_RAG_DB - the server refuses to start without one.
# export BLUETEAM_RAG_ENABLED="false"             # true = enable blueteam_rag_ingest/_query/_fp_validate
# export BLUETEAM_RAG_DB="/opt/blue-team-mcp/rag.db"   # SQLite corpus; holds UNREDACTED analyst notes (0600)
# export BLUETEAM_RAG_MODEL="BAAI/bge-small-en-v1.5"
# export BLUETEAM_RAG_CACHE_PATH="/opt/blue-team-mcp/rag-cache"   # embedding weights (offline after bootstrap)
# export BLUETEAM_RAG_ALLOW_DOWNLOAD="false"      # false = local_files_only; never reaches HuggingFace at runtime
# export BLUETEAM_RAG_MAX_CANDIDATES="100"        # stage-1 recall (wide net)
# export BLUETEAM_RAG_TOP_K="10"                  # stage-3 results after rerank (high precision)
# export BLUETEAM_RAG_MAX_CHUNKS="50000"          # corpus ceiling; rejections are reported, not swallowed
# export BLUETEAM_RAG_CHUNK_CHARS="1200"           # chunk size in runes
# export BLUETEAM_RAG_CHUNK_OVERLAP="200"         # carried-back runes; clamped to chunk_chars/2 at runtime
# export BLUETEAM_RAG_CHUNK_STRATEGY="sentences"  # sentences | paragraphs | length (length = pre-chunker sliding window)
# export BLUETEAM_RAG_VECTOR_WEIGHT="1.0"         # 1.0 = vector-only ranking. Below 1.0 blends the term-weighted
#                                                 # lexical score (core/term_sim.py); RAGFlow's default is 0.3
# export BLUETEAM_RAG_MODEL_SHA256=""             # optional: pin ONNX model SHA-256 (supply-chain integrity)
# export BLUETEAM_RAG_PARENT_CHILD="false"        # false = every row is a matchable chunk. true = a chunked document gets a parent
#                                                 # row holding its whole text; children are matched, the parent is returned. Needs a re-ingest.
# export BLUETEAM_RAG_QUERY_NORMALIZE="false"     # true = NFKC the query before retrieval, so a pasted full-width indicator can match.
#                                                 # NFKC is a no-op for ASCII, so false is byte-identical to the raw-query path.

# Forensic Mode (ADMIN GATE, off by default)
# export BLUETEAM_ALLOW_UNTRUNCATED="false"

# Tier-2 forensic bypass: raw (unmasked) data to disk via blueteam_wazuh_export (HUMAN ONLY)
# export BLUETEAM_ALLOW_FORENSIC_BYPASS="false"
# export BLUETEAM_FORENSIC_TOKEN="change-me-per-deployment"   # change this adjust based on your server prods
# Tier-1b identity reveal (reveal_identities=true), needs BLUETEAM_FORENSIC_TOKEN:
# unmasks identity fields for one call.
# export BLUETEAM_ALLOW_IDENTITY_REVEAL="false"
# export BLUETEAM_EXPORT_RETENTION_DAYS="7"     # auto-prune export_*.jsonl older than N days; 0 = keep forever

# Sangfor Blocklist Integration (optional, set SANGFOR_BLOCKLIST_TOKEN to enable sangfor_blocklist_* tools)
# URL must point directly at the /blocklist endpoint. sangfor_blocklist_list POSTs a JSON
# body {date_start, date_end, limit, offset, ip} to this exact URL (ip key omitted when no IP filter).
# export SANGFOR_BLOCKLIST_URL="http://sangfor.local:8088/blocklist"
# export SANGFOR_BLOCKLIST_TOKEN="your_sangfor_bearer_token"
# export SANGFOR_BLOCKLIST_TIMEOUT="15"
# export SANGFOR_BLOCKLIST_VERIFY_SSL="false"   # set to "true" for production / trusted CA
# export SANGFOR_MIN_INTERVAL="5"                # seconds between Sangfor lookups (outbound rate limit)

# Data masking
# export BLUETEAM_REDACT_EMAILS="true"
# export BLUETEAM_REDACT_PII="true"
# export BLUETEAM_REDACT_DOMAINS="true"
# export BLUETEAM_REDACT_LOCATIONS="true"

# Redaction policy: full | protect_victim (default) | raw
# export BLUETEAM_REDACTION_POLICY="protect_victim"

# Owned domains for Tier-1 forensic unmasking (reveal_owned=true), comma-separated
# export BLUETEAM_OWNED_DOMAINS="tangerangkota.go.id"   # change this, use comma to multiple domain names
# export BLUETEAM_ALLOW_RUNTIME_DOMAINS="false"   # allow blueteam_set_owned_domains at runtime

# Forensic email/path hashing salt (change per deployment)
# export BLUETEAM_REDACT_SALT="change-me-per-deployment"

# Server identity (optional, use lowercase to avoid LLM casing mismatches)
# export BLUE_TEAM_MCP_SERVER_NAME="blue_team_mcp"

# audit and limits (optional)
# export BLUETEAM_INVESTIGATION_HISTORY="/var/log/blue-team-mcp/investigation_history.jsonl"
# export BLUETEAM_INVESTIGATION_HISTORY_MAX_ENTRIES="10000"
# export BLUETEAM_EXPORT_DIR="/var/log/blue-team-mcp/exports"
# STIX 2.1 egress: the only path that shares indicators OUT of the perimeter (off by default)
# export BLUETEAM_STIX_EGRESS_ENABLED="false"      # "true" allows blueteam_stix_export to write a bundle
# export BLUETEAM_STIX_IDENTITY_NAME="TangerangKota CSIRT"   # producer Identity, required once egress is on
# export BLUETEAM_STIX_IDENTITY_SECTORS="government"         # comma-separated STIX sectors
# export BLUETEAM_STIX_IDENTITY_CONTACT="csirt@example.go.id" # contact the peer CSIRT should use
# export BLUETEAM_STIX_DEFAULT_TLP="AMBER"         # WHITE | GREEN | AMBER | RED
# export BLUETEAM_STIX_NAMESPACE=""                # optional UUIDv5 namespace shared with a peer
# export BLUETEAM_STIX_MARKINGS_FILE=""            # optional JSON: extra marking-definitions (TLP:CLEAR, TLP:AMBER+STRICT)
# export MITRE_ATTACK_STIX="https://raw.githubusercontent.com/mitre-attack/attack-stix-data/refs/heads/master/enterprise-attack/enterprise-attack.json"  # public repo mitre attack
# export BLUETEAM_AUDIT_LOG="/var/log/blue-team-mcp/audit.log"
# export BLUETEAM_RATE_LIMIT="0"

# IOC lifecycle & attacker registry persistence
# export BLUETEAM_IOC_STORE="/var/log/blue-team-mcp/ioc_store.jsonl"
# export BLUETEAM_IOC_STORE_MAX="50000"
# export BLUETEAM_IOC_STORE_TTL="7776000"   # 90 days; oldest entries with negligible decay are pruned
# export BLUETEAM_ATTACKER_REGISTRY="/var/log/blue-team-mcp/attacker_registry.jsonl"
# export BLUETEAM_ATTACKER_REGISTRY_TTL="604800"  # 7 days
# export BLUETEAM_ATTACKER_REGISTRY_MAX="10000"
# export BLUETEAM_FALSE_POSITIVE_KB="/var/log/blue-team-mcp/false_positive_kb.jsonl"
# export BLUETEAM_FALSE_POSITIVE_TTL="2592000"  # 30 days; FP suppression TTL
# export BLUETEAM_FALSE_POSITIVE_MAX="5000"

# Case management (blueteam_case_*) and attack-graph campaign snapshots
# export BLUETEAM_CASE_STORE="/var/log/blue-team-mcp/cases.jsonl"
# export BLUETEAM_CASE_MAX="500"                       # max cases retained (oldest pruned)
# export BLUETEAM_CAMPAIGN_SNAPSHOTS="/var/log/blue-team-mcp/campaign_snapshots.jsonl"  # attack_graph diffs between runs
# export BLUETEAM_AUTO_PROMOTE_IPS="false"            # true = auto-register high-confidence cluster IPs; off by default (human review)

# LangGraph workflow persistence (opt-in)
# export BLUETEAM_LANGGRAPH_DB="/var/log/blue-team-mcp/langgraph.db"  # unset (default) = per-run threads held in memory; set = durable subject-keyed threads
# export BLUETEAM_LANGGRAPH_NODE_TIMEOUT="120"  # seconds, per-node timeout

# Investigation memory (opt-in): subject-scoped prior analyst decisions
# export BLUETEAM_MEM_ENABLED="true"                        # no effect until a path is set
# export BLUETEAM_MEM_DB="/var/log/blue-team-mcp/memory.db"  # absolute path; deliberately not defaulted
# export BLUETEAM_MEM_MAX_UNITS_PER_SUBJECT="50"            # write-time cap, no eviction
# export BLUETEAM_MEM_TTL="7776000"                        # 90 days from the last confirmation; 0 = never expire

# Result memory (opt-in, separate switch): cached tool results plus the analyses built
# from them. Both switches share BLUETEAM_MEM_DB. Turning this on does not by itself
# populate anything: a tool must declare its result cacheable, and read tools answer
# "disabled" or "empty" until one does.
# export BLUETEAM_MEMO_ENABLED="true"
# export BLUETEAM_DATA_NAMESPACE="wazuh-prod"              # REQUIRED with memo: names the cluster whose data answers the query, no hostname fallback
# export BLUETEAM_TENANT_ID="default"                      # partition dimension
# export BLUETEAM_MEMO_TTL_SECONDS="300"                   # snapshot retention; 0 is rejected at startup, the rows would be born expired
# export BLUETEAM_ANALYSIS_TTL_SECONDS="7776000"           # stored analyses, 90 days; 0 writes an analysis already expired
# export BLUETEAM_MEMO_MAX_ROWS="2000"                     # per-partition admission limit: refuses new captures, never evicts
# export BLUETEAM_PAYLOAD_MAX_BYTES="131072"               # per stored payload, 1 KiB..1 MiB
# export BLUETEAM_MEMO_DB_BUSY_MS="250"                    # result-path SQLite lock wait; the units path uses a fixed 5 s
# export BLUETEAM_MEMO_INGEST_LAG_SECONDS="900"            # freshness assumption, not a measured watermark
# stdio carries no request to authenticate, so memory stays off there unless this
# process-level label is set. It is a label, not a credential: every client sharing this
# process shares it, and stdio gets read scope only.
# export BLUETEAM_STDIO_PRINCIPAL="analyst-workstation"
# Filesystem contract: BLUETEAM_MEM_DB must be absolute. The server creates a missing
# directory 0700 and a new database 0600, and never chmods, chowns, replaces or repairs
# an existing one - it refuses to start instead when that file is group/world
# accessible, owned by another user, 0 bytes, or not a SQLite database.

# Optional L3 semantic retrieval over stored analyses. Necessary but not sufficient:
# it also needs fastembed installed and the embedding model already on disk (the RAG
# bootstrap above downloads it). Nothing here is enabled by the installer.
# export BLUETEAM_RAG_ENABLED="true"                       # off by default; without it, analysis search and digest answer "disabled"
# export BLUETEAM_RAG_DB="/opt/blue-team-mcp/rag.db"       # separate SQLite file from BLUETEAM_MEM_DB
# export BLUETEAM_RAG_MODEL="BAAI/bge-small-en-v1.5"       # must be present in fastembed's TextEmbedding registry
# export BLUETEAM_RAG_CACHE_PATH="/opt/blue-team-mcp/rag-cache"  # model files live here; local_files_only unless a download is explicitly allowed

# Beacon detection exclusions (comma-separated IPs; known health-check/monitoring infra)
# export BLUETEAM_BEACON_EXCLUDE_IPS="10.0.0.1,10.0.0.2"

# SSRF / outbound URL guard (blueteam_check_webshell): comma-separated internal-domain allowlist.
# By default the webshell checker rejects any host that resolves to a non-public IP
# (private / loopback / link-local / CGNAT 100.64/10). Add your owned domains here to
# permit scanning internal webshells on your own infrastructure (e.g. tangerangkota.go.id).
# Each hop is resolved once and IP-pinned via curl --resolve (DNS-rebinding / TOCTOU safe).
# export ALLOWED_INTERNAL_DOMAINS="tangerangkota.go.id,abc123.go.id"   # add your domains? use comma separated.

# Detection engineering: rule staging dirs (STAGING ONLY, never a live rules path)
# blueteam_yara_rule_save / blueteam_sigma_rule_save write here and nothing loads these
# files: promotion to a live rules path is a manual, reviewed step. The directory is
# created on first save. Point these at /var/ossec/etc/rules only if you intend to skip
# the review step, which defeats the purpose of staging.
# export BLUETEAM_YARA_RULES_DIR="/opt/yara_rules/yara_staging"
# export BLUETEAM_SIGMA_RULES_DIR="/opt/sigma_rules/sigma_staging"

# Sigma conversion (blueteam_sigma_rule_convert): needs the optional pySigma install
# (set BLUETEAM_INSTALL_SIGMA=1 above, or see requirements.txt). Generate/validate/save
# work without it; only conversion returns an install hint.
# export BLUETEAM_SIGMA_INDEX_PATTERN="wazuh-alerts-*"    # artifact target; pySigma default is beats-*
# export BLUETEAM_SIGMA_MONITOR_INTERVAL="5"             # minutes between Dashboards monitor runs (1-1440)
# export BLUETEAM_SIGMA_VERIFY_FIELDS="true"             # probe the Indexer for unmapped fields (finding SG9)
# export BLUETEAM_SIGMA_CHECK_EXISTING="true"            # search Manager rules for overlapping detections

# Alert-entity clustering (blueteam_alert_cluster / _assign): needs the optional
# scikit-learn install: set BLUETEAM_INSTALL_CLUSTER=1 above. Both tools return an enable
# hint while BLUETEAM_CLUSTER_ENABLED=false, so leaving this off is safe.
# export BLUETEAM_CLUSTER_ENABLED="false"         # true = register the fit/assign path
# export BLUETEAM_CLUSTER_STORE="/var/log/blue-team-mcp/clusters.db"  # SQLite, written 0600
# export BLUETEAM_CLUSTER_STORE_MAX="20000"       # entity rows kept before the oldest are evicted
# export BLUETEAM_CLUSTER_TTL="86400"             # reserved: fit age limit in seconds; purge is not wired
# export BLUETEAM_CLUSTER_MAX_FITS="100"          # newest fits kept; capacity ceiling, not a retention guarantee
# export BLUETEAM_CLUSTER_MIN_SIZE="5"            # HDBSCAN min_cluster_size
# export BLUETEAM_CLUSTER_MIN_SAMPLES="3"         # HDBSCAN min_samples
# export BLUETEAM_CLUSTER_ASSIGN_FACTOR="1.0"     # multiplier on a cluster's stored radius
# export BLUETEAM_CLUSTER_LINEAGE_MIN_FITS="2"     # fits needed before lineage is attempted
# export BLUETEAM_CLUSTER_LINEAGE_MATCH_FACTOR="1.5"  # radius multiplier for a cross-fit match
# export BLUETEAM_CLUSTER_LINEAGE_MIN_POINTS="3"   # lineage steps needed before a behavior verdict
# export BLUETEAM_CLUSTER_LINEAGE_SHIFT_Z="2.5"    # z threshold for a size/novelty jump (conservative)
# export BLUETEAM_CLUSTER_LINEAGE_TACTIC_SHIFT="0.25"  # L1 composition shift that counts as a change

# Tactic-sequence forecasting (blueteam_tactic_forecast): the Markov estimator is
# stdlib-only; kind='hmm' needs the optional BLUETEAM_INSTALL_FORECAST=1 install.
# The store is a PII-adjacent training corpus (entity keys are source IPs); written 0600.
# export BLUETEAM_FORECAST_ENABLED="false"        # true = register the forecast tool
# export BLUETEAM_FORECAST_STORE="/var/log/blue-team-mcp/forecast.db"  # SQLite, written 0600
# export BLUETEAM_FORECAST_STORE_MAX="200000"     # observation rows kept before oldest eviction
# export BLUETEAM_FORECAST_RETENTION_DAYS="365"   # corpus age limit; must outlive the cluster fit TTL
# export BLUETEAM_FORECAST_ALPHA="1.0"            # Laplace add-constant for unseen transitions (must be > 0)
# export BLUETEAM_FORECAST_MIN_SEQUENCES="5"      # per-entity sequences needed to fit
# export BLUETEAM_FORECAST_MIN_TRANSITIONS="20"   # transitions needed to fit
# export BLUETEAM_FORECAST_MIN_SUPPORT="3"        # below this a row's ranking is flagged low_support
# export BLUETEAM_FORECAST_HMM_COMPONENTS="4"     # hidden campaign phases for kind='hmm' (2-8)
# export BLUETEAM_FORECAST_HMM_MIN_SEQUENCES="15" # HMM needs more history than the chain
# export BLUETEAM_FORECAST_HMM_ITER="50"          # EM iterations per fit
# export BLUETEAM_FORECAST_HMM_SEED="42"          # pinned for reproducible fits
# export BLUETEAM_FORECAST_VOLUME_MIN_BUCKETS="48"   # observed buckets needed for a PoissonHMM fit
# export BLUETEAM_FORECAST_VOLUME_COMPONENTS="3"    # volume regimes: quiet/normal/burst
# export BLUETEAM_FORECAST_VOLUME_HORIZON="24"      # buckets to forecast by default
# export BLUETEAM_FORECAST_VOLUME_CONTEXT="24"      # recent buckets that filter the posterior
# export BLUETEAM_FORECAST_FETCH_PAGE_SIZE="1000"     # hits per paged Indexer search (100-5000)
# export BLUETEAM_FORECAST_MAX_HITS="100000"          # fetched-hit cap for one sweep (>= page size)
# export BLUETEAM_FORECAST_REQUIRE_COMPLETE_CORPUS="false"  # true = refuse to fit a truncated corpus

# Observed-source forecasting (blueteam_source_forecast): disabled by default.
# Forecasts candidate observed sources, never attacker attribution. The store is
# PII-adjacent (source IPs); written 0600 and never committed.
# export BLUETEAM_SOURCE_FORECAST_ENABLED="false"  # true = register the source tools
# export BLUETEAM_SOURCE_STORE="/var/log/blue-team-mcp/source.db"
# export BLUETEAM_SOURCE_HISTORY_DAYS="90"         # source-model training history (1-365)
# export BLUETEAM_SOURCE_MAX_ROWS="200000"         # observation rows kept before oldest eviction
# export BLUETEAM_SOURCE_RETENTION_DAYS="365"      # observation age limit
# export BLUETEAM_SOURCE_MIN_OBSERVATIONS="20"     # history rows required before predicting
# export BLUETEAM_SOURCE_MIN_TRANSITIONS="5"       # below this the transition weight is dropped
# export BLUETEAM_SOURCE_HALF_LIFE_DAYS="14"       # exponential recency half-life
# export BLUETEAM_SOURCE_MAX_CANDIDATES="10"       # candidate ceiling (1-50)
# export BLUETEAM_SOURCE_NETBLOCK_V4="24"          # IPv4 netblock prefix
# export BLUETEAM_SOURCE_NETBLOCK_V6="64"          # IPv6 netblock prefix
# export BLUETEAM_SOURCE_INCLUDE_INTERNAL="false"  # include private/non-routable sources
# export BLUETEAM_SOURCE_MIN_GEO_COVERAGE="0.2"    # withhold country candidates below this
# export BLUETEAM_SOURCE_REQUIRE_COMPLETE_CORPUS="true"  # refuse unverified ingest
# export BLUETEAM_SOURCE_EVAL_HORIZON_MINUTES="1440"
# export BLUETEAM_SOURCE_EVAL_STEP_DAYS="1"
# export BLUETEAM_SOURCE_EVAL_MIN_TRAIN_OBSERVATIONS="100"

# Laya-Multilingual / SetFit labeling (blueteam_incident_label): needs
# BLUETEAM_INSTALL_LAYA=1 (laya) or BLUETEAM_INSTALL_SETFIT=1 (setfit), plus a
# vendored, pinned model directory. Without weights the tool reports 'unavailable';
# it never falls back to a hub download at call time.
# export BLUETEAM_LAYA_ENABLED="false"
# export BLUETEAM_LAYA_BACKEND="onnx"            # 'onnx' reuses the RAG embedder; 'laya'/'setfit' need CPU torch
# export BLUETEAM_LAYA_MODEL_PATH="/opt/blue-team-mcp/laya-model"  # vendored weights (laya/setfit backends)
# export BLUETEAM_LAYA_MODEL_SHA256=""           # generated by setup.sh from the vendored tree
# export BLUETEAM_LAYA_ALLOW_DOWNLOAD="false"
# export BLUETEAM_LAYA_CONFIDENCE_FLOOR="0.6"    # below this the answer is 'uncertain', not a label
# export BLUETEAM_LAYA_TEMPERATURE=""          # blank = backend-aware default: 1.0 for laya/setfit, 0.05 for onnx
# export BLUETEAM_LAYA_MAX_LEN="1024"           # tokens; 8192 is the encoder ceiling and truncation costs accuracy
# export BLUETEAM_LAYA_MAX_CONCURRENCY="1"       # CPU guard: one inference at a time

# CPU hardening (set unconditionally by setup.sh; uncomment only to override)
# export USE_TF="0"                      # stop transformers probing for TensorFlow
# export USE_FLAX="0"
# export TOKENIZERS_PARALLELISM="false"  # avoids the fork warning and thread pile-up
# export HF_HUB_OFFLINE="1"              # 0 re-enables runtime model downloads
# export OMP_NUM_THREADS="2"             # BLAS/ONNX thread cap; three model pools share the CPU
# export MKL_NUM_THREADS="2"
# export OPENBLAS_NUM_THREADS="2"
# export NUMEXPR_NUM_THREADS="2"

# Path restrictions (defaults shown)
# export BLUETEAM_ALLOWED_PATHS="/var:/etc:/home:/opt:/usr"
# export BLUETEAM_CAPTURE_DIR="/tmp"

# Response-size telemetry collector (scripts/collect_response_metrics.py).
# Runs OUTSIDE this server process. The data directory has no default on purpose:
# the operator chooses an absolute path the collector may write to, and the collector
# refuses to start until one is set. It never falls back to /var/lib or a home directory.
# export BLUETEAM_METRICS_COLLECTOR_DATA_DIR=""        # required, absolute, e.g. /data/monitoring/wazuh-mcp-metrics
# export BLUETEAM_METRICS_COLLECTOR_ENDPOINT=""        # required, e.g. http://127.0.0.1:8000/mcp
# export BLUETEAM_METRICS_COLLECTOR_INTERVAL="60"      # seconds between collections
# export BLUETEAM_METRICS_COLLECTOR_TIMEOUT="10"       # per-request timeout, seconds
# export BLUETEAM_METRICS_COLLECTOR_RETENTION_DAYS="14"  # daily files older than this are pruned
CONFIGEOF
}

# Merge the current template into config.env and mirror active values to .env.
# config.env is canonical: existing values are kept, new template parameters are
# appended as comments, and .env is rebuilt from active values.
_merge_env_files() {  # config env template
  local config="$1" envfile="$2" template="$3"
  local line key value added=0 mirrored=0 conflicts=0 unknown=0
  local -A cfg=() envmap=() union=() tpl=()

  while IFS= read -r line; do
    if [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Z0-9_]+)=(.*)$ ]]; then
      cfg["${BASH_REMATCH[2]}"]="${BASH_REMATCH[3]}"
    fi
  done < "$config"

  [[ -f "$envfile" ]] || : > "$envfile"
  while IFS= read -r line; do
    if [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Z0-9_]+)=(.*)$ ]]; then
      envmap["${BASH_REMATCH[2]}"]="${BASH_REMATCH[3]}"
    fi
  done < "$envfile"

  while IFS= read -r line; do
    if [[ "$line" =~ ^[[:space:]]*#[[:space:]]*export[[:space:]]+([A-Z0-9_]+)= ]]; then
      tpl["${BASH_REMATCH[1]}"]=1
    elif [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Z0-9_]+)= ]]; then
      tpl["${BASH_REMATCH[2]}"]=1
    fi
  done < "$template"

  cp -p "$config" "$config.bak"
  cp -p "$envfile" "$envfile.bak"

  # Active keys: config.env wins; .env-only keys are preserved.
  for key in "${!cfg[@]}"; do
    union["$key"]="${cfg[$key]}"
    if [[ -n "${envmap[$key]+x}" && "${envmap[$key]}" != "${cfg[$key]}" ]]; then
      echo "  [warn] $key differs between config.env and .env; using config.env"
      conflicts=$((conflicts + 1))
    fi
  done
  for key in "${!envmap[@]}"; do
    if [[ -n "${cfg[$key]+x}" ]]; then
      continue
    fi
    union["$key"]="${envmap[$key]}"
    if [[ -n "${tpl[$key]:-}" ]]; then
      printf '%s=%s\n' "$key" "${envmap[$key]}" >> "$config"
      echo "  [info] $key was active only in .env; added to config.env"
      added=$((added + 1))
    else
      unknown=$((unknown + 1))
    fi
  done

  # New template parameters stay commented so a new default cannot change
  # behavior without an operator decision.
  while IFS= read -r line; do
    if [[ "$line" =~ ^[[:space:]]*#[[:space:]]*export[[:space:]]+([A-Z0-9_]+)= ]]; then
      key="${BASH_REMATCH[1]}"
    elif [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Z0-9_]+)= ]]; then
      key="${BASH_REMATCH[2]}"
    else
      continue
    fi
    if [[ -n "${cfg[$key]+x}" || -n "${envmap[$key]+x}" ]]; then
      continue
    fi
    if grep -qE "^[[:space:]]*(#[[:space:]]*export[[:space:]]+|export[[:space:]]+)?${key}=" "$config"; then
      continue
    fi
    printf '\n# Added by setup.sh; review before enabling.\n' >> "$config"
    if [[ "$line" == \#* ]]; then
      printf '%s\n' "$line" >> "$config"
    else
      printf '# %s\n' "$line" >> "$config"
    fi
    added=$((added + 1))
  done < "$template"

  # Rebuild .env: keep comments, drop active duplicates, append one sorted
  # line per active key. A second run is byte-identical.
  local tmp
  tmp="$(mktemp)"
  awk '!/^[[:space:]]*(export[[:space:]]+)?[A-Z0-9_]+=/' "$envfile" > "$tmp"
  for key in $(printf '%s\n' "${!union[@]}" | sort); do
    printf '%s=%s\n' "$key" "${union[$key]}" >> "$tmp"
  done
  mirrored="${#union[@]}"
  cat "$tmp" > "$envfile"
  rm -f "$tmp"

  echo "[4/7] Config merge: $added new parameter(s), $mirrored active key(s) mirrored, $conflicts conflict(s), $unknown unrecognized .env key(s)."
  echo "  Backups: $config.bak and $envfile.bak"
}

CONFIG_TEMPLATE="$(mktemp)"
config_template > "$CONFIG_TEMPLATE"
if [[ ! -f "$CONFIG_FILE" ]]; then
  echo "[4/7] Creating config file at $CONFIG_FILE..."
  cp "$CONFIG_TEMPLATE" "$CONFIG_FILE"
  chmod 644 "$CONFIG_FILE"
  echo "  Created $CONFIG_FILE - edit to add API keys and Wazuh credentials"
else
  echo "[4/7] Config file exists at $CONFIG_FILE (merging new parameters)"
  _merge_env_files "$CONFIG_FILE" "$ENV_FILE" "$CONFIG_TEMPLATE"
fi
rm -f "$CONFIG_TEMPLATE"

# Sync the RERANK block into BOTH env files with effective values.
# config.env is sourced first by the mcp-server-blueteam wrapper; .env is
# sourced after it and wins on conflict. Keeping them identical prevents the
# "enabled in one file, ignored by the process" failure mode.
_sync_env_key() {  # file key value
  local f="$1" k="$2" v="$3"
  if [[ -f "$f" ]]; then
    if grep -qE "^(# *export +)?${k}=" "$f"; then
      sed -i -E "s|^(# *export +)?${k}=.*|${k}=\"${v}\"|" "$f"
    else
      printf '%s="%s"\n' "$k" "$v" >> "$f"
    fi
  else
    printf '%s="%s"\n' "$k" "$v" > "$f"
  fi
}
_sync_env_key "$CONFIG_FILE" "BLUETEAM_RERANK_ENABLED" "$RERANK_ENABLED"
_sync_env_key "$CONFIG_FILE" "BLUETEAM_RERANK_MODEL" "$RERANK_MODEL"
_sync_env_key "$CONFIG_FILE" "BLUETEAM_RERANK_CACHE_PATH" "$RERANK_CACHE"
_sync_env_key "$CONFIG_FILE" "BLUETEAM_RERANK_MAX_CANDIDATES" "${BLUETEAM_RERANK_MAX_CANDIDATES:-100}"
_sync_env_key "$CONFIG_FILE" "BLUETEAM_RERANK_MODEL_SHA256" "$RERANK_SHA"
_sync_env_key "$CONFIG_FILE" "BLUETEAM_RERANK_ALLOW_DOWNLOAD" "${BLUETEAM_RERANK_ALLOW_DOWNLOAD:-false}"
_sync_env_key "$CONFIG_FILE" "BLUETEAM_RERANK_NORMALIZE" "$RERANK_NORMALIZE"
_sync_env_key "$ENV_FILE" "BLUETEAM_RERANK_ENABLED" "$RERANK_ENABLED"
_sync_env_key "$ENV_FILE" "BLUETEAM_RERANK_MODEL" "$RERANK_MODEL"
_sync_env_key "$ENV_FILE" "BLUETEAM_RERANK_CACHE_PATH" "$RERANK_CACHE"
_sync_env_key "$ENV_FILE" "BLUETEAM_RERANK_MAX_CANDIDATES" "${BLUETEAM_RERANK_MAX_CANDIDATES:-100}"
_sync_env_key "$ENV_FILE" "BLUETEAM_RERANK_MODEL_SHA256" "$RERANK_SHA"
_sync_env_key "$ENV_FILE" "BLUETEAM_RERANK_ALLOW_DOWNLOAD" "${BLUETEAM_RERANK_ALLOW_DOWNLOAD:-false}"
_sync_env_key "$ENV_FILE" "BLUETEAM_RERANK_NORMALIZE" "$RERANK_NORMALIZE"

# Marker prewarm is opt-in; persist the install-time choice so main.py's boot
# prewarm reads the same flag from config.env, and never enable it by default.
_sync_env_key "$CONFIG_FILE" "BLUETEAM_PREWARM_MARKER" "${BLUETEAM_PREWARM_MARKER:-0}"
_sync_env_key "$ENV_FILE" "BLUETEAM_PREWARM_MARKER" "${BLUETEAM_PREWARM_MARKER:-0}"
# RAG block - synced with the same effective values the bootstrap resolved.
for _envf in "$CONFIG_FILE" "$ENV_FILE"; do
  _sync_env_key "$_envf" "BLUETEAM_RAG_ENABLED" "$RAG_ENABLED"
  _sync_env_key "$_envf" "BLUETEAM_RAG_DB" "$RAG_DB"
  _sync_env_key "$_envf" "BLUETEAM_RAG_MODEL" "$RAG_MODEL"
  _sync_env_key "$_envf" "BLUETEAM_RAG_CACHE_PATH" "$RAG_CACHE"
  _sync_env_key "$_envf" "BLUETEAM_RAG_ALLOW_DOWNLOAD" "${BLUETEAM_RAG_ALLOW_DOWNLOAD:-false}"
  _sync_env_key "$_envf" "BLUETEAM_RAG_MAX_CANDIDATES" "${BLUETEAM_RAG_MAX_CANDIDATES:-100}"
  _sync_env_key "$_envf" "BLUETEAM_RAG_TOP_K" "${BLUETEAM_RAG_TOP_K:-10}"
  _sync_env_key "$_envf" "BLUETEAM_RAG_MAX_CHUNKS" "${BLUETEAM_RAG_MAX_CHUNKS:-50000}"
  _sync_env_key "$_envf" "BLUETEAM_RAG_CHUNK_CHARS" "${BLUETEAM_RAG_CHUNK_CHARS:-1200}"
  _sync_env_key "$_envf" "BLUETEAM_RAG_CHUNK_OVERLAP" "${BLUETEAM_RAG_CHUNK_OVERLAP:-200}"
  _sync_env_key "$_envf" "BLUETEAM_RAG_CHUNK_STRATEGY" "${BLUETEAM_RAG_CHUNK_STRATEGY:-sentences}"
  _sync_env_key "$_envf" "BLUETEAM_RAG_VECTOR_WEIGHT" "${BLUETEAM_RAG_VECTOR_WEIGHT:-1.0}"
  _sync_env_key "$_envf" "BLUETEAM_RAG_MODEL_SHA256" "$RAG_SHA"
  _sync_env_key "$_envf" "BLUETEAM_RAG_PARENT_CHILD" "${BLUETEAM_RAG_PARENT_CHILD:-false}"
  _sync_env_key "$_envf" "BLUETEAM_RAG_QUERY_NORMALIZE" "${BLUETEAM_RAG_QUERY_NORMALIZE:-false}"
done
# Cluster + Laya blocks - synced with the effective values resolved above.
for _envf in "$CONFIG_FILE" "$ENV_FILE"; do
  _sync_env_key "$_envf" "BLUETEAM_CLUSTER_ENABLED" "${BLUETEAM_CLUSTER_ENABLED:-false}"
  _sync_env_key "$_envf" "BLUETEAM_CLUSTER_STORE" "${BLUETEAM_CLUSTER_STORE:-/var/log/blue-team-mcp/clusters.db}"
  _sync_env_key "$_envf" "BLUETEAM_CLUSTER_STORE_MAX" "${BLUETEAM_CLUSTER_STORE_MAX:-20000}"
  _sync_env_key "$_envf" "BLUETEAM_CLUSTER_TTL" "${BLUETEAM_CLUSTER_TTL:-86400}"
  _sync_env_key "$_envf" "BLUETEAM_CLUSTER_MAX_FITS" "${BLUETEAM_CLUSTER_MAX_FITS:-100}"
  _sync_env_key "$_envf" "BLUETEAM_CLUSTER_MIN_SIZE" "${BLUETEAM_CLUSTER_MIN_SIZE:-5}"
  _sync_env_key "$_envf" "BLUETEAM_CLUSTER_MIN_SAMPLES" "${BLUETEAM_CLUSTER_MIN_SAMPLES:-3}"
  _sync_env_key "$_envf" "BLUETEAM_CLUSTER_ASSIGN_FACTOR" "${BLUETEAM_CLUSTER_ASSIGN_FACTOR:-1.0}"
  _sync_env_key "$_envf" "BLUETEAM_LAYA_ENABLED" "$LAYA_ENABLED"
  _sync_env_key "$_envf" "BLUETEAM_LAYA_BACKEND" "${BLUETEAM_LAYA_BACKEND:-onnx}"
  _sync_env_key "$_envf" "BLUETEAM_LAYA_MODEL_PATH" "$LAYA_MODEL_PATH"
  _sync_env_key "$_envf" "BLUETEAM_LAYA_MODEL_SHA256" "$LAYA_SHA"
  _sync_env_key "$_envf" "BLUETEAM_LAYA_ALLOW_DOWNLOAD" "${BLUETEAM_LAYA_ALLOW_DOWNLOAD:-false}"
  _sync_env_key "$_envf" "BLUETEAM_LAYA_CONFIDENCE_FLOOR" "${BLUETEAM_LAYA_CONFIDENCE_FLOOR:-0.6}"
  _sync_env_key "$_envf" "BLUETEAM_LAYA_TEMPERATURE" "${LAYA_TEMPERATURE:-0.05}"
  _sync_env_key "$_envf" "BLUETEAM_LAYA_MAX_LEN" "${BLUETEAM_LAYA_MAX_LEN:-1024}"
  _sync_env_key "$_envf" "BLUETEAM_LAYA_MAX_CONCURRENCY" "${BLUETEAM_LAYA_MAX_CONCURRENCY:-1}"
done

# CPU hardening - unconditional, written to both env files.
# The reranker, the RAG embedder and Laya each build a runtime pool that defaults to
# every core. Three pools on one CPU is the oversubscription that turns a sub-second
# rerank into seconds and doubles RSS. Two is a starting value, not a measurement:
# the Phase 3 bench is what should move it.
# HF_HUB_OFFLINE follows the allow-download flags, because a hard offline switch
# silently defeats BLUETEAM_RAG_ALLOW_DOWNLOAD=true.
_HF_OFFLINE_DEFAULT=1
if [[ "${BLUETEAM_RAG_ALLOW_DOWNLOAD:-false}" == "true" || "${BLUETEAM_LAYA_ALLOW_DOWNLOAD:-false}" == "true" ]]; then
  _HF_OFFLINE_DEFAULT=0
fi
for _envf in "$CONFIG_FILE" "$ENV_FILE"; do
  _sync_env_key "$_envf" "USE_TF" "${USE_TF:-0}"
  _sync_env_key "$_envf" "USE_FLAX" "${USE_FLAX:-0}"
  _sync_env_key "$_envf" "TOKENIZERS_PARALLELISM" "${TOKENIZERS_PARALLELISM:-false}"
  _sync_env_key "$_envf" "HF_HUB_OFFLINE" "${HF_HUB_OFFLINE:-$_HF_OFFLINE_DEFAULT}"
  _sync_env_key "$_envf" "TRANSFORMERS_OFFLINE" "${TRANSFORMERS_OFFLINE:-$_HF_OFFLINE_DEFAULT}"
  _sync_env_key "$_envf" "OMP_NUM_THREADS" "${OMP_NUM_THREADS:-2}"
  _sync_env_key "$_envf" "MKL_NUM_THREADS" "${MKL_NUM_THREADS:-${OMP_NUM_THREADS:-2}}"
  _sync_env_key "$_envf" "OPENBLAS_NUM_THREADS" "${OPENBLAS_NUM_THREADS:-${OMP_NUM_THREADS:-2}}"
  _sync_env_key "$_envf" "NUMEXPR_NUM_THREADS" "${NUMEXPR_NUM_THREADS:-${OMP_NUM_THREADS:-2}}"
done
unset -f _sync_env_key 2>/dev/null || true

# Deliverable export dir: blueteam_export_report and blueteam_stix_export refuse paths
# outside BLUETEAM_EXPORT_DIR, and the LangGraph report step writes here by default.
_EXPORT_DIR_LOCAL="${BLUETEAM_EXPORT_DIR:-/var/log/blue-team-mcp/exports}"
if mkdir -p "$_EXPORT_DIR_LOCAL" 2>/dev/null; then
  chmod 0750 "$_EXPORT_DIR_LOCAL" 2>/dev/null || true
  if id "$SERVICE_USER" >/dev/null 2>&1; then
    chown "$SERVICE_USER":"$SERVICE_USER" "$_EXPORT_DIR_LOCAL" 2>/dev/null || true
  fi
else
  echo "[!] Could not create $_EXPORT_DIR_LOCAL - report export will return a path error." >&2
fi

# Wrapper scripts
echo "[5/7] Creating MCP server wrapper scripts..."

# Main wrapper: mcp-server-blueteam (every registered tool)
cat > /usr/local/bin/mcp-server-blueteam << 'EOF'
#!/usr/bin/env bash
# Wrapper - Claude Desktop calls this via SSH (MAESTRO-compliant)
[[ -f /opt/blue-team-mcp/config.env ]] && source /opt/blue-team-mcp/config.env
[[ -f /opt/blue-team-mcp/.env ]] && source /opt/blue-team-mcp/.env
# Threat Intelligence keys
export ABUSEIPDB_API_KEY="${ABUSEIPDB_API_KEY:-}"
export BLUETEAM_ABUSEIPDB_REPORTING_ENABLED="${BLUETEAM_ABUSEIPDB_REPORTING_ENABLED:-false}"
export BLUETEAM_ABUSEIPDB_EXCLUDE="${BLUETEAM_ABUSEIPDB_EXCLUDE:-}"
export BLUETEAM_ABUSEIPDB_REPORT_MIN_INTERVAL="${BLUETEAM_ABUSEIPDB_REPORT_MIN_INTERVAL:-1.0}"
export BLUETEAM_ABUSEIPDB_REPORT_MAX_PER_CALL="${BLUETEAM_ABUSEIPDB_REPORT_MAX_PER_CALL:-50}"
export BLUETEAM_ABUSEIPDB_PLAN="${BLUETEAM_ABUSEIPDB_PLAN:-premium}"
export BLUETEAM_ABUSEIPDB_QUOTA_RESERVE="${BLUETEAM_ABUSEIPDB_QUOTA_RESERVE:-100}"
export BLUETEAM_ABUSEIPDB_BOOTSTRAP_CONCURRENCY="${BLUETEAM_ABUSEIPDB_BOOTSTRAP_CONCURRENCY:-1}"
export BLUETEAM_ABUSEIPDB_BOOTSTRAP_BUDGET="${BLUETEAM_ABUSEIPDB_BOOTSTRAP_BUDGET:-5}"
export ABUSEIPDB_CACHE_TTL="${ABUSEIPDB_CACHE_TTL:-900}"
export VIRUSTOTAL_API_KEY="${VIRUSTOTAL_API_KEY:-}"
export BLUETEAM_VIRUSTOTAL_BUDGET="${BLUETEAM_VIRUSTOTAL_BUDGET:-0}"
export BLUETEAM_VIRUSTOTAL_BUDGET_HOURS="${BLUETEAM_VIRUSTOTAL_BUDGET_HOURS:-8}"
export BLUETEAM_VIRUSTOTAL_STATE="${BLUETEAM_VIRUSTOTAL_STATE:-/var/log/blue-team-mcp/virustotal_quota.db}"
# Autoinit needs a positive budget; never enable it at the default 0.
_vt_budget="${BLUETEAM_VIRUSTOTAL_BUDGET:-0}"
if [[ "$_vt_budget" =~ ^[0-9]+$ ]] && (( 10#$_vt_budget > 0 )); then
    export BLUETEAM_VIRUSTOTAL_AUTOINIT="${BLUETEAM_VIRUSTOTAL_AUTOINIT:-true}"
else
    export BLUETEAM_VIRUSTOTAL_AUTOINIT="${BLUETEAM_VIRUSTOTAL_AUTOINIT:-false}"
fi
unset _vt_budget
export BLUETEAM_VIRUSTOTAL_AUTO_REARM="${BLUETEAM_VIRUSTOTAL_AUTO_REARM:-true}"
export BLUETEAM_VIRUSTOTAL_IOC_SHARING="${BLUETEAM_VIRUSTOTAL_IOC_SHARING:-false}"
export BLUETEAM_EXTERNAL_ENRICHMENT="${BLUETEAM_EXTERNAL_ENRICHMENT:-false}"
export BLUETEAM_VIRUSTOTAL_ATTRIBUTION_EXCLUDE="${BLUETEAM_VIRUSTOTAL_ATTRIBUTION_EXCLUDE:-}"
export VIRUSTOTAL_ALLOWED_HOSTS="${VIRUSTOTAL_ALLOWED_HOSTS:-www.virustotal.com}"
export VIRUSTOTAL_MAX_RESPONSE_BYTES="${VIRUSTOTAL_MAX_RESPONSE_BYTES:-2000000}"
export VIRUSTOTAL_CACHE_TTL="${VIRUSTOTAL_CACHE_TTL:-3600}"
export VIRUSTOTAL_RATE_PER_MINUTE="${VIRUSTOTAL_RATE_PER_MINUTE:-4}"
export VIRUSTOTAL_DAILY_LIMIT="${VIRUSTOTAL_DAILY_LIMIT:-500}"
export CROWDSEC_API_KEY="${CROWDSEC_API_KEY:-}"
export THREATFOX_API_KEY="${THREATFOX_API_KEY:-}"
export THREATFOX_CACHE_TTL="${THREATFOX_CACHE_TTL:-900}"
export OTX_API_KEY="${OTX_API_KEY:-}"
export OTX_CACHE_TTL="${OTX_CACHE_TTL:-1800}"
export URLHAUS_API_KEY="${URLHAUS_API_KEY:-}"
export URLHAUS_CACHE_TTL="${URLHAUS_CACHE_TTL:-1800}"
export RAPIDAPI_KEY="${RAPIDAPI_KEY:-}"
export BLUETEAM_RAPIDAPI_BUDGET="${BLUETEAM_RAPIDAPI_BUDGET:-0}"
export BLUETEAM_RAPIDAPI_BUDGET_HOURS="${BLUETEAM_RAPIDAPI_BUDGET_HOURS:-8}"
export BLUETEAM_RAPIDAPI_MONTHLY_CAP="${BLUETEAM_RAPIDAPI_MONTHLY_CAP:-100}"
export BLUETEAM_RAPIDAPI_RAW_WHOIS="${BLUETEAM_RAPIDAPI_RAW_WHOIS:-true}"
export BLUETEAM_RAPIDAPI_MIN_INTERVAL="${BLUETEAM_RAPIDAPI_MIN_INTERVAL:-0.25}"
export BLUETEAM_RAPIDAPI_CACHE="${BLUETEAM_RAPIDAPI_CACHE:-/var/log/blue-team-mcp/rapidapi_state.jsonl}"
export HUDSONROCK_API_KEY="${HUDSONROCK_API_KEY:-}"
export BLUETEAM_CMDB_FILE="${BLUETEAM_CMDB_FILE:-}"
export NETRA_API_KEY="${NETRA_API_KEY:-}"
export NETRA_VERIFY_SSL="${NETRA_VERIFY_SSL:-false}"
export NETRA_MIN_INTERVAL="${NETRA_MIN_INTERVAL:-30}"
export ARGUS_API_KEY="${ARGUS_API_KEY:-}"
export ARGUS_BASE_URL="${ARGUS_BASE_URL:-http://<host>:<port>/lookup-jobs}"
export ARGUS_VERIFY_SSL="${ARGUS_VERIFY_SSL:-false}"
export ARGUS_MIN_INTERVAL="${ARGUS_MIN_INTERVAL:-30}"
# External API Base URLs
export GREYNOISE_BASE_URL="${GREYNOISE_BASE_URL:-https://api.greynoise.io/v3/community}"
export NETAPI_BASE_URL="${NETAPI_BASE_URL:-https://netapi.com/api-json/}"
export CROWDSEC_BASE_URL="${CROWDSEC_BASE_URL:-https://cti.api.crowdsec.net}"
export THREATFOX_BASE_URL="${THREATFOX_BASE_URL:-https://threatfox-api.abuse.ch/api/v1/}"
export OTX_BASE_URL="${OTX_BASE_URL:-https://otx.alienvault.com}"
export URLHAUS_BASE_URL="${URLHAUS_BASE_URL:-https://urlhaus-api.abuse.ch/v1/}"
export ABUSEIPDB_BASE_URL="${ABUSEIPDB_BASE_URL:-https://api.abuseipdb.com/api/v2}"
export VIRUSTOTAL_BASE_URL="${VIRUSTOTAL_BASE_URL:-https://www.virustotal.com/api/v3}"
export NETRA_BASE_URL="${NETRA_BASE_URL:-https://netra.fbi.gov:8013/api/v1}"
export RDAP_BASE_URL="${RDAP_BASE_URL:-https://rdap.org}"
export CRTSH_BASE_URL="${CRTSH_BASE_URL:-https://crt.sh}"
# Sangfor blocklist
export SANGFOR_BLOCKLIST_URL="${SANGFOR_BLOCKLIST_URL:-}"
export SANGFOR_BLOCKLIST_TOKEN="${SANGFOR_BLOCKLIST_TOKEN:-}"
export SANGFOR_BLOCKLIST_TIMEOUT="${SANGFOR_BLOCKLIST_TIMEOUT:-15}"
export SANGFOR_BLOCKLIST_VERIFY_SSL="${SANGFOR_BLOCKLIST_VERIFY_SSL:-false}"
export SANGFOR_MIN_INTERVAL="${SANGFOR_MIN_INTERVAL:-5}"
# Audit and limits
export BLUETEAM_INVESTIGATION_HISTORY="${BLUETEAM_INVESTIGATION_HISTORY:-}"
export BLUETEAM_INVESTIGATION_HISTORY_MAX_ENTRIES="${BLUETEAM_INVESTIGATION_HISTORY_MAX_ENTRIES:-10000}"
export BLUETEAM_EXPORT_DIR="${BLUETEAM_EXPORT_DIR:-/var/log/blue-team-mcp/exports}"
export MITRE_ATTACK_STIX="${MITRE_ATTACK_STIX:-https://raw.githubusercontent.com/mitre-attack/attack-stix-data/refs/heads/master/enterprise-attack/enterprise-attack.json}"
export BLUETEAM_STIX_CACHE="${BLUETEAM_STIX_CACHE:-/var/log/blue-team-mcp/mitre_enterprise_attack.json}"
# STIX 2.1 egress (bundle producer): stays off until explicitly enabled. Needs an identity
# and a non-empty BLUETEAM_OWNED_DOMAINS; private IPs, owned domains, internal hostnames and
# emails are dropped from every bundle (never masked).
export BLUETEAM_STIX_EGRESS_ENABLED="${BLUETEAM_STIX_EGRESS_ENABLED:-false}"
export BLUETEAM_STIX_IDENTITY_NAME="${BLUETEAM_STIX_IDENTITY_NAME:-}"
export BLUETEAM_STIX_IDENTITY_SECTORS="${BLUETEAM_STIX_IDENTITY_SECTORS:-government}"
export BLUETEAM_STIX_IDENTITY_CONTACT="${BLUETEAM_STIX_IDENTITY_CONTACT:-}"
export BLUETEAM_STIX_DEFAULT_TLP="${BLUETEAM_STIX_DEFAULT_TLP:-AMBER}"
export BLUETEAM_STIX_NAMESPACE="${BLUETEAM_STIX_NAMESPACE:-}"
export BLUETEAM_STIX_MARKINGS_FILE="${BLUETEAM_STIX_MARKINGS_FILE:-}"
export BLUETEAM_AUDIT_LOG="${BLUETEAM_AUDIT_LOG:-}"
export BLUETEAM_RATE_LIMIT="${BLUETEAM_RATE_LIMIT:-0}"
# Data masking (six-layer pipeline)
export BLUETEAM_REDACT_PII="${BLUETEAM_REDACT_PII:-true}"
export BLUETEAM_REDACTION_POLICY="${BLUETEAM_REDACTION_POLICY:-protect_victim}"
export BLUETEAM_OWNED_DOMAINS="${BLUETEAM_OWNED_DOMAINS:-tangerangkota.go.id}"
export BLUETEAM_ALLOW_FORENSIC_BYPASS="${BLUETEAM_ALLOW_FORENSIC_BYPASS:-false}"
export BLUETEAM_ALLOW_IDENTITY_REVEAL="${BLUETEAM_ALLOW_IDENTITY_REVEAL:-false}"
export BLUETEAM_ALLOW_RUNTIME_DOMAINS="${BLUETEAM_ALLOW_RUNTIME_DOMAINS:-false}"
export ALLOWED_INTERNAL_DOMAINS="${ALLOWED_INTERNAL_DOMAINS:-}"
export BLUETEAM_ATTACKER_REGISTRY="${BLUETEAM_ATTACKER_REGISTRY:-/var/log/blue-team-mcp/attacker_registry.jsonl}"
export BLUETEAM_ATTACKER_REGISTRY_TTL="${BLUETEAM_ATTACKER_REGISTRY_TTL:-604800}"
export BLUETEAM_ATTACKER_REGISTRY_MAX="${BLUETEAM_ATTACKER_REGISTRY_MAX:-10000}"
export BLUETEAM_FALSE_POSITIVE_KB="${BLUETEAM_FALSE_POSITIVE_KB:-/var/log/blue-team-mcp/false_positive_kb.jsonl}"
export BLUETEAM_CASE_STORE="${BLUETEAM_CASE_STORE:-/var/log/blue-team-mcp/cases.jsonl}"
export BLUETEAM_CASE_MAX="${BLUETEAM_CASE_MAX:-500}"
export HUDSONROCK_BASE_URL="${HUDSONROCK_BASE_URL:-https://cavalier.hudsonrock.com/api/json/v2}"
export OFFENSIVE_AGENCY_CACHE_TTL="${OFFENSIVE_AGENCY_CACHE_TTL:-21600}"
export OFFENSIVE_AGENCY_MAX_RESPONSE_BYTES="${OFFENSIVE_AGENCY_MAX_RESPONSE_BYTES:-2000000}"
export RAPIDAPI_CACHE_TTL="${RAPIDAPI_CACHE_TTL:-604800}"
export BLUETEAM_INDEXER_CACHE_TTL="${BLUETEAM_INDEXER_CACHE_TTL:-30}"
export BLUETEAM_GRAPH_CACHE_TTL="${BLUETEAM_GRAPH_CACHE_TTL:-60}"
export BLUETEAM_FALSE_POSITIVE_TTL="${BLUETEAM_FALSE_POSITIVE_TTL:-2592000}"
export BLUETEAM_FALSE_POSITIVE_MAX="${BLUETEAM_FALSE_POSITIVE_MAX:-5000}"
export BLUETEAM_IOC_STORE="${BLUETEAM_IOC_STORE:-/var/log/blue-team-mcp/ioc_store.jsonl}"
export BLUETEAM_IOC_STORE_MAX="${BLUETEAM_IOC_STORE_MAX:-50000}"
export BLUETEAM_IOC_STORE_TTL="${BLUETEAM_IOC_STORE_TTL:-7776000}"
# Deliberately not defaulted: persistent subject-scoped checkpoint continuity is
# opt-in, so an existing install stays stateless until an admin sets the path above.
export BLUETEAM_LANGGRAPH_NODE_TIMEOUT="${BLUETEAM_LANGGRAPH_NODE_TIMEOUT:-120}"
export BLUETEAM_FORENSIC_TOKEN="${BLUETEAM_FORENSIC_TOKEN:-}"
export BLUETEAM_EXPORT_RETENTION_DAYS="${BLUETEAM_EXPORT_RETENTION_DAYS:-0}"
export BLUETEAM_AUTO_PROMOTE_IPS="${BLUETEAM_AUTO_PROMOTE_IPS:-false}"

# Tool Gating (Phase 2)
export WAZUH_DISABLED_TOOLS="${WAZUH_DISABLED_TOOLS:-}"
export WAZUH_DISABLED_CATEGORIES="${WAZUH_DISABLED_CATEGORIES:-}"
export WAZUH_READ_ONLY="${WAZUH_READ_ONLY:-false}"
export BLUETEAM_CAMPAIGN_SNAPSHOTS="${BLUETEAM_CAMPAIGN_SNAPSHOTS:-/var/log/blue-team-mcp/campaign_snapshots.jsonl}"
export BLUETEAM_BEACON_EXCLUDE_IPS="${BLUETEAM_BEACON_EXCLUDE_IPS:-}"
export BLUETEAM_REDACT_EMAILS="${BLUETEAM_REDACT_EMAILS:-true}"
export BLUETEAM_REDACT_DOMAINS="${BLUETEAM_REDACT_DOMAINS:-true}"
export BLUETEAM_REDACT_LOCATIONS="${BLUETEAM_REDACT_LOCATIONS:-true}"
export BLUETEAM_ALLOW_UNTRUNCATED="${BLUETEAM_ALLOW_UNTRUNCATED:-false}"
export BLUETEAM_ALLOWED_PATHS="${BLUETEAM_ALLOWED_PATHS:-/var:/etc:/home:/opt:/usr}"
export BLUETEAM_CAPTURE_DIR="${BLUETEAM_CAPTURE_DIR:-/tmp}"
export BLUETEAM_CHARACTER_LIMIT="${BLUETEAM_CHARACTER_LIMIT:-100000}"
# Per-file input ceiling, independent of the response cap: a 1 GB document is accepted
# while the response stays capped, truncated only when it exceeds that limit.
export BLUETEAM_MAX_INPUT_FILE_MB="${BLUETEAM_MAX_INPUT_FILE_MB:-1024}"
# Per-request timeout for every outbound upstream call. Netra overrides this per request
# (90s) because its multi-source fan-out takes ~34s; a budget under real latency makes
# healthy lookups count as failures and trips that upstream's circuit breaker.
export HTTP_TIMEOUT="${HTTP_TIMEOUT:-30}"
# Detection engineering: rule staging dirs (staging only, never a live rules path)
export BLUETEAM_YARA_RULES_DIR="${BLUETEAM_YARA_RULES_DIR:-/opt/yara_rules/yara_staging}"
export BLUETEAM_SIGMA_RULES_DIR="${BLUETEAM_SIGMA_RULES_DIR:-/opt/sigma_rules/sigma_staging}"
export BLUETEAM_SIGMA_INDEX_PATTERN="${BLUETEAM_SIGMA_INDEX_PATTERN:-wazuh-alerts-*}"
export BLUETEAM_SIGMA_MONITOR_INTERVAL="${BLUETEAM_SIGMA_MONITOR_INTERVAL:-5}"
export BLUETEAM_SIGMA_VERIFY_FIELDS="${BLUETEAM_SIGMA_VERIFY_FIELDS:-true}"
export BLUETEAM_SIGMA_CHECK_EXISTING="${BLUETEAM_SIGMA_CHECK_EXISTING:-true}"
# Reranker (two-stage retrieval, ON by default; model bootstrapped above)
# A model absent from fastembed's registry stops the server at startup instead of
# silently ranking with BM25 (see RerankConfig.validate).
export BLUETEAM_RERANK_ENABLED="${BLUETEAM_RERANK_ENABLED:-true}"
export BLUETEAM_RERANK_MODEL="${BLUETEAM_RERANK_MODEL:-BAAI/bge-reranker-base}"
export BLUETEAM_RERANK_CACHE_PATH="${BLUETEAM_RERANK_CACHE_PATH:-/opt/blue-team-mcp/rerank-cache}"
export BLUETEAM_RERANK_MAX_CANDIDATES="${BLUETEAM_RERANK_MAX_CANDIDATES:-100}"
export BLUETEAM_RERANK_MODEL_SHA256="${BLUETEAM_RERANK_MODEL_SHA256:-}"
export BLUETEAM_RERANK_ALLOW_DOWNLOAD="${BLUETEAM_RERANK_ALLOW_DOWNLOAD:-false}"
# Local case RAG (opt-in; BLUETEAM_RAG_ENABLED=true requires an absolute BLUETEAM_RAG_DB)
export BLUETEAM_RAG_ENABLED="${BLUETEAM_RAG_ENABLED:-false}"
export BLUETEAM_RAG_DB="${BLUETEAM_RAG_DB:-/opt/blue-team-mcp/rag.db}"
export BLUETEAM_RAG_MODEL="${BLUETEAM_RAG_MODEL:-BAAI/bge-small-en-v1.5}"
export BLUETEAM_RAG_CACHE_PATH="${BLUETEAM_RAG_CACHE_PATH:-/opt/blue-team-mcp/rag-cache}"
export BLUETEAM_RAG_ALLOW_DOWNLOAD="${BLUETEAM_RAG_ALLOW_DOWNLOAD:-false}"
export BLUETEAM_RAG_MAX_CANDIDATES="${BLUETEAM_RAG_MAX_CANDIDATES:-100}"
export BLUETEAM_RAG_TOP_K="${BLUETEAM_RAG_TOP_K:-10}"
export BLUETEAM_RAG_MAX_CHUNKS="${BLUETEAM_RAG_MAX_CHUNKS:-50000}"
export BLUETEAM_RAG_MODEL_SHA256="${BLUETEAM_RAG_MODEL_SHA256:-}"
# Alert-entity clustering (HDBSCAN; needs BLUETEAM_INSTALL_CLUSTER=1 at install time)
export BLUETEAM_CLUSTER_ENABLED="${BLUETEAM_CLUSTER_ENABLED:-false}"
export BLUETEAM_CLUSTER_STORE="${BLUETEAM_CLUSTER_STORE:-/var/log/blue-team-mcp/clusters.db}"
export BLUETEAM_CLUSTER_STORE_MAX="${BLUETEAM_CLUSTER_STORE_MAX:-20000}"
export BLUETEAM_CLUSTER_TTL="${BLUETEAM_CLUSTER_TTL:-86400}"
export BLUETEAM_CLUSTER_MIN_SIZE="${BLUETEAM_CLUSTER_MIN_SIZE:-5}"
export BLUETEAM_CLUSTER_MIN_SAMPLES="${BLUETEAM_CLUSTER_MIN_SAMPLES:-3}"
export BLUETEAM_CLUSTER_ASSIGN_FACTOR="${BLUETEAM_CLUSTER_ASSIGN_FACTOR:-1.0}"
# Laya labeling (needs BLUETEAM_INSTALL_LAYA=1 and a vendored, pinned model directory)
export BLUETEAM_LAYA_ENABLED="${BLUETEAM_LAYA_ENABLED:-false}"
export BLUETEAM_LAYA_BACKEND="${BLUETEAM_LAYA_BACKEND:-onnx}"
export BLUETEAM_LAYA_MODEL_PATH="${BLUETEAM_LAYA_MODEL_PATH:-}"
export BLUETEAM_LAYA_MODEL_SHA256="${BLUETEAM_LAYA_MODEL_SHA256:-}"
export BLUETEAM_LAYA_ALLOW_DOWNLOAD="${BLUETEAM_LAYA_ALLOW_DOWNLOAD:-false}"
export BLUETEAM_LAYA_CONFIDENCE_FLOOR="${BLUETEAM_LAYA_CONFIDENCE_FLOOR:-0.6}"
export BLUETEAM_LAYA_TEMPERATURE="${BLUETEAM_LAYA_TEMPERATURE:-}"
export BLUETEAM_LAYA_MAX_LEN="${BLUETEAM_LAYA_MAX_LEN:-1024}"
export BLUETEAM_LAYA_MAX_CONCURRENCY="${BLUETEAM_LAYA_MAX_CONCURRENCY:-1}"
# CPU hardening: three resident model pools share one CPU, and no runtime download
# happens after install. USE_TF stops transformers probing for TensorFlow.
export USE_TF="${USE_TF:-0}"
export USE_FLAX="${USE_FLAX:-0}"
export TOKENIZERS_PARALLELISM="${TOKENIZERS_PARALLELISM:-false}"
export HF_HUB_OFFLINE="${HF_HUB_OFFLINE:-1}"
export TRANSFORMERS_OFFLINE="${TRANSFORMERS_OFFLINE:-1}"
export OMP_NUM_THREADS="${OMP_NUM_THREADS:-2}"
export MKL_NUM_THREADS="${MKL_NUM_THREADS:-2}"
export OPENBLAS_NUM_THREADS="${OPENBLAS_NUM_THREADS:-2}"
export NUMEXPR_NUM_THREADS="${NUMEXPR_NUM_THREADS:-2}"
export CROWDSEC_CACHE_TTL="${CROWDSEC_CACHE_TTL:-900}"
export BLUETEAM_REDACT_SALT="${BLUETEAM_REDACT_SALT:-}"
export BLUE_TEAM_MCP_SERVER_NAME="${BLUE_TEAM_MCP_SERVER_NAME:-blue_team_mcp}"
export LOG_LEVEL="${LOG_LEVEL:-INFO}"
# Wazuh
export WAZUH_INDEXER_MAX_SIZE="${WAZUH_INDEXER_MAX_SIZE:-10000}"
export WAZUH_API_URL="${WAZUH_API_URL:-}"
export WAZUH_API_USER="${WAZUH_API_USER:-wazuh-wui}"
export WAZUH_API_PASSWORD="${WAZUH_API_PASSWORD:-}"
export WAZUH_API_VERIFY_SSL="${WAZUH_API_VERIFY_SSL:-true}"
export WAZUH_INDEXER_URL="${WAZUH_INDEXER_URL:-}"
export WAZUH_INDEXER_USER="${WAZUH_INDEXER_USER:-admin}"
export WAZUH_INDEXER_PASSWORD="${WAZUH_INDEXER_PASSWORD:-}"
export WAZUH_INDEXER_VERIFY_SSL="${WAZUH_INDEXER_VERIFY_SSL:-true}"
# Transport
export MCP_TRANSPORT="${MCP_TRANSPORT:-stdio}"
export MCP_HOST="${MCP_HOST:-127.0.0.1}"
export MCP_PORT="${MCP_PORT:-8000}"
# Inbound auth: non-loopback bind without MCP_API_KEY refuses to start.
export MCP_API_KEY="${MCP_API_KEY:-}"
export MCP_API_KEY_SCOPES="${MCP_API_KEY_SCOPES:-wazuh:read}"
# Main entry point: modular M14 architecture (main.py + mcp_server/ package)
exec /opt/blue-team-mcp/venv/bin/python3 /opt/blue-team-mcp/main.py "$@"
EOF
chmod +x /usr/local/bin/mcp-server-blueteam

# DEPRECATED standalone wrappers: redirect to the unified server.
for legacy in mcp-server-crowdsec mcp-server-greynoise; do
  cat > "/usr/local/bin/$legacy" << 'EOF'
#!/usr/bin/env bash
echo "[$0] DEPRECATED: redirecting to mcp-server-blueteam (unified server)" >&2
exec /usr/local/bin/mcp-server-blueteam "$@"
EOF
  chmod +x "/usr/local/bin/$legacy"
done

# SSH hardening reminder
echo "[6/7] Ensuring SSH is running..."
if ! systemctl enable --now ssh 2>/dev/null && ! systemctl enable --now sshd 2>/dev/null; then
  echo "  WARNING: could not start sshd - the SSH transport will not accept connections."
fi

# Capability grants (allow tcpdump without root)
echo "[7/7] Granting tcpdump network capture capability..."
if command -v tcpdump >/dev/null 2>&1; then
  setcap cap_net_raw,cap_net_admin=eip "$(command -v tcpdump)" 2>/dev/null || \
    echo "  WARNING: Could not set tcpdump capabilities. Run captures as root."
else
  echo "  tcpdump not installed - skipping capability grant; packet capture tools report unavailable."
fi

# Restart the systemd service if one is present, so the env + model pin take
# effect without manual steps (no-op on fresh installs without a unit).
if systemctl cat blue-team-mcp >/dev/null 2>&1; then
  systemctl daemon-reload 2>/dev/null || true
  if systemctl restart blue-team-mcp 2>/dev/null; then
    echo "  blue-team-mcp.service restarted - rerank env + model pin active."
  else
    echo "  WARNING: could not restart blue-team-mcp.service - restart it manually."
  fi
fi

# API key configuration
echo ""
echo "=============================================="
echo "  Setup complete!"
echo "=============================================="
echo ""
echo "OPTIONAL: Edit $CONFIG_FILE to add API keys and credentials:"
echo ""
echo "  sudo nano $CONFIG_FILE"
echo ""
echo "  Uncomment and set: THREATFOX_API_KEY, ABUSEIPDB_API_KEY (reporting stays off), VIRUSTOTAL_API_KEY,"
echo "  CROWDSEC_API_KEY (free tier at crowdsec.net), NETRA_API_KEY, ARGUS_API_KEY,"
echo "  RAPIDAPI_KEY (budget stays at 0 until you arm it for an incident),"
echo "  VirusTotal stays closed until the quota init command creates its state,"
echo "  WAZUH_API_URL, WAZUH_API_USER, WAZUH_API_PASSWORD,"
echo "  WAZUH_INDEXER_URL, WAZUH_INDEXER_PASSWORD."
echo ""
echo "  MCP_API_KEY (REQUIRED for remote HTTP beyond 127.0.0.1):"
echo "    python3 -c \"import secrets; print('btm_' + secrets.token_urlsafe(32))\""
echo ""
echo "  Performance tuning (all optional, defaults shown):"
echo "    BLUETEAM_CHARACTER_LIMIT=100000
    BLUETEAM_MAX_INPUT_FILE_MB=1024   # max size per document file (parsing tools + PDF RAG ingest)"
echo "    HTTP_TIMEOUT=30                   (seconds per upstream request; Netra is pinned at 90)"
echo "    WAZUH_INDEXER_MAX_SIZE=10000      (docs per page in indexer search)"
echo "    BLUETEAM_ALLOW_UNTRUNCATED=false  (set true for forensic mode)"
echo "    BLUETEAM_ALLOW_IDENTITY_REVEAL=false  (needs BLUETEAM_FORENSIC_TOKEN)"
echo ""
echo "  GreyNoise Community needs no key: greynoise_ip_context works immediately."
echo "  ThreatFox needs a free key: https://threatfox.abuse.ch/api"
echo ""
echo "Wrapper entry points installed:"
echo ""
echo "  mcp-server-blueteam    : All 171 tools (Wazuh, threat intel, host forensics,"
echo "                            Sangfor blocklist, 3-Sum correlation, curated reports,"
echo "                            CrowdSec, GreyNoise, ThreatFox)"
echo "  mcp-server-crowdsec    : DEPRECATED, redirects to mcp-server-blueteam"
echo "  mcp-server-greynoise   : DEPRECATED, redirects to mcp-server-blueteam"
echo ""
echo "Run as a remote HTTP service (no SSH needed):"
echo ""
echo "  MCP_TRANSPORT=streamable_http MCP_HOST=0.0.0.0 MCP_PORT=8000"
echo "    MCP_API_KEY=\"btm_<43-char-base64>\" mcp-server-blueteam   # MCP_API_KEY is REQUIRED here"
echo ""
echo "Then add to your Claude Desktop config on macOS/Windows:"
echo ""
echo "  Option A: Local via SSH:"
echo '  {
    "mcpServers": {
      "blue-team-mcp": {
        "command": "ssh",
        "args": [
          "-i", "/path/to/your/ssh_key",
          "user@DEFENDER_HOST_IP",
          "mcp-server-blueteam"
        ],
        "transport": "stdio"
      }
    }
  }'
echo ""
echo "  Option B: Remote service (no SSH, connects over HTTP):"
echo '  {
    "mcpServers": {
      "blue-team-mcp": {
        "url": "http://DEFENDER_HOST_IP:8000/mcp",
        "transport": "streamable-http"
      }
    }
  }'
echo ""
echo "Test locally first: mcp-server-blueteam"
echo ""
echo "For a persistent remote service, see the systemd unit in docs/INSTALL.md (Section 9)."

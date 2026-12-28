#!/usr/bin/env bash
set -euo pipefail

BACKEND="auto"
INSTALL_DIR="./runtime/llama-server"
MODELS_DIR="./models"
BUILD_FROM_SOURCE=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --backend)
      BACKEND="${2:-auto}"
      shift 2
      ;;
    --install-dir)
      INSTALL_DIR="${2:-./runtime/llama-server}"
      shift 2
      ;;
    --models-dir)
      MODELS_DIR="${2:-./models}"
      shift 2
      ;;
    --build-from-source)
      BUILD_FROM_SOURCE=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--backend auto|cuda|rocm|vulkan|cpu] [--install-dir PATH] [--models-dir PATH] [--build-from-source] [--dry-run]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

echo "=== Local AI Linux Runtime Setup ==="
echo "Requested backend: ${BACKEND} | DryRun: ${DRY_RUN}"

HAS_NVIDIA=0
HAS_ROCM=0
HAS_VULKAN=0

if command -v nvidia-smi >/dev/null 2>&1; then
  HAS_NVIDIA=1
  echo "Detected NVIDIA GPU(s):"
  nvidia-smi --query-gpu=index,name,memory.total --format=csv,noheader || true
fi

if [[ -d /opt/rocm ]] || command -v rocm-smi >/dev/null 2>&1 || command -v rocminfo >/dev/null 2>&1; then
  HAS_ROCM=1
  echo "Detected AMD ROCm environment."
  command -v rocm-smi >/dev/null 2>&1 && rocm-smi --showproductname || true
fi

if command -v vulkaninfo >/dev/null 2>&1; then
  HAS_VULKAN=1
fi

RESOLVED="${BACKEND}"
if [[ "${RESOLVED}" == "auto" ]]; then
  if [[ "${HAS_NVIDIA}" -eq 1 ]]; then
    RESOLVED="cuda"
  elif [[ "${HAS_ROCM}" -eq 1 ]]; then
    RESOLVED="rocm"
  elif [[ "${HAS_VULKAN}" -eq 1 ]]; then
    RESOLVED="vulkan"
  else
    RESOLVED="cpu"
  fi
fi

echo "Selected backend: ${RESOLVED}"

if [[ "${RESOLVED}" == "cuda" && "${HAS_NVIDIA}" -eq 0 ]]; then
  echo "Warning: nvidia-smi not found. Install NVIDIA drivers and CUDA Toolkit before using CUDA." >&2
fi
if [[ "${RESOLVED}" == "rocm" && "${HAS_ROCM}" -eq 0 ]]; then
  echo "Warning: /opt/rocm not found. Install AMD ROCm or rerun with --backend vulkan." >&2
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[DryRun] Would create: ${INSTALL_DIR} and ${MODELS_DIR}"
  if [[ "${BUILD_FROM_SOURCE}" -eq 1 ]]; then
    echo "[DryRun] Would clone ggml-org/llama.cpp and build llama-server for backend=${RESOLVED}"
  else
    echo "[DryRun] Would fetch latest ggml-org/llama.cpp Linux release for backend=${RESOLVED} (or fall back to --build-from-source)"
  fi
  exit 0
fi

mkdir -p "${INSTALL_DIR}" "${MODELS_DIR}"

if [[ "${BUILD_FROM_SOURCE}" -eq 1 ]]; then
  for cmd in git cmake; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
      echo "Missing required build tool: ${cmd}" >&2
      exit 1
    fi
  done
  SRC_DIR="${INSTALL_DIR}/llama.cpp-src"
  if [[ ! -d "${SRC_DIR}" ]]; then
    git clone --depth 1 https://github.com/ggml-org/llama.cpp.git "${SRC_DIR}"
  fi
  BUILD_DIR="${SRC_DIR}/build-${RESOLVED}"
  CMAKE_ARGS=(-S "${SRC_DIR}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release -DLLAMA_BUILD_SERVER=ON)
  case "${RESOLVED}" in
    cuda) CMAKE_ARGS+=(-DGGML_CUDA=ON) ;;
    rocm)
      CMAKE_ARGS+=(-DGGML_HIP=ON)
      if [[ -n "${AMDGPU_TARGETS:-}" ]]; then
        CMAKE_ARGS+=(-DAMDGPU_TARGETS="${AMDGPU_TARGETS}")
      fi
      ;;
    vulkan) CMAKE_ARGS+=(-DGGML_VULKAN=ON) ;;
    cpu) ;;
  esac
  cmake "${CMAKE_ARGS[@]}"
  cmake --build "${BUILD_DIR}" --config Release --target llama-server -j "$(nproc)"
  cp -f "${BUILD_DIR}/bin/llama-server" "${INSTALL_DIR}/"
  cp -f "${BUILD_DIR}"/bin/*.so* "${INSTALL_DIR}/" 2>/dev/null || true
else
  if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 is required to query GitHub Releases (or pass --build-from-source)." >&2
    exit 1
  fi
  ASSETS="$(python3 - "${RESOLVED}" <<'PY'
import json, re, sys, urllib.request
backend = sys.argv[1]
req = urllib.request.Request(
    "https://api.github.com/repos/ggml-org/llama.cpp/releases/latest",
    headers={"User-Agent": "local-ai-setup"},
)
with urllib.request.urlopen(req, timeout=30) as r:
    rel = json.load(r)
patterns = {
    "cuda": r"^llama-b.*-bin-ubuntu-cuda-.*x64\.tar\.gz$",
    "rocm": r"^llama-b.*-bin-ubuntu-rocm-.*x64\.tar\.gz$",
    "vulkan": r"^llama-b.*-bin-ubuntu-vulkan-x64\.tar\.gz$",
    "cpu": r"^llama-b.*-bin-ubuntu-x64\.tar\.gz$",
}
rx = re.compile(patterns.get(backend, patterns["cpu"]))
bin_url = ""
cudart_url = ""
assets = rel.get("assets", [])
for a in assets:
    name = a.get("name", "")
    if rx.search(name):
        bin_url = a["browser_download_url"]
        break
if backend == "cuda" and bin_url:
    m = re.search(r"cuda-(\d+\.\d+)-x64\.tar\.gz$", bin_url)
    if m:
        cuda_ver = re.escape(m.group(1))
        crx = re.compile(rf"^cudart-llama-b.*-bin-ubuntu-cuda-{cuda_ver}-x64\.tar\.gz$")
        for a in assets:
            if crx.search(a.get("name", "")):
                cudart_url = a["browser_download_url"]
                break
if bin_url:
    print(bin_url)
if cudart_url:
    print(cudart_url)
PY
)"
  if [[ -z "${ASSETS}" ]]; then
    echo "No prebuilt Linux asset matched backend=${RESOLVED}. Re-run with --build-from-source." >&2
    exit 1
  fi
  while IFS= read -r ASSET_URL; do
    [[ -n "${ASSET_URL}" ]] || continue
    TMP_TGZ="$(mktemp --suffix=.tar.gz)"
    echo "Downloading ${ASSET_URL}..."
    curl -fsSL "${ASSET_URL}" -o "${TMP_TGZ}"
    tar -xzf "${TMP_TGZ}" -C "${INSTALL_DIR}"
    rm -f "${TMP_TGZ}"
  done <<< "${ASSETS}"
fi

SERVER_BIN="$(find "${INSTALL_DIR}" -maxdepth 3 -type f -name 'llama-server' | head -n 1)"
if [[ -z "${SERVER_BIN}" ]]; then
  echo "llama-server binary not found under ${INSTALL_DIR}" >&2
  exit 1
fi
chmod +x "${SERVER_BIN}"
SO_DIRS="$(find "${INSTALL_DIR}" -name '*.so*' -exec dirname {} \; 2>/dev/null | sort -u | paste -sd: - || true)"
echo "Installed: ${SERVER_BIN}"
if [[ -n "${SO_DIRS}" ]]; then
  LD_LIBRARY_PATH="${SO_DIRS}:${LD_LIBRARY_PATH:-}" "${SERVER_BIN}" --version
else
  "${SERVER_BIN}" --version
fi
echo "Setup complete! Drop your .gguf models into: ${MODELS_DIR}"

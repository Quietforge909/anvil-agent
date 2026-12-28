#!/usr/bin/env bash
# Generic Linux GPU Pod launcher for Clore.ai, RunPod, Vast.ai, or bare-metal Linux.
# Auto-detects NVIDIA CUDA vs AMD ROCm, installs build deps (incl. libcurl4-openssl-dev
# and nvidia-cuda-toolkit when nvcc is missing on CUDA pods), builds llama-server with
# HuggingFace (-hf) support enabled, supports --model / --hf-repo / --model-url,
# and optionally runs in --daemon mode waiting for /health readiness.
#
# Usage:
#   bash setup/linux/setup-pod.sh [--model /workspace/model.gguf | --hf-repo org/repo:Q4_K_M | --model-url https://...]
#                                 [--port 8080] [--host 127.0.0.1] [--ctx-size 32768]
#                                 [--kv-k q8_0] [--kv-v q8_0] [--ngl all]
#                                 [--reasoning-format auto] [--daemon] [--install-only]

set -euo pipefail

MODEL=""
HF_REPO=""
MODEL_URL=""
PORT="8080"
HOST="127.0.0.1"
CTX_SIZE="32768"
KV_K="q8_0"
KV_V="q8_0"
NGL="all"
REASONING_FORMAT="auto"
DAEMON="0"
INSTALL_ONLY="0"
LLAMA_DIR="${LLAMA_DIR:-/opt/llama.cpp}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --model) MODEL="${2:-}"; shift 2 ;;
    --hf-repo) HF_REPO="${2:-}"; shift 2 ;;
    --model-url) MODEL_URL="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --host) HOST="${2:-}"; shift 2 ;;
    --ctx-size) CTX_SIZE="${2:-}"; shift 2 ;;
    --kv-k) KV_K="${2:-}"; shift 2 ;;
    --kv-v) KV_V="${2:-}"; shift 2 ;;
    --ngl) NGL="${2:-}"; shift 2 ;;
    --reasoning-format) REASONING_FORMAT="${2:-}"; shift 2 ;;
    --daemon) DAEMON="1"; shift ;;
    --install-only) INSTALL_ONLY="1"; shift ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

detect_backend() {
  if command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi -L >/dev/null 2>&1; then
    echo "cuda"
  elif command -v rocm-smi >/dev/null 2>&1 || [[ -d /opt/rocm ]]; then
    echo "rocm"
  else
    echo "cpu"
  fi
}

find_llama_server() {
  if command -v llama-server >/dev/null 2>&1; then
    command -v llama-server
    return 0
  fi
  for candidate in \
    "${LLAMA_DIR}/build/bin/llama-server" \
    "/workspace/llama.cpp/build/bin/llama-server" \
    "/usr/local/bin/llama-server"; do
    if [[ -x "${candidate}" ]]; then
      echo "${candidate}"
      return 0
    fi
  done
  return 1
}

find_nvcc() {
  if command -v nvcc >/dev/null 2>&1; then
    command -v nvcc
    return 0
  fi
  local candidate
  for candidate in \
    /usr/local/cuda/bin/nvcc \
    /usr/local/cuda-*/bin/nvcc \
    /opt/cuda/bin/nvcc \
    /usr/bin/nvcc; do
    if [[ -x "${candidate}" ]]; then
      echo "${candidate}"
      return 0
    fi
  done
  return 1
}

has_libcurl_dev() {
  if command -v dpkg-query >/dev/null 2>&1; then
    dpkg-query -W -f='${Status}' libcurl4-openssl-dev 2>/dev/null | grep -q "install ok installed" && return 0
  fi
  if command -v pkg-config >/dev/null 2>&1; then
    pkg-config --exists libcurl 2>/dev/null && return 0
  fi
  return 1
}

ensure_build_deps() {
  local need_apt=0
  local pkgs=(cmake git curl build-essential libcurl4-openssl-dev pkg-config ca-certificates)
  for tool in git cmake make curl g++; do
    command -v "${tool}" >/dev/null 2>&1 || need_apt=1
  done
  if ! has_libcurl_dev; then
    need_apt=1
  fi
  if [[ "${need_apt}" -eq 1 ]] && command -v apt-get >/dev/null 2>&1; then
    echo "[setup-pod] Installing build dependencies (incl. libcurl4-openssl-dev) via apt-get..."
    DEBIAN_FRONTEND=noninteractive apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}"
  fi
}

ensure_cuda_toolkit() {
  local nvcc_bin=""
  if nvcc_bin="$(find_nvcc)"; then
    echo "${nvcc_bin}"
    return 0
  fi
  if command -v apt-get >/dev/null 2>&1; then
    echo "[setup-pod] nvcc not found; installing nvidia-cuda-toolkit via apt-get..." >&2
    DEBIAN_FRONTEND=noninteractive apt-get update -y >&2
    if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nvidia-cuda-toolkit >&2; then
      echo "[setup-pod] Retrying with cuda-toolkit..." >&2
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends cuda-toolkit >&2 || true
    fi
    if nvcc_bin="$(find_nvcc)"; then
      echo "${nvcc_bin}"
      return 0
    fi
  fi
  return 1
}

_check_cc_cxx() {
  local test_out="/tmp/local-ai-cc-check"
  printf 'int main(void){return 0;}\n' | cc -x c - -o "${test_out}" >/dev/null 2>&1 || return 1
  printf '#include <cmath>\nint main(){return (int)std::sin(0.0);}\n' | c++ -x c++ - -o "${test_out}" >/dev/null 2>&1 || return 1
  rm -f "${test_out}"
  return 0
}

ensure_working_c_linker() {
  if _check_cc_cxx; then
    return 0
  fi
  echo "[setup-pod] Repairing container C/C++ linker / libc symlinks..."
  local arch_dir
  arch_dir="$(gcc -print-multiarch 2>/dev/null || echo x86_64-linux-gnu)"
  [[ -n "${arch_dir}" ]] || arch_dir="x86_64-linux-gnu"
  local lib_canon usr_lib_canon
  lib_canon="$(readlink -f /lib 2>/dev/null || echo /lib)"
  usr_lib_canon="$(readlink -f /usr/lib 2>/dev/null || echo /usr/lib)"
  if [[ "${lib_canon}" != "${usr_lib_canon}" ]]; then
    mkdir -p "/lib/${arch_dir}" /lib64
    shopt -s nullglob
    local so target
    for so in "/usr/lib/${arch_dir}"/*.so*; do
      target="/lib/${arch_dir}/$(basename "${so}")"
      if [[ ! -e "${target}" ]]; then
        ln -sf "${so}" "${target}"
      fi
    done
    for so in "/usr/lib/${arch_dir}"/ld-linux-*.so*; do
      target="/lib64/$(basename "${so}")"
      if [[ ! -e "${target}" ]]; then
        ln -sf "${so}" "${target}"
      fi
    done
    shopt -u nullglob
  fi
  ldconfig >/dev/null 2>&1 || true
  if _check_cc_cxx; then
    return 0
  fi
  if command -v apt-get >/dev/null 2>&1; then
    echo "[setup-pod] Reinstalling libc6, libc6-dev, g++, and build-essential..."
    DEBIAN_FRONTEND=noninteractive apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall --no-install-recommends libc6 libc6-dev g++ build-essential
    ldconfig >/dev/null 2>&1 || true
  fi
  rm -f /tmp/local-ai-cc-check
}

install_prebuilt_llama_server() {
  local backend="$1"
  [[ "$(uname -m)" == "x86_64" ]] || return 1
  [[ "${backend}" == "cuda" || "${backend}" == "cpu" ]] || return 1
  if command -v apt-get >/dev/null 2>&1; then
    local need_pre=0
    for cmd in curl tar; do
      command -v "${cmd}" >/dev/null 2>&1 || need_pre=1
    done
    if [[ "${need_pre}" -eq 1 ]] || ! ldconfig -p 2>/dev/null | grep -q "libgomp\.so\.1"; then
      echo "[setup-pod] Installing runtime deps (curl, tar, ca-certificates, libgomp1)..."
      DEBIAN_FRONTEND=noninteractive apt-get update -y
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl tar ca-certificates libgomp1 || true
    fi
  fi
  echo "[setup-pod] Checking official prebuilt llama.cpp (${backend}) release..."
  local rel_json=""
  rel_json="$(curl -fsSL -H 'User-Agent: local-ai-setup-pod' 'https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=10' 2>/dev/null || true)"
  [[ -n "${rel_json}" ]] || return 1

  local bin_url="" cudart_url=""
  if [[ "${backend}" == "cuda" ]]; then
    bin_url="$(printf '%s' "${rel_json}" | grep -oE 'https://github\.com/ggml-org/llama\.cpp/releases/download/b[0-9]+/llama-b[0-9]+-bin-ubuntu-cuda-12\.8-x64\.tar\.gz' | head -n 1 || true)"
    cudart_url="$(printf '%s' "${rel_json}" | grep -oE 'https://github\.com/ggml-org/llama\.cpp/releases/download/b[0-9]+/cudart-llama-b[0-9]+-bin-ubuntu-cuda-12\.8-x64\.tar\.gz' | head -n 1 || true)"
    [[ -n "${bin_url}" && -n "${cudart_url}" ]] || return 1
  else
    bin_url="$(printf '%s' "${rel_json}" | grep -oE 'https://github\.com/ggml-org/llama\.cpp/releases/download/b[0-9]+/llama-b[0-9]+-bin-ubuntu-x64\.tar\.gz' | head -n 1 || true)"
    [[ -n "${bin_url}" ]] || return 1
  fi

  local prebuilt_dir="${LLAMA_DIR}/prebuilt"
  rm -rf "${prebuilt_dir}"
  mkdir -p "${prebuilt_dir}"
  echo "[setup-pod] Downloading prebuilt llama.cpp binary tarball..."
  if ! curl -fsSL -o /tmp/llama-prebuilt.tar.gz "${bin_url}"; then
    rm -f /tmp/llama-prebuilt.tar.gz
    return 1
  fi
  tar -xzf /tmp/llama-prebuilt.tar.gz -C "${prebuilt_dir}"
  rm -f /tmp/llama-prebuilt.tar.gz

  if [[ -n "${cudart_url}" ]]; then
    echo "[setup-pod] Downloading matching CUDA 12.8 runtime tarball..."
    if ! curl -fsSL -o /tmp/llama-cudart.tar.gz "${cudart_url}"; then
      rm -f /tmp/llama-cudart.tar.gz
      return 1
    fi
    tar -xzf /tmp/llama-cudart.tar.gz -C "${prebuilt_dir}"
    rm -f /tmp/llama-cudart.tar.gz
  fi

  local real_bin=""
  real_bin="$(find "${prebuilt_dir}" -type f -name llama-server | head -n 1 || true)"
  [[ -n "${real_bin}" ]] || return 1
  chmod +x "${real_bin}"

  local so_dirs=""
  so_dirs="$(find "${prebuilt_dir}" -name '*.so*' -exec dirname {} \; 2>/dev/null | sort -u | paste -sd: - || true)"
  cat > /usr/local/bin/llama-server <<WRAPPER_EOF
#!/usr/bin/env bash
export LD_LIBRARY_PATH="${so_dirs}:\${LD_LIBRARY_PATH:-}"
exec "${real_bin}" "\$@"
WRAPPER_EOF
  chmod +x /usr/local/bin/llama-server

  if ! /usr/local/bin/llama-server --version >/dev/null 2>&1; then
    echo "[setup-pod] Prebuilt llama-server failed --version check; falling back to source build."
    rm -f /usr/local/bin/llama-server
    return 1
  fi
  if [[ "${backend}" == "cuda" ]] && ! /usr/local/bin/llama-server --list-devices 2>&1 | grep -qi "CUDA"; then
    echo "[setup-pod] Prebuilt llama-server did not detect CUDA device; falling back to source build."
    rm -f /usr/local/bin/llama-server
    return 1
  fi
  echo "[setup-pod] Prebuilt llama-server verified (${backend})."
  return 0
}

build_llama_server() {
  local backend="$1"
  ensure_build_deps
  ensure_working_c_linker
  echo "[setup-pod] Building llama-server (${backend}) in ${LLAMA_DIR}..."
  if [[ ! -f "${LLAMA_DIR}/CMakeLists.txt" ]]; then
    if [[ -d "${LLAMA_DIR}" ]]; then
      echo "[setup-pod] ${LLAMA_DIR} exists without CMakeLists.txt; re-cloning llama.cpp..."
      local saved_prebuilt=""
      if [[ -d "${LLAMA_DIR}/prebuilt" ]]; then
        saved_prebuilt="/tmp/llama-prebuilt-saved-$$"
        rm -rf "${saved_prebuilt}"
        mv "${LLAMA_DIR}/prebuilt" "${saved_prebuilt}" || true
      fi
      rm -rf "${LLAMA_DIR}"
      git clone --depth 1 https://github.com/ggml-org/llama.cpp.git "${LLAMA_DIR}"
      if [[ -n "${saved_prebuilt}" && -d "${saved_prebuilt}" ]]; then
        mv "${saved_prebuilt}" "${LLAMA_DIR}/prebuilt" || true
      fi
    else
      git clone --depth 1 https://github.com/ggml-org/llama.cpp.git "${LLAMA_DIR}"
    fi
  fi
  # Clean incomplete build directory when llama-server isn't built yet.
  if [[ ! -x "${LLAMA_DIR}/build/bin/llama-server" ]]; then
    rm -rf "${LLAMA_DIR}/build"
  fi
  local cmake_flags=(-B "${LLAMA_DIR}/build" -S "${LLAMA_DIR}" -DCMAKE_BUILD_TYPE=Release -DLLAMA_CURL=ON)
  case "${backend}" in
    cuda)
      local nvcc_bin=""
      if nvcc_bin="$(ensure_cuda_toolkit)"; then
        local cuda_bin_dir
        cuda_bin_dir="$(dirname "${nvcc_bin}")"
        local cuda_root
        cuda_root="$(dirname "${cuda_bin_dir}")"
        export PATH="${cuda_bin_dir}:${PATH}"
        export CUDAToolkit_ROOT="${cuda_root}"
        for d in /usr/lib/nvidia-cuda-toolkit/bin /usr/lib/nvidia-cuda-toolkit/nvvm/bin /usr/local/cuda/bin /usr/local/cuda/nvvm/bin; do
          [[ -d "${d}" ]] && export PATH="${d}:${PATH}"
        done
        local cicc_bin=""
        cicc_bin="$(command -v cicc 2>/dev/null || find /usr/lib/nvidia-cuda-toolkit /usr/local/cuda* /opt/cuda* /usr/lib -maxdepth 5 -name cicc -type f 2>/dev/null | head -n 1 || true)"
        if [[ -z "${cicc_bin}" ]] && command -v apt-get >/dev/null 2>&1; then
          echo "[setup-pod] cicc not found; installing full nvidia-cuda-toolkit..."
          DEBIAN_FRONTEND=noninteractive apt-get update -y
          DEBIAN_FRONTEND=noninteractive apt-get install -y nvidia-cuda-toolkit || true
          cicc_bin="$(command -v cicc 2>/dev/null || find /usr/lib/nvidia-cuda-toolkit /usr/local/cuda* /opt/cuda* /usr/lib -maxdepth 5 -name cicc -type f 2>/dev/null | head -n 1 || true)"
        fi
        if [[ -n "${cicc_bin}" ]]; then
          export PATH="$(dirname "${cicc_bin}"):${PATH}"
          echo "[setup-pod] Using cicc: ${cicc_bin}"
        fi
        echo "[setup-pod] Using nvcc: ${nvcc_bin} (CUDAToolkit_ROOT=${cuda_root})"
        cmake_flags+=(
          -DGGML_CUDA=ON
          -DCMAKE_CUDA_COMPILER="${nvcc_bin}"
          -DCMAKE_CUDA_ARCHITECTURES=native
        )
        if [[ "${cuda_root}" != "/usr" ]]; then
          cmake_flags+=(-DCUDAToolkit_ROOT="${cuda_root}")
        fi
        local nvcc_src="/tmp/local-ai-nvcc-check.cu"
        local nvcc_obj="/tmp/local-ai-nvcc-check.o"
        printf '__global__ void k(){}\n' > "${nvcc_src}"
        if ! "${nvcc_bin}" -c "${nvcc_src}" -o "${nvcc_obj}" >/dev/null 2>&1; then
          if ! command -v g++-12 >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
            echo "[setup-pod] Default g++ rejected by nvcc; installing gcc-12 g++-12..."
            DEBIAN_FRONTEND=noninteractive apt-get update -y
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc-12 g++-12 || true
          fi
          if command -v g++-12 >/dev/null 2>&1 && "${nvcc_bin}" -ccbin "$(command -v g++-12)" -c "${nvcc_src}" -o "${nvcc_obj}" >/dev/null 2>&1; then
            local cuda_host_cxx
            cuda_host_cxx="$(command -v g++-12)"
            echo "[setup-pod] Using CUDA host compiler: ${cuda_host_cxx}"
            cmake_flags+=(-DCMAKE_CUDA_HOST_COMPILER="${cuda_host_cxx}")
          else
            echo "[setup-pod] Falling back to -allow-unsupported-compiler for nvcc"
            cmake_flags+=(-DCMAKE_CUDA_FLAGS=-allow-unsupported-compiler)
          fi
        fi
        rm -f "${nvcc_src}" "${nvcc_obj}"
      else
        echo "[setup-pod] ERROR: CUDA GPU detected but nvcc could not be found or installed." >&2
        exit 1
      fi
      ;;
    rocm)
      cmake_flags+=(-DGGML_HIP=ON)
      ;;
    cpu)
      ;;
  esac
  cmake "${cmake_flags[@]}"
  cmake --build "${LLAMA_DIR}/build" --config Release --target llama-server -j "$(nproc)"
}

download_model_url() {
  local url="$1"
  local dest_dir="/workspace/models"
  [[ -d /workspace ]] || dest_dir="/root/models"
  mkdir -p "${dest_dir}"
  local fname
  fname="$(basename "${url%%\?*}")"
  [[ -n "${fname}" ]] || fname="model.gguf"
  local dest="${dest_dir}/${fname}"
  echo "[setup-pod] Downloading model to ${dest}..."
  curl -fSL -C - -o "${dest}" "${url}"
  echo "${dest}"
}

BACKEND="$(detect_backend)"
echo "[setup-pod] Detected GPU backend: ${BACKEND}"

if ! LLAMA_BIN="$(find_llama_server)"; then
  if ! install_prebuilt_llama_server "${BACKEND}"; then
    build_llama_server "${BACKEND}"
  fi
  LLAMA_BIN="$(find_llama_server)"
fi
echo "[setup-pod] Using llama-server: ${LLAMA_BIN}"

if [[ "${INSTALL_ONLY}" == "1" ]]; then
  echo "[setup-pod] Install complete."
  exit 0
fi

MODEL_ARGS=()
if [[ -n "${HF_REPO}" ]]; then
  echo "[setup-pod] Using HuggingFace repo: ${HF_REPO}"
  MODEL_ARGS=(-hf "${HF_REPO}")
elif [[ -n "${MODEL_URL}" ]]; then
  if [[ "${MODEL_URL}" != https://* ]]; then
    echo "Error: --model-url must start with https://" >&2
    exit 2
  fi
  ensure_build_deps
  MODEL="$(download_model_url "${MODEL_URL}")"
  MODEL_ARGS=(--model "${MODEL}")
elif [[ -n "${MODEL}" ]]; then
  if [[ ! -f "${MODEL}" ]]; then
    echo "Error: model file not found: ${MODEL}" >&2
    exit 1
  fi
  MODEL_ARGS=(--model "${MODEL}")
else
  echo "Error: specify --model, --hf-repo, or --model-url (or --install-only)." >&2
  exit 2
fi

LAUNCH_ARGS=(
  "${MODEL_ARGS[@]}"
  --host "${HOST}"
  --port "${PORT}"
  --ctx-size "${CTX_SIZE}"
  --gpu-layers "${NGL}"
  --jinja
  --metrics
  --flash-attn on
  --cache-type-k "${KV_K}"
  --cache-type-v "${KV_V}"
  --ctx-checkpoints 4
)
if [[ "${REASONING_FORMAT}" != "none" ]]; then
  LAUNCH_ARGS+=(--reasoning-format "${REASONING_FORMAT}")
fi

if [[ "${DAEMON}" == "1" ]]; then
  LOG_FILE="/tmp/llama-pod.log"
  echo "[setup-pod] Starting llama-server daemon on ${HOST}:${PORT} (ctx=${CTX_SIZE}, kv=${KV_K}/${KV_V}, ngl=${NGL})..."
  pkill -f "llama-server.*--port ${PORT}" >/dev/null 2>&1 || true
  sleep 1
  nohup "${LLAMA_BIN}" "${LAUNCH_ARGS[@]}" > "${LOG_FILE}" 2>&1 < /dev/null &
  LLAMA_PID=$!
  echo "[setup-pod] Spawned PID ${LLAMA_PID}; waiting for /health..."
  for _ in $(seq 1 150); do
    if ! kill -0 "${LLAMA_PID}" >/dev/null 2>&1; then
      echo "[setup-pod] ERROR: llama-server exited early. Last log lines:" >&2
      tail -n 30 "${LOG_FILE}" >&2 || true
      exit 1
    fi
    if curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1 \
      && (curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/v1/models" >/dev/null 2>&1 || curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/props" >/dev/null 2>&1); then
      echo "[setup-pod] READY: llama-server healthy on 127.0.0.1:${PORT} (PID ${LLAMA_PID})"
      exit 0
    fi
    sleep 2
  done
  echo "[setup-pod] ERROR: timed out waiting for /health after 300s." >&2
  tail -n 30 "${LOG_FILE}" >&2 || true
  exit 1
fi

echo "[setup-pod] Starting llama-server on ${HOST}:${PORT} (ctx=${CTX_SIZE}, kv=${KV_K}/${KV_V}, ngl=${NGL})..."
exec "${LLAMA_BIN}" "${LAUNCH_ARGS[@]}"

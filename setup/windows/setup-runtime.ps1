<#
.SYNOPSIS
  Auto-detect NVIDIA (CUDA) / AMD (ROCm/HIP) / Vulkan / CPU on Windows and set up llama-server.
.PARAMETER Backend
  auto | cuda | rocm | vulkan | cpu (default: auto)
.PARAMETER InstallDir
  Target directory for llama-server binaries (default: .\runtime\llama-server)
.PARAMETER ModelsDir
  Directory for user GGUF models (default: .\models)
.PARAMETER BuildFromSource
  Clone and build llama.cpp from source with CMake instead of downloading a prebuilt release.
.PARAMETER DryRun
  Print detected hardware, backend selection, and planned actions without modifying files.
#>
param(
    [ValidateSet("auto", "cuda", "rocm", "vulkan", "cpu")]
    [string]$Backend = "auto",
    [string]$InstallDir = ".\runtime\llama-server",
    [string]$ModelsDir = ".\models",
    [switch]$BuildFromSource,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

Write-Host "=== Local AI Windows Runtime Setup ==="
Write-Host "Requested backend: $Backend | DryRun: $DryRun"

# 1. Detect GPUs via CIM
$gpus = @()
try {
    $gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object {
        [PSCustomObject]@{
            Name = [string]$_.Name
            Driver = [string]$_.DriverVersion
            VramMB = if ($_.AdapterRAM) { [math]::Round($_.AdapterRAM / 1MB) } else { 0 }
        }
    })
} catch {
    Write-Warning "Could not query Win32_VideoController: $($_.Exception.Message)"
}

Write-Host "`nDetected GPUs:"
foreach ($g in $gpus) {
    Write-Host "  - $($g.Name) (driver $($g.Driver))"
}

$hasNvidia = ($gpus | Where-Object { $_.Name -match "NVIDIA|GeForce|RTX|GTX|Quadro|Tesla" }).Count -gt 0
$hasAmd = ($gpus | Where-Object { $_.Name -match "AMD|Radeon|Instinct" }).Count -gt 0
$hasNvidiaSmi = [bool](Get-Command "nvidia-smi" -ErrorAction SilentlyContinue)
$hasNvcc = [bool](Get-Command "nvcc" -ErrorAction SilentlyContinue)
$rocmPath = $null
if ($env:HIP_PATH -and (Test-Path $env:HIP_PATH)) {
    $rocmPath = $env:HIP_PATH
} elseif (Test-Path "C:\Program Files\AMD\ROCm") {
    $latest = Get-ChildItem "C:\Program Files\AMD\ROCm" -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
    if ($latest) { $rocmPath = $latest.FullName }
}
$hasRocm = [bool]$rocmPath

Write-Host "`nRuntime tools:"
Write-Host "  nvidia-smi : $hasNvidiaSmi"
Write-Host "  nvcc (CUDA): $hasNvcc"
Write-Host "  ROCm/HIP   : $(if ($hasRocm) { $rocmPath } else { 'not found' })"

# 2. Resolve backend
$resolved = $Backend
if ($resolved -eq "auto") {
    if ($hasNvidia) {
        $resolved = "cuda"
    } elseif ($hasAmd -and $hasRocm) {
        $resolved = "rocm"
    } elseif ($hasAmd) {
        $resolved = "vulkan"
    } else {
        $resolved = "cpu"
    }
}
Write-Host "`nSelected backend: $resolved"

# 3. Guided prerequisite checks (never silently overwrite user drivers)
if ($resolved -eq "cuda" -and -not $hasNvidiaSmi) {
    Write-Warning "NVIDIA GPU/driver utility (nvidia-smi) not found. Install the latest NVIDIA Studio/Game Ready driver before running CUDA workloads."
}
if ($resolved -eq "rocm" -and -not $hasRocm) {
    Write-Warning "AMD ROCm/HIP SDK not detected (HIP_PATH / C:\Program Files\AMD\ROCm). Install AMD HIP SDK for Windows or rerun with -Backend vulkan."
}

if ($DryRun) {
    Write-Host "`n[DryRun] Would create directories:"
    Write-Host "  InstallDir: $InstallDir"
    Write-Host "  ModelsDir : $ModelsDir"
    if ($BuildFromSource) {
        $cmakeFlag = switch ($resolved) {
            "cuda" { "-DGGML_CUDA=ON" }
            "rocm" { "-DGGML_HIP=ON" }
            "vulkan" { "-DGGML_VULKAN=ON" }
            default { "" }
        }
        Write-Host "[DryRun] Would clone ggml-org/llama.cpp and build llama-server with CMake flag: $cmakeFlag"
    } else {
        Write-Host "[DryRun] Would query GitHub Releases (ggml-org/llama.cpp) for Windows $resolved asset and extract into $InstallDir"
    }
    Write-Host "[DryRun] Complete (no files modified)."
    exit 0
}

# 4. Create directories
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
New-Item -ItemType Directory -Path $ModelsDir -Force | Out-Null

if ($BuildFromSource) {
    if (-not (Get-Command "git" -ErrorAction SilentlyContinue) -or -not (Get-Command "cmake" -ErrorAction SilentlyContinue)) {
        throw "Building from source requires both 'git' and 'cmake' on PATH."
    }
    $srcDir = Join-Path $InstallDir "llama.cpp-src"
    if (-not (Test-Path $srcDir)) {
        git clone --depth 1 https://github.com/ggml-org/llama.cpp.git $srcDir
        if ($LASTEXITCODE -ne 0) { throw "git clone failed" }
    }
    $buildDir = Join-Path $srcDir "build-$resolved"
    $cmakeArgs = @("-S", $srcDir, "-B", $buildDir, "-DCMAKE_BUILD_TYPE=Release", "-DLLAMA_BUILD_SERVER=ON")
    if ($resolved -eq "cuda") { $cmakeArgs += "-DGGML_CUDA=ON" }
    elseif ($resolved -eq "rocm") { $cmakeArgs += "-DGGML_HIP=ON" }
    elseif ($resolved -eq "vulkan") { $cmakeArgs += "-DGGML_VULKAN=ON" }
    cmake @cmakeArgs
    if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }
    cmake --build $buildDir --config Release --target llama-server -j
    if ($LASTEXITCODE -ne 0) { throw "cmake build failed" }
    $builtExe = Get-ChildItem -Path $buildDir -Filter "llama-server.exe" -Recurse | Select-Object -First 1
    if (-not $builtExe) { throw "Built llama-server.exe not found in $buildDir" }
    Copy-Item -Path (Join-Path $builtExe.DirectoryName "*") -Destination $InstallDir -Force
} else {
    Write-Host "`nQuerying latest ggml-org/llama.cpp release on GitHub..."
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/ggml-org/llama.cpp/releases/latest" -Headers @{ "User-Agent" = "local-ai-setup" }
    $pattern = switch ($resolved) {
        "cuda" { "win-cuda-.*-x64\.zip$" }
        "rocm" { "win-hip-radeon-x64\.zip$" }
        "vulkan" { "win-vulkan-x64\.zip$" }
        default { "win-cpu-x64\.zip$" }
    }
    $asset = $release.assets | Where-Object { $_.name -match $pattern } | Select-Object -First 1
    if (-not $asset) {
        Write-Warning "No prebuilt Windows asset matched /$pattern/ in $($release.tag_name). Try -BuildFromSource or -Backend vulkan."
        exit 1
    }
    $zipPath = Join-Path $env:TEMP $asset.name
    Write-Host "Downloading $($asset.name)..."
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zipPath
    Write-Host "Extracting to $InstallDir..."
    Expand-Archive -Path $zipPath -DestinationPath $InstallDir -Force
    Remove-Item -Path $zipPath -Force -ErrorAction SilentlyContinue
}

# 5. Verify llama-server.exe
$serverExe = Get-ChildItem -Path $InstallDir -Filter "llama-server.exe" -Recurse | Select-Object -First 1
if (-not $serverExe) {
    throw "llama-server.exe was not found under $InstallDir after setup."
}
Write-Host "`nInstalled: $($serverExe.FullName)"
& $serverExe.FullName --version
Write-Host "`nSetup complete! Drop your .gguf models into: $((Resolve-Path $ModelsDir).Path)"

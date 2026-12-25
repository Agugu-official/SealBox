<#
.SYNOPSIS
    Cross-compiles SealBox native Android libraries (lib7z.so, libsealbox_ffi.so,
    libc++_shared.so) and generates UniFFI Kotlin bindings for Stage 5 Android Client.

.DESCRIPTION
    Windows PowerShell 5.1 compatible native build driver enforcing SealBox Stage 5 gates:
      1. Strict full/foss dual-track via SEALBOX_ENABLE_UNRAR and `sealbox-ffi --features foss`.
      2. Android 15+ 16 KB ELF page alignment (`-Wl,-z,max-page-size=16384`).
      3. Single shared `libc++_shared.so` from the exact same NDK sysroot (no mixed c++_static).
      4. Preserves exported `uniffi_*` symbols (`strip = "debuginfo"` override for cdylib).
      5. Runs `uniffi-bindgen generate --language kotlin` using `android/uniffi.toml`.
      6. Optional ELF alignment (`llvm-readelf -l`) & symbol (`llvm-nm -D`) verification.
#>
param(
    [ValidateSet("full", "foss")]
    [string]$Edition = "full",

    [string[]]$Abis = @("arm64-v8a"),

    [ValidateSet("release-small", "release", "debug")]
    [string]$Profile = "release-small",

    [int]$ApiLevel = 26,

    [ValidateSet("zstd", "official")]
    [string]$Upstream = "zstd",

    [string]$SevenZipTag = "v26.05-v1.5.7-R1",

    [string]$NdkHome = $env:ANDROID_NDK_HOME,

    [switch]$SkipSevenZip,

    [switch]$SkipRust,

    [switch]$SkipBindgen,

    [switch]$VerifyElf,

    [string]$CoreRepoDir = $env:SEALBOX_CORE_DIR
)

$ErrorActionPreference = "Stop"

$allowedAbis = @("arm64-v8a", "armeabi-v7a", "x86_64")
foreach ($abi in $Abis) {
    if ($allowedAbis -notcontains $abi) {
        throw "Unsupported Android ABI '$abi'. Allowed values: $($allowedAbis -join ', ')"
    }
}

$androidRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($CoreRepoDir)) {
    $CoreRepoDir = Join-Path $androidRoot "..\..\sealbox-core"
}
$coreRoot = (Resolve-Path -LiteralPath $CoreRepoDir -ErrorAction Stop).ProviderPath
foreach ($required in @("Cargo.toml", "Cargo.lock", "crates\sealbox-ffi\Cargo.toml", "engine\sealbox-engine-7z\CMakeLists.txt")) {
    if (-not (Test-Path -LiteralPath (Join-Path $coreRoot $required) -PathType Leaf)) {
        throw "Invalid SealBox Core checkout: $required missing under '$coreRoot'. Set -CoreRepoDir or SEALBOX_CORE_DIR."
    }
}
$vendorDir = Join-Path $coreRoot "vendor\7zip"
$uniffiConfig = Join-Path $androidRoot "uniffi.toml"
$kotlinOutDir = Join-Path $androidRoot "app\src\main\java"
$jniLibsBase = Join-Path $androidRoot ("app\src\" + $Edition + "\jniLibs")

function Resolve-NdkPath {
    param([string]$Requested)

    if (-not [string]::IsNullOrWhiteSpace($Requested) -and (Test-Path $Requested)) {
        return (Resolve-Path $Requested).Path
    }
    $sdkRoots = @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    foreach ($root in $sdkRoots) {
        $ndkParent = Join-Path $root "ndk"
        if (Test-Path $ndkParent) {
            $latest = Get-ChildItem -Path $ndkParent -Directory | Sort-Object Name -Descending | Select-Object -First 1
            if ($null -ne $latest) {
                return $latest.FullName
            }
        }
    }
    throw "Android NDK not found. Set -NdkHome or ANDROID_NDK_HOME (or install NDK under ANDROID_HOME\ndk)."
}

function Get-AbiDescriptor {
    param([string]$AbiName, [int]$MinApi)

    switch ($AbiName) {
        "arm64-v8a" {
            return @{
                Abi = "arm64-v8a"
                RustTarget = "aarch64-linux-android"
                ClangPrefix = "aarch64-linux-android$MinApi"
                TripleDir = "aarch64-linux-android"
                SevenZipMak = "cmpl_clang_arm64.mak"
                Needs16KbCheck = $true
            }
        }
        "armeabi-v7a" {
            return @{
                Abi = "armeabi-v7a"
                RustTarget = "armv7-linux-androideabi"
                ClangPrefix = "armv7a-linux-androideabi$MinApi"
                TripleDir = "arm-linux-androideabi"
                SevenZipMak = "cmpl_clang.mak"
                Needs16KbCheck = $false
            }
        }
        "x86_64" {
            return @{
                Abi = "x86_64"
                RustTarget = "x86_64-linux-android"
                ClangPrefix = "x86_64-linux-android$MinApi"
                TripleDir = "x86_64-linux-android"
                SevenZipMak = "cmpl_clang_x64.mak"
                Needs16KbCheck = $true
            }
        }
        default {
            throw "Unhandled ABI: $AbiName"
        }
    }
}

function Ensure-SevenZipSource {
    if (Test-Path $vendorDir) {
        return
    }
    if ($Upstream -eq "zstd") {
        Write-Host "Cloning mcmilk/7-Zip-zstd ($SevenZipTag) into $vendorDir..."
        git clone --depth 1 --branch $SevenZipTag https://github.com/mcmilk/7-Zip-zstd.git $vendorDir
    } else {
        Write-Host "Cloning official ip7z/7zip into $vendorDir..."
        git clone --depth 1 https://github.com/ip7z/7zip.git $vendorDir
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to clone 7-Zip upstream repository."
    }
}

$resolvedNdk = Resolve-NdkPath -Requested $NdkHome
$prebuiltRoot = Join-Path $resolvedNdk "toolchains\llvm\prebuilt"
$hostTagDir = Get-ChildItem -Path $prebuiltRoot -Directory | Select-Object -First 1
if ($null -eq $hostTagDir) {
    throw "Unable to locate NDK LLVM prebuilt directory under $prebuiltRoot"
}
$llvmBin = Join-Path $hostTagDir.FullName "bin"
$sysrootLibRoot = Join-Path $hostTagDir.FullName "sysroot\usr\lib"
$llvmReadelf = Join-Path $llvmBin "llvm-readelf.exe"
$llvmNm = Join-Path $llvmBin "llvm-nm.exe"
if (-not (Test-Path $llvmReadelf)) { $llvmReadelf = Join-Path $llvmBin "llvm-readelf" }
if (-not (Test-Path $llvmNm)) { $llvmNm = Join-Path $llvmBin "llvm-nm" }

$enableUnrar = if ($Edition -eq "full") { "1" } else { "0" }
$env:ANDROID_NDK_HOME = $resolvedNdk

Write-Host "=== SealBox Android Native Build ==="
Write-Host "Edition            : $Edition (SEALBOX_ENABLE_UNRAR=$enableUnrar)"
Write-Host "ABIs               : $($Abis -join ', ')"
Write-Host "Rust Profile       : $Profile"
Write-Host "Min API Level      : $ApiLevel"
Write-Host "NDK                : $resolvedNdk"
Write-Host "Output jniLibs     : $jniLibsBase"

# 1. Cross-compile lib7z.so for each ABI with 16 KB page alignment & edition isolation
if (-not $SkipSevenZip) {
    Ensure-SevenZipSource
    $bundleDir = Join-Path $vendorDir "CPP\7zip\Bundles\Format7zF"
    $makeCmd = Get-Command "make" -ErrorAction SilentlyContinue
    if ($null -eq $makeCmd) {
        $ndkMake = Join-Path $resolvedNdk "prebuilt\windows-x86_64\bin\make.exe"
        if (Test-Path $ndkMake) {
            $makeExe = $ndkMake
        } else {
            throw "GNU make not found in PATH or NDK prebuilt directory. Install make or pass -SkipSevenZip when reusing prebuilt lib7z.so."
        }
    } else {
        $makeExe = $makeCmd.Source
    }

    if ($Edition -eq "foss") {
        $arcGccMak = Join-Path $bundleDir "Arc_gcc.mak"
        if (-not (Test-Path $arcGccMak)) {
            throw "Expected Arc_gcc.mak not found at $arcGccMak"
        }
        if (-not (Select-String -Path $arcGccMak -Pattern 'DISABLE_RAR' -Quiet)) {
            throw "Arc_gcc.mak does not contain DISABLE_RAR guards; refusing to build an unverified FOSS binary."
        }
    }

    foreach ($abi in $Abis) {
        $desc = Get-AbiDescriptor -AbiName $abi -MinApi $ApiLevel
        $abiOutDir = Join-Path $jniLibsBase $abi
        New-Item -ItemType Directory -Force -Path $abiOutDir | Out-Null

        $cc = Join-Path $llvmBin ($desc.ClangPrefix + "-clang.cmd")
        $cxx = Join-Path $llvmBin ($desc.ClangPrefix + "-clang++.cmd")
        if (-not (Test-Path $cc)) { $cc = Join-Path $llvmBin ($desc.ClangPrefix + "-clang") }
        if (-not (Test-Path $cxx)) { $cxx = Join-Path $llvmBin ($desc.ClangPrefix + "-clang++") }

        $objSubdir = "_o_android_" + $abi + "_" + $Edition
        $objFullPath = Join-Path $bundleDir $objSubdir
        if ($Edition -eq "foss" -and (Test-Path $objFullPath)) {
            Remove-Item -Path $objFullPath -Recurse -Force
        }

        $makefileRel = "../../" + $desc.SevenZipMak
        $makefileAbs = Join-Path $bundleDir $makefileRel
        if (-not (Test-Path $makefileAbs)) {
            throw "Expected upstream 7-Zip makefile not found: $makefileAbs"
        }

        # Override 7zip_gcc.mak / makefile.gcc variables explicitly:
        # - IS_MINGW= prevents Windows SystemDrive from triggering the MinGW branch
        # - FLAGS_FLTO= avoids GCC-only -flto=auto rejected by NDK Clang
        # - LDFLAGS enforces Android 15+ 16 KB ELF page alignment
        $makeArgs = @(
            "-C", $bundleDir,
            "-j", "$env:NUMBER_OF_PROCESSORS",
            "-f", $makefileRel,
            "O=$objSubdir",
            "IS_MINGW=",
            "USE_ASM=",
            "CC=$cc",
            "CXX=$cxx",
            "FLAGS_FLTO=",
            "CFLAGS_WARN_WALL=-Wall -Wextra",
            "CFLAGS_WARN=",
            "LDFLAGS=-shared -fPIC -Wl,-z,max-page-size=16384",
            "LIB2=-lc++_shared",
            "LOCAL_FLAGS_ST=-DANDROID -D_FILE_OFFSET_BITS=64"
        )
        if ($Edition -eq "foss") {
            $makeArgs += "DISABLE_RAR=1"
            $makeArgs += "DISABLE_RAR_COMPRESS=1"
        }

        Write-Host "Building lib7z.so ($Edition / $abi)..."
        & $makeExe @makeArgs
        if ($LASTEXITCODE -ne 0) {
            throw "lib7z.so cross-compilation failed for $abi ($Edition)."
        }

        if ($Edition -eq "foss") {
            $rarObjs = Get-ChildItem -Path $objFullPath -File -Filter "*rar*.o" -ErrorAction SilentlyContinue
            if ($null -ne $rarObjs -and @($rarObjs).Count -gt 0) {
                $names = ($rarObjs | ForEach-Object { $_.Name }) -join ', '
                throw "FOSS verification failed: unexpected UnRAR object files found in ${objFullPath}: $names"
            }
        }

        $builtSo = Join-Path $objFullPath "7z.so"
        if (-not (Test-Path $builtSo)) {
            throw "Expected 7z.so output not found at $builtSo"
        }
        Copy-Item -Path $builtSo -Destination (Join-Path $abiOutDir "lib7z.so") -Force
    }
}

# 2. Cross-compile crates/sealbox-ffi (libsealbox_ffi.so) via cargo-ndk
$primarySoForBindgen = $null
if (-not $SkipRust) {
    if ($null -eq (Get-Command "cargo" -ErrorAction SilentlyContinue)) {
        throw "cargo not found in PATH."
    }

    $cargoNdkCheck = & cargo ndk --version 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "cargo-ndk is required (`cargo install cargo-ndk`). Output: $cargoNdkCheck"
    }

    # Ensure 16 KB ELF page alignment and preserve UniFFI exported symbols.
    # Use CARGO_PROFILE_*_STRIP env var instead of --config with embedded quotes (which PS 5.1 strips).
    $previousRustFlags = $env:RUSTFLAGS
    $stripEnvName = if ($Profile -ne "debug") {
        "CARGO_PROFILE_" + ($Profile.ToUpperInvariant() -replace '-', '_') + "_STRIP"
    } else {
        $null
    }
    $previousStripVal = if ($null -ne $stripEnvName) {
        [Environment]::GetEnvironmentVariable($stripEnvName, "Process")
    } else {
        $null
    }

    $pageFlag = "-C link-arg=-Wl,-z,max-page-size=16384"
    if ([string]::IsNullOrWhiteSpace($previousRustFlags)) {
        $env:RUSTFLAGS = $pageFlag
    } else {
        $env:RUSTFLAGS = "$previousRustFlags $pageFlag"
    }
    if ($null -ne $stripEnvName) {
        [Environment]::SetEnvironmentVariable($stripEnvName, "debuginfo", "Process")
    }

    try {
        foreach ($abi in $Abis) {
            $desc = Get-AbiDescriptor -AbiName $abi -MinApi $ApiLevel
            $abiOutDir = Join-Path $jniLibsBase $abi
            New-Item -ItemType Directory -Force -Path $abiOutDir | Out-Null

            $ndkArgs = @(
                "ndk",
                "-t", $abi,
                "-p", "$ApiLevel",
                "-o", $jniLibsBase,
                "build", "--locked",
                "-p", "sealbox-ffi"
            )
            if ($Profile -ne "debug") {
                $ndkArgs += @("--profile", $Profile)
            }
            if ($Edition -eq "foss") {
                $ndkArgs += @("--features", "foss")
            }

            Write-Host "Building libsealbox_ffi.so ($Edition / $abi / $Profile)..."
            Push-Location $coreRoot
            $previousUnrar = $env:SEALBOX_ENABLE_UNRAR
            try {
                $env:SEALBOX_ENABLE_UNRAR = $enableUnrar
                & cargo @ndkArgs
                if ($LASTEXITCODE -ne 0) {
                    throw "cargo ndk build failed for $abi ($Edition)."
                }
            } finally {
                $env:SEALBOX_ENABLE_UNRAR = $previousUnrar
                Pop-Location
            }

            # Copy single matching libc++_shared.so from the exact same NDK sysroot
            $cxxSharedSrc = Join-Path $sysrootLibRoot (Join-Path $desc.TripleDir "libc++_shared.so")
            if (Test-Path $cxxSharedSrc) {
                Copy-Item -Path $cxxSharedSrc -Destination (Join-Path $abiOutDir "libc++_shared.so") -Force
            } else {
                Write-Warning "libc++_shared.so not found at $cxxSharedSrc; verify NDK sysroot layout."
            }

            $builtFfiSo = Join-Path $abiOutDir "libsealbox_ffi.so"
            if ($null -eq $primarySoForBindgen -and (Test-Path $builtFfiSo)) {
                $primarySoForBindgen = $builtFfiSo
            }
        }
    } finally {
        $env:RUSTFLAGS = $previousRustFlags
        if ($null -ne $stripEnvName) {
            [Environment]::SetEnvironmentVariable($stripEnvName, $previousStripVal, "Process")
        }
    }
}

# 3. Generate UniFFI Kotlin bindings into android/app/src/main/java/
if (-not $SkipBindgen) {
    if ($null -eq $primarySoForBindgen) {
        $candidate = Join-Path (Join-Path $jniLibsBase $Abis[0]) "libsealbox_ffi.so"
        if (Test-Path $candidate) {
            $primarySoForBindgen = $candidate
        } else {
            throw "Cannot run uniffi-bindgen: no libsealbox_ffi.so found at $candidate"
        }
    }

    $bindgenCmd = Get-Command "uniffi-bindgen" -ErrorAction SilentlyContinue
    if ($null -eq $bindgenCmd) {
        throw "uniffi-bindgen CLI not found in PATH. Install matching 0.33.0 bindgen or invoke via cargo."
    }

    New-Item -ItemType Directory -Force -Path $kotlinOutDir | Out-Null
    Write-Host "Generating UniFFI Kotlin bindings from $primarySoForBindgen -> $kotlinOutDir..."
    & $bindgenCmd.Source generate `
        --library $primarySoForBindgen `
        --language kotlin `
        --config $uniffiConfig `
        --out-dir $kotlinOutDir
    if ($LASTEXITCODE -ne 0) {
        throw "uniffi-bindgen generate failed."
    }
}

# 4. Verify 16 KB ELF alignment, exported uniffi_* symbols, and native size budget
if ($VerifyElf) {
    Write-Host "=== Verifying ELF 16 KB alignment & UniFFI exported symbols ==="
    foreach ($abi in $Abis) {
        $desc = Get-AbiDescriptor -AbiName $abi -MinApi $ApiLevel
        $abiOutDir = Join-Path $jniLibsBase $abi
        $totalBytes = 0L

        foreach ($soName in @("libsealbox_ffi.so", "lib7z.so", "libc++_shared.so")) {
            $soPath = Join-Path $abiOutDir $soName
            if (-not (Test-Path $soPath)) {
                continue
            }
            $fileLen = (Get-Item $soPath).Length
            $totalBytes += $fileLen
            $mb = [math]::Round($fileLen / 1MB, 2)
            Write-Host "  [$abi] $soName : $mb MB"

            if ($desc.Needs16KbCheck -and (Test-Path $llvmReadelf)) {
                $phdrs = & $llvmReadelf -l $soPath 2>&1
                $loadLines = $phdrs | Where-Object { $_ -match '^\s*LOAD\s+' }
                foreach ($line in $loadLines) {
                    if ($line -notmatch '0x4000\s*$' -and $line -notmatch '0x10000\s*$') {
                        throw "16 KB page alignment check FAILED for $soPath : $line"
                    }
                }
            }

            if ($soName -eq "libsealbox_ffi.so" -and (Test-Path $llvmNm)) {
                $symbols = & $llvmNm -D --defined-only $soPath 2>&1
                $hasUniffi = ($symbols | Where-Object { $_ -match 'uniffi_sealbox_ffi_' }).Count -gt 0
                if (-not $hasUniffi) {
                    throw "Exported uniffi_sealbox_ffi_* symbols missing from $soPath (check cargo strip profile)."
                }
            }
        }

        $totalMb = [math]::Round($totalBytes / 1MB, 2)
        Write-Host "  [$abi] Total native .so size: $totalMb MB (target arm64-v8a APK budget: 6-10 MB)"
    }
}

Write-Host "Done."

param(
    [switch]$Foss,
    [switch]$SkipBuild,
    [switch]$StrictBudget,
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ($Foss) {
    $flavor = "foss"
} else {
    $flavor = "full"
}

if ([System.IO.Path]::IsPathRooted($OutDir)) {
    $resolvedOutDir = $OutDir
} else {
    $resolvedOutDir = Join-Path $repoRoot $OutDir
}

$packageName = "SealBox-win-x64-$flavor-portable"
$stageDir = Join-Path $resolvedOutDir $packageName
$zipPath = Join-Path $resolvedOutDir "$packageName.zip"

$baseTargetDir = if ($env:CARGO_TARGET_DIR) {
    [System.IO.Path]::GetFullPath($env:CARGO_TARGET_DIR)
} else {
    Join-Path $repoRoot "target"
}
$cargoTargetDir = if ($Foss) { Join-Path $baseTargetDir "foss" } else { $baseTargetDir }
$desktopExePath = Join-Path $cargoTargetDir "release\sealbox-desktop.exe"
$cliExePath = Join-Path $cargoTargetDir "release\sealbox.exe"
$shellSrcDir = Join-Path $repoRoot "platform\windows-shell"
$shellBuildDir = Join-Path $repoRoot "build\windows-shell"

if ($Foss) {
    $sevenZipDllPath = Join-Path $repoRoot "build\native\win-x64-foss\7z.dll"
    $sevenZipBuildHint = "powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1 -Foss"
} else {
    $sevenZipDllPath = Join-Path $repoRoot "build\native\win-x64\7z.dll"
    $sevenZipBuildHint = "powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1"
}

Write-Host "=== SealBox Windows x64 Portable Packager ($flavor) ==="

# 1. Verify native 7z.dll early before spending time on Release builds
if (-not (Test-Path -LiteralPath $sevenZipDllPath)) {
    throw "Missing native 7z.dll at '$sevenZipDllPath'. Build it first with: $sevenZipBuildHint"
}

# 1b. Verify mandatory license/compliance documents (mirrors release.yml Linux/macOS tarballs)
$complianceDocs = @(
    @{ Name = "LICENSE";                Path = (Join-Path $repoRoot "LICENSE") },
    @{ Name = "LICENSE-APACHE";         Path = (Join-Path $repoRoot "LICENSE-APACHE") },
    @{ Name = "LICENSE-MIT";            Path = (Join-Path $repoRoot "LICENSE-MIT") },
    @{ Name = "THIRD_PARTY_NOTICES.md"; Path = (Join-Path $repoRoot "THIRD_PARTY_NOTICES.md") }
)
foreach ($doc in $complianceDocs) {
    if (-not (Test-Path -LiteralPath $doc.Path -PathType Leaf)) {
        throw "Missing mandatory compliance document '$($doc.Name)' at '$($doc.Path)'."
    }
}

# 2. Build binaries unless -SkipBuild is specified
if (-not $SkipBuild) {
    $prevUnrar = $env:SEALBOX_ENABLE_UNRAR
    Push-Location $repoRoot
    try {
        if ($Foss) {
            $env:SEALBOX_ENABLE_UNRAR = "OFF"
            $cargoArgs = @(
                "build", "--release",
                "--target-dir", $cargoTargetDir,
                "-p", "sealbox-desktop",
                "-p", "sealbox-cli",
                "--features", "sealbox-desktop/foss,sealbox-cli/foss"
            )
            Write-Host "Building Rust release binaries (FOSS, SEALBOX_ENABLE_UNRAR=OFF, target-dir=$cargoTargetDir)..."
        } else {
            $env:SEALBOX_ENABLE_UNRAR = "ON"
            $cargoArgs = @(
                "build", "--release",
                "--target-dir", $cargoTargetDir,
                "-p", "sealbox-desktop",
                "-p", "sealbox-cli"
            )
            Write-Host "Building Rust release binaries (Full, SEALBOX_ENABLE_UNRAR=ON, target-dir=$cargoTargetDir)..."
        }

        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE"
        }

        $shellCmakeLists = Join-Path $shellSrcDir "CMakeLists.txt"
        if (-not (Test-Path -LiteralPath $shellCmakeLists)) {
            throw "Missing '$shellCmakeLists'. Cannot build platform/windows-shell."
        }

        Write-Host "Configuring and building platform/windows-shell (CMake Release)..."
        & cmake -S $shellSrcDir -B $shellBuildDir -DCMAKE_BUILD_TYPE=Release
        if ($LASTEXITCODE -ne 0) {
            throw "cmake configure failed for platform/windows-shell with exit code $LASTEXITCODE"
        }

        & cmake --build $shellBuildDir --config Release
        if ($LASTEXITCODE -ne 0) {
            throw "cmake build failed for platform/windows-shell with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
        if ($null -eq $prevUnrar) {
            Remove-Item Env:SEALBOX_ENABLE_UNRAR -ErrorAction SilentlyContinue
        } else {
            $env:SEALBOX_ENABLE_UNRAR = $prevUnrar
        }
    }
}
& (Join-Path $PSScriptRoot "verify-win-artifacts.ps1") -BinDir (Join-Path $cargoTargetDir "release") -NativeDll $sevenZipDllPath -Flavor $flavor -SkipBuild:$SkipBuild

# Resolve sealbox_shell.dll and sealbox_thumb.dll across multi-config (Visual Studio) and single-config (Ninja/Makefiles) generators
$shellDllCandidates = @(
    (Join-Path $shellBuildDir "Release\sealbox_shell.dll"),
    (Join-Path $shellBuildDir "sealbox_shell.dll")
)
$shellDllPath = $shellDllCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $shellDllPath) {
    $shellDllPath = $shellDllCandidates[0]
}

$thumbDllCandidates = @(
    (Join-Path $shellBuildDir "Release\sealbox_thumb.dll"),
    (Join-Path $shellBuildDir "sealbox_thumb.dll")
)
$thumbDllPath = $thumbDllCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $thumbDllPath) {
    $thumbDllPath = $thumbDllCandidates[0]
}

# 3. Verify all required binaries exist
$requiredBinaries = @(
    @{ Name = "sealbox-desktop.exe"; Path = $desktopExePath },
    @{ Name = "sealbox.exe";         Path = $cliExePath },
    @{ Name = "7z.dll";              Path = $sevenZipDllPath },
    @{ Name = "sealbox_shell.dll";   Path = $shellDllPath },
    @{ Name = "sealbox_thumb.dll";   Path = $thumbDllPath }
)

foreach ($bin in $requiredBinaries) {
    if (-not (Test-Path -LiteralPath $bin.Path)) {
        throw "Required binary '$($bin.Name)' not found at '$($bin.Path)'."
    }
}

# 4. Prepare clean staging directory
New-Item -ItemType Directory -Force -Path $resolvedOutDir | Out-Null
if (Test-Path -LiteralPath $stageDir) {
    Remove-Item -LiteralPath $stageDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

foreach ($bin in $requiredBinaries) {
    Copy-Item -LiteralPath $bin.Path -Destination (Join-Path $stageDir $bin.Name) -Force
}

foreach ($doc in $complianceDocs) {
    Copy-Item -LiteralPath $doc.Path -Destination (Join-Path $stageDir $doc.Name) -Force
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# Empty portable.flag marker enables isolated ./data/ config & vault next to the executable
$portableFlagPath = Join-Path $stageDir "portable.flag"
[System.IO.File]::WriteAllBytes($portableFlagPath, [byte[]]@())

# Register-ContextMenu.cmd (CRLF + pure ASCII for cmd.exe safety across locales)
$registerCmdLines = @(
    "@echo off",
    "setlocal",
    "echo Registering SealBox context menu and archive file associations (per-user HKCU)...",
    "`"%~dp0sealbox-desktop.exe`" --shell-register --with-associations",
    "if errorlevel 1 (",
    "    echo.",
    "    echo [ERROR] Registration failed with exit code %ERRORLEVEL%.",
    "    pause",
    "    exit /b %ERRORLEVEL%",
    ")",
    "echo Done.",
    "endlocal"
)
$registerCmdPath = Join-Path $stageDir "Register-ContextMenu.cmd"
[System.IO.File]::WriteAllText($registerCmdPath, ($registerCmdLines -join "`r`n") + "`r`n", $utf8NoBom)

# Unregister-ContextMenu.cmd
$unregisterCmdLines = @(
    "@echo off",
    "setlocal",
    "echo Unregistering SealBox context menu, file associations, and thumbnails (per-user HKCU)...",
    "`"%~dp0sealbox-desktop.exe`" --shell-unregister --with-associations --with-thumbnails",
    "if errorlevel 1 (",
    "    echo.",
    "    echo [ERROR] Unregistration failed with exit code %ERRORLEVEL%.",
    "    pause",
    "    exit /b %ERRORLEVEL%",
    ")",
    "echo Done.",
    "endlocal"
)
$unregisterCmdPath = Join-Path $stageDir "Unregister-ContextMenu.cmd"
[System.IO.File]::WriteAllText($unregisterCmdPath, ($unregisterCmdLines -join "`r`n") + "`r`n", $utf8NoBom)

# README-Portable.txt
if ($Foss) {
    $flavorNote = "FOSS edition (pure OSI codecs only; UnRAR/RAR5 disabled)."
} else {
    $flavorNote = "Full edition (includes 7-Zip-zstd codecs and UnRAR/RAR5 extraction)."
}

$readmeLines = @(
    "SealBox Windows x64 Portable ($flavor)",
    "======================================",
    "",
    "Edition: $flavorNote",
    "",
    "Quick Start",
    "-----------",
    "- Desktop UI: run sealbox-desktop.exe",
    "- CLI tool:   run sealbox.exe --help",
    "",
    "Portable Mode & Data Isolation",
    "------------------------------",
    "- The presence of 'portable.flag' next to sealbox-desktop.exe keeps settings,",
    "  the encrypted local password vault, and temporary state isolated inside",
    "  the local '.\data\' folder.",
    "- Remove 'portable.flag' if you prefer storing user data in standard %APPDATA%.",
    "",
    "Windows Explorer Context Menu & File Associations (Optional)",
    "------------------------------------------------------------",
    "- Run Register-ContextMenu.cmd to enable right-click menus and archive icons.",
    "  Registration uses per-user HKCU entries only and requires no admin rights.",
    "- If you move this portable folder to a new path, run Register-ContextMenu.cmd",
    "  again so the staged shell extension points to the new location.",
    "",
    "Clean Uninstall",
    "---------------",
    "1. Run Unregister-ContextMenu.cmd (if you previously registered shell menus).",
    "2. Delete this entire portable folder. No system files or registry keys remain.",
    "",
    "License",
    "-------",
    "- Desktop sources: GPL-3.0-or-later (LICENSE). The Slint desktop binary uses GPLv3.",
    "- Kernel, SDK, CLI and FFI sources: Apache-2.0 OR MIT (LICENSE-APACHE and LICENSE-MIT).",
    "- The dynamically loaded 7z.dll has separate terms. See THIRD_PARTY_NOTICES.md.",
    "- 7-Zip source: https://github.com/mcmilk/7-Zip-zstd"
)
$readmePath = Join-Path $stageDir "README-Portable.txt"
[System.IO.File]::WriteAllText($readmePath, ($readmeLines -join "`r`n") + "`r`n", $utf8NoBom)

# 5. Compress staging directory into portable ZIP
if (Test-Path -LiteralPath $zipPath) {
    Remove-Item -LiteralPath $zipPath -Force
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $stageDir,
    $zipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $true
)

# 6. Print exact size breakdown table and verify budgets
$stagedFiles = Get-ChildItem -LiteralPath $stageDir -File | Sort-Object Name
$totalUncompressedBytes = 0L

Write-Host ""
Write-Host "Size Breakdown ($packageName):"
Write-Host ("{0,-28} {1,12} {2,10}" -f "File", "KB", "MiB")
Write-Host ("{0,-28} {1,12} {2,10}" -f ("-" * 28), ("-" * 12), ("-" * 10))

foreach ($file in $stagedFiles) {
    $totalUncompressedBytes += $file.Length
    $kb = $file.Length / 1KB
    $mib = $file.Length / 1MB
    Write-Host ("{0,-28} {1,12:N2} {2,10:N3}" -f $file.Name, $kb, $mib)
}

$zipItem = Get-Item -LiteralPath $zipPath
$totalKb = $totalUncompressedBytes / 1KB
$totalMib = $totalUncompressedBytes / 1MB
$zipKb = $zipItem.Length / 1KB
$zipMib = $zipItem.Length / 1MB

Write-Host ("{0,-28} {1,12} {2,10}" -f ("-" * 28), ("-" * 12), ("-" * 10))
Write-Host ("{0,-28} {1,12:N2} {2,10:N3}" -f "TOTAL (uncompressed)", $totalKb, $totalMib)
Write-Host ("{0,-28} {1,12:N2} {2,10:N3}" -f $zipItem.Name, $zipKb, $zipMib)
Write-Host ""

# Budget checks
$shellLimitBytes = 100 * 1024
$zipBudgetBytes = 12 * 1024 * 1024

$budgetOk = $true
foreach ($dllName in @("sealbox_shell.dll", "sealbox_thumb.dll")) {
    $stagedDllInfo = Get-Item -LiteralPath (Join-Path $stageDir $dllName)
    if ($stagedDllInfo.Length -lt $shellLimitBytes) {
        Write-Host ("[PASS] {0} size: {1:N2} KB (< 100.00 KB budget)" -f $dllName, ($stagedDllInfo.Length / 1KB)) -ForegroundColor Green
    } else {
        Write-Warning ("[OVER BUDGET] {0} size: {1:N2} KB (>= 100.00 KB budget)" -f $dllName, ($stagedDllInfo.Length / 1KB))
        $budgetOk = $false
    }
}

if ($zipItem.Length -le $zipBudgetBytes) {
    Write-Host ("[PASS] Portable ZIP size: {0:N2} MiB (<= 12.00 MiB budget)" -f $zipMib) -ForegroundColor Green
} else {
    Write-Warning ("[OVER BUDGET] Portable ZIP size: {0:N2} MiB (> 12.00 MiB budget)" -f $zipMib)
    $budgetOk = $false
}

Write-Host ""
Write-Host "Staged folder: $stageDir"
Write-Host "Portable ZIP:  $zipPath"

if (-not $budgetOk) {
    if ($StrictBudget) {
        throw "StrictBudget enabled: one or more size budgets were exceeded. Inspect the breakdown above."
    }
    Write-Warning "One or more size budgets were exceeded. Inspect the breakdown above."
}

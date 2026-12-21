<#
.SYNOPSIS
    Stages a runnable SealBox desktop + CLI bundle under out\<config>[-foss] for local
    Debug/Release testing (double-click from Explorer, no `cargo run` required).

.DESCRIPTION
    Output directories:
      -Config Debug            -> out\debug
      -Config Debug   -Foss    -> out\debug-foss
      -Config Release          -> out\release
      -Config Release -Foss    -> out\release-foss

    Safety invariants:
      * Refuses to touch a stage dir while sealbox-desktop.exe / sealbox.exe is running from it.
      * Removes stale binaries/DLLs before staging, so a full (UnRAR) 7z.dll can never leak
        into a -Foss stage dir.
      * out\debug and out\debug-foss never contain a portable marker (portable.flag /
        sealbox.portable): it would disable BuildFlavor::DebugIsolated config isolation and the
        HKCU shell-overwrite protection.

    Cargo target dirs follow scripts/package-win-portable.ps1: <repo>\target (full) and
    <repo>\target\foss (FOSS). When CARGO_TARGET_DIR is set, <CARGO_TARGET_DIR> and
    <CARGO_TARGET_DIR>\foss are used instead.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/stage-app.ps1 -Run
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/stage-app.ps1 -Config Release -Foss -WithShell
#>
param(
    [ValidateSet("Debug", "Release")]
    [string]$Config = "Debug",
    [switch]$Foss,
    [switch]$WithShell,
    [switch]$SkipBuild,
    [switch]$Run
)

$ErrorActionPreference = "Stop"

# Keep this script pure ASCII (BOM-less UTF-8 is read as the ANSI code page by Windows
# PowerShell 5.1); Chinese text is decoded from \uXXXX escapes at runtime.
function ConvertFrom-UnicodeEscape([string]$Text) {
    return [regex]::Unescape($Text)
}

$repoRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$profileDir = $Config.ToLowerInvariant()
if ($Foss) {
    $flavor = "foss"
    $stageName = "$profileDir-foss"
    $nativeDir = Join-Path $repoRoot "build\native\win-x64-foss"
    $fullNativeDir = Join-Path $repoRoot "build\native\win-x64"
    $sevenZipBuildHint = "powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1 -Foss"
} else {
    $flavor = "full"
    $stageName = $profileDir
    $nativeDir = Join-Path $repoRoot "build\native\win-x64"
    $fullNativeDir = $nativeDir
    $sevenZipBuildHint = "powershell -ExecutionPolicy Bypass -File scripts/build-7z.ps1"
}

$outRoot = Join-Path $repoRoot "out"
$stageDir = Join-Path $outRoot $stageName
$isDebugStage = ($Config -eq "Debug")
$portableMarkers = @("portable.flag", "sealbox.portable")

if ($env:CARGO_TARGET_DIR) {
    $baseTargetDir = [System.IO.Path]::GetFullPath($env:CARGO_TARGET_DIR)
} else {
    $baseTargetDir = Join-Path $repoRoot "target"
}
if ($Foss) {
    $cargoTargetDir = Join-Path $baseTargetDir "foss"
} else {
    $cargoTargetDir = $baseTargetDir
}
$binDir = Join-Path $cargoTargetDir $profileDir
$shellSrcDir = Join-Path $repoRoot "platform\windows-shell"
$shellBuildDir = Join-Path $repoRoot "build\windows-shell"

function Assert-StageDirNotInUse {
    $prefix = $stageDir.TrimEnd('\') + '\'
    $hits = New-Object System.Collections.Generic.List[string]
    foreach ($name in @("sealbox-desktop", "sealbox")) {
        foreach ($proc in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) {
            if (-not $proc) { continue }
            $exePath = $null
            try { $exePath = $proc.Path } catch { $exePath = $null }
            if (-not $exePath) {
                try {
                    $cim = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($proc.Id)" -ErrorAction Stop
                    $exePath = $cim.ExecutablePath
                } catch {
                    $exePath = $null
                }
            }
            if ($exePath -and $exePath.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                $hits.Add(("{0} (PID {1})" -f $exePath, $proc.Id))
            }
        }
    }
    if ($hits.Count -gt 0) {
        $zh = ConvertFrom-UnicodeEscape "\u76ee\u6807\u76ee\u5f55\u4e2d\u7684 SealBox \u6b63\u5728\u8fd0\u884c\uff0c\u8bf7\u5148\u5173\u95ed\u4e0b\u5217\u8fdb\u7a0b\u540e\u91cd\u8bd5"
        $lines = @(
            "$zh / SealBox is running from the stage dir '$stageDir'. Close it first, then re-run this script:"
        ) + ($hits | ForEach-Object { "  - $_" })
        throw ($lines -join [Environment]::NewLine)
    }
}

function Remove-StaleStageFile([System.IO.FileInfo]$File) {
    try {
        Remove-Item -LiteralPath $File.FullName -Force
    } catch {
        $zh = ConvertFrom-UnicodeEscape "\u65e0\u6cd5\u5220\u9664\u65e7\u6587\u4ef6\uff08\u53ef\u80fd\u88ab SealBox \u6216\u8d44\u6e90\u7ba1\u7406\u5668\u5916\u58f3\u6269\u5c55\u5360\u7528\uff09\uff0c\u8bf7\u5148\u5173\u95ed\u6216\u6ce8\u9500\u540e\u91cd\u8bd5"
        throw "$zh / Cannot remove stale '$($File.FullName)' (locked by SealBox or an Explorer shell extension?). Close it or run 'sealbox-desktop.exe --shell-unregister' from that folder, then retry. $($_.Exception.Message)"
    }
}

function Remove-DebugPortableMarkers {
    if (-not $isDebugStage) { return }
    foreach ($marker in $portableMarkers) {
        $markerPath = Join-Path $stageDir $marker
        if (Test-Path -LiteralPath $markerPath) {
            Write-Warning "Removing '$markerPath': Debug stage dirs must never be portable (it would disable DebugIsolated config isolation and HKCU shell-overwrite protection)."
            Remove-Item -LiteralPath $markerPath -Recurse -Force
        }
    }
}

function Assert-NoDebugPortableMarkers {
    if (-not $isDebugStage) { return }
    foreach ($marker in $portableMarkers) {
        $markerPath = Join-Path $stageDir $marker
        if (Test-Path -LiteralPath $markerPath) {
            throw "HARD INVARIANT VIOLATED: '$markerPath' exists in a Debug stage dir. It disables DebugIsolated config isolation and HKCU shell-overwrite protection; refusing to continue."
        }
    }
}

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

Write-Host "=== SealBox stage-app ($Config / $flavor) -> $stageDir ==="

# 1. Fail fast if a staged SealBox process is still running from the target dir
Assert-StageDirNotInUse

# 2. Build binaries unless -SkipBuild
if (-not $SkipBuild) {
    $prevUnrar = $env:SEALBOX_ENABLE_UNRAR
    Push-Location $repoRoot
    try {
        $cargoArgs = @("build")
        if ($Config -eq "Release") {
            $cargoArgs += "--release"
        }
        $cargoArgs += @("--target-dir", $cargoTargetDir, "-p", "sealbox-desktop", "-p", "sealbox-cli")
        if ($Foss) {
            $env:SEALBOX_ENABLE_UNRAR = "OFF"
            $cargoArgs += @("--features", "sealbox-core/foss")
        } else {
            $env:SEALBOX_ENABLE_UNRAR = "ON"
        }
        Write-Host "Building Rust $profileDir binaries ($flavor, SEALBOX_ENABLE_UNRAR=$($env:SEALBOX_ENABLE_UNRAR), target-dir=$cargoTargetDir)..."
        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE"
        }

        if ($WithShell) {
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
        }
    } finally {
        Pop-Location
        if ($null -eq $prevUnrar) {
            Remove-Item Env:SEALBOX_ENABLE_UNRAR -ErrorAction SilentlyContinue
        } else {
            $env:SEALBOX_ENABLE_UNRAR = $prevUnrar
        }
    }
} else {
    Write-Host "SkipBuild enabled: reusing existing $profileDir artifacts from '$binDir'."
    if ($Foss) {
        Write-Warning "Using -Foss with -SkipBuild: verify '$binDir' binaries were compiled with '--features sealbox-core/foss' and SEALBOX_ENABLE_UNRAR=OFF."
    }
}

# 3. Resolve sources
$files = New-Object System.Collections.Generic.List[object]
foreach ($exe in @("sealbox-desktop.exe", "sealbox.exe")) {
    $src = Join-Path $binDir $exe
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        throw "Required binary '$exe' not found at '$src'. Re-run without -SkipBuild."
    }
    $files.Add(@{ Name = $exe; Path = $src })
}

$sevenZipSrc = Join-Path $nativeDir "7z.dll"
if (Test-Path -LiteralPath $sevenZipSrc -PathType Leaf) {
    if ($Foss) {
        $fullDll = Join-Path $fullNativeDir "7z.dll"
        if ((Test-Path -LiteralPath $fullDll -PathType Leaf) -and ((Get-FileSha256 $fullDll) -eq (Get-FileSha256 $sevenZipSrc))) {
            throw "'$sevenZipSrc' is byte-identical to the full (UnRAR) '$fullDll'. Rebuild the FOSS library with: $sevenZipBuildHint"
        }
    }
    $files.Add(@{ Name = "7z.dll"; Path = $sevenZipSrc })
} else {
    Write-Warning "Native 7z.dll missing at '$sevenZipSrc'; the staged app cannot open archives until it exists. Build it with: $sevenZipBuildHint"
}

# SFX stubs carry 7z decoders only (no UnRAR code): prefer the flavor dir, fall back to full.
foreach ($stub in @("7z.sfx", "7zCon.sfx")) {
    $stubSrc = @((Join-Path $nativeDir $stub), (Join-Path $fullNativeDir $stub)) |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Select-Object -First 1
    if ($stubSrc) {
        $files.Add(@{ Name = $stub; Path = $stubSrc })
    }
}

foreach ($dll in @("sealbox_shell.dll", "sealbox_thumb.dll")) {
    $dllSrc = @((Join-Path $shellBuildDir "Release\$dll"), (Join-Path $shellBuildDir $dll)) |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Select-Object -First 1
    if ($dllSrc) {
        $files.Add(@{ Name = $dll; Path = $dllSrc })
    } elseif ($WithShell) {
        throw "-WithShell requested but '$dll' was not found under '$shellBuildDir'."
    }
}

foreach ($doc in @("LICENSE", "THIRD_PARTY_NOTICES.md")) {
    $docSrc = Join-Path $repoRoot $doc
    if (-not (Test-Path -LiteralPath $docSrc -PathType Leaf)) {
        throw "Missing mandatory compliance document '$doc' at '$docSrc'."
    }
    $files.Add(@{ Name = $doc; Path = $docSrc })
}

# 4. Re-check locks, then clean stale binaries (user data such as .\data\ is preserved)
Assert-StageDirNotInUse
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
$staleExtensions = @(".exe", ".dll", ".sfx", ".pdb")
foreach ($existing in @(Get-ChildItem -LiteralPath $stageDir -File -Force)) {
    if (-not $existing) { continue }
    $isStale = ($staleExtensions -contains $existing.Extension.ToLowerInvariant()) -or
        ($existing.Name -eq "LICENSE") -or ($existing.Name -eq "THIRD_PARTY_NOTICES.md")
    if ($isStale) {
        Remove-StaleStageFile $existing
    }
}
Remove-DebugPortableMarkers
Assert-NoDebugPortableMarkers

# 5. Copy
foreach ($f in $files) {
    Copy-Item -LiteralPath $f.Path -Destination (Join-Path $stageDir $f.Name) -Force
}

if ($Foss) {
    $stagedDll = Join-Path $stageDir "7z.dll"
    if (Test-Path -LiteralPath $stagedDll) {
        if (-not (Test-Path -LiteralPath $sevenZipSrc -PathType Leaf) -or ((Get-FileSha256 $stagedDll) -ne (Get-FileSha256 $sevenZipSrc))) {
            throw "Staged '$stagedDll' does not match FOSS source '$sevenZipSrc'."
        }
    }
}
Assert-NoDebugPortableMarkers

# 6. Summary
Write-Host ""
Write-Host "Staged ($Config / $flavor): $stageDir"
Write-Host ("{0,-24} {1,12} {2,10}  {3}" -f "File", "KB", "MiB", "Source")
Write-Host ("{0,-24} {1,12} {2,10}  {3}" -f ("-" * 24), ("-" * 12), ("-" * 10), ("-" * 6))
$totalBytes = 0L
foreach ($f in $files) {
    $info = Get-Item -LiteralPath (Join-Path $stageDir $f.Name)
    $totalBytes += $info.Length
    Write-Host ("{0,-24} {1,12:N2} {2,10:N3}  {3}" -f $f.Name, ($info.Length / 1KB), ($info.Length / 1MB), $f.Path)
}
Write-Host ("{0,-24} {1,12} {2,10}" -f ("-" * 24), ("-" * 12), ("-" * 10))
Write-Host ("{0,-24} {1,12:N2} {2,10:N3}" -f "TOTAL", ($totalBytes / 1KB), ($totalBytes / 1MB))
Write-Host ""

$hasMarker = $false
foreach ($marker in $portableMarkers) {
    if (Test-Path -LiteralPath (Join-Path $stageDir $marker) -PathType Leaf) { $hasMarker = $true }
}
if ($isDebugStage) {
    Write-Host "Config storage: DebugIsolated (%APPDATA%\SealBox-Dev), no portable marker." -ForegroundColor Green
} elseif ($hasMarker) {
    Write-Host "Config storage: Portable ($stageDir\data)."
} else {
    Write-Warning "Config storage: Standard (%APPDATA%\SealBox). Release stage runs share your real user settings and vault."
}

# 7. Optional launch
if ($Run) {
    $desktopExe = Join-Path $stageDir "sealbox-desktop.exe"
    Write-Host "Launching $desktopExe ..."
    Start-Process -FilePath $desktopExe -WorkingDirectory $stageDir | Out-Null
}

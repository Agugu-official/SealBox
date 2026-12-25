param(
    [ValidateSet("zstd", "official")]
    [string]$Upstream = "zstd",
    [string]$Tag = "v26.05-v1.5.7-R1",
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",
    [switch]$Foss,
    [switch]$BuildCliTool,
    [switch]$BuildSfx,
    [switch]$SkipMainDll
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$vendorDir = Join-Path $repoRoot "vendor\7zip"
$outDir = if ($Foss) {
    Join-Path $repoRoot "build\native\win-$Arch-foss"
} else {
    Join-Path $repoRoot "build\native\win-$Arch"
}

if (-not (Test-Path $vendorDir)) {
    if ($Upstream -eq "zstd") {
        Write-Host "Cloning mcmilk/7-Zip-zstd ($Tag)..."
        git clone --depth 1 --branch $Tag https://github.com/mcmilk/7-Zip-zstd.git $vendorDir
    } else {
        Write-Host "Cloning official 7-Zip mirror (ip7z/7zip)..."
        git clone --depth 1 https://github.com/ip7z/7zip.git $vendorDir
    }
    if ($LASTEXITCODE -ne 0) { throw "Failed to clone 7-Zip source" }
}

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    throw "vswhere.exe not found. Please install Visual Studio with Desktop development with C++."
}

$vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
if (-not $vsPath) {
    throw "Visual Studio C++ tools not found."
}

$vcvars = if ($Arch -eq "x64") {
    Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
} else {
    Join-Path $vsPath "VC\Auxiliary\Build\vcvarsamd64_arm64.bat"
}

New-Item -ItemType Directory -Force -Path $outDir | Out-Null

if (-not $SkipMainDll) {
    $bundleDir = Join-Path $vendorDir "CPP\7zip\Bundles\Format7zF"
    if ($Foss) {
        Write-Host "Building FOSS native 7z.dll without UnRAR ($Upstream / $Arch) via nmake..."
        $fossObjDir = "$Arch-foss"
        $arcMakPath = Join-Path $bundleDir "Arc.mak"
        $mainMakPath = Join-Path $bundleDir "makefile"
        $fossArcPath = Join-Path $bundleDir "Arc_foss.mak"
        $fossMakPath = Join-Path $bundleDir "makefile.foss"

        try {
            $arcLines = Get-Content -Path $arcMakPath
            $filteredArc = New-Object System.Collections.Generic.List[string]
            $skipRarBlock = $false
            $removedRarObjects = $false
            foreach ($line in $arcLines) {
                if ($line -match '^\s*RAR_OBJS\s*=') {
                    $skipRarBlock = $true
                    $removedRarObjects = $true
                    continue
                }
                if ($skipRarBlock) {
                    if ($line.Trim() -eq '') {
                        $skipRarBlock = $false
                    }
                    continue
                }
                if ($line -match '\$O\\Rar[^\\]*\.obj') {
                    $removedRarObjects = $true
                    continue
                }
                $filteredArc.Add($line)
            }
            if (-not $removedRarObjects -or $skipRarBlock -or ($filteredArc -match '\\Rar[^\\]*\.obj')) {
                throw "Unrecognized Arc.mak or residual RAR objects. Refusing to build an unverified FOSS DLL."
            }
            [System.IO.File]::WriteAllLines($fossArcPath, $filteredArc)

            $makContent = (Get-Content -Path $mainMakPath -Raw) -replace '!include "Arc\.mak"', '!include "Arc_foss.mak"'
            if ($makContent -notmatch '!include "Arc_foss\.mak"' -or $makContent -match '!include "Arc\.mak"') {
                throw "Unrecognized 7-Zip makefile. The FOSS build must include Arc_foss.mak."
            }
            [System.IO.File]::WriteAllText($fossMakPath, $makContent)

            $cmd = "call `"$vcvars`" >nul && cd /d `"$bundleDir`" && nmake /NOLOGO /F makefile.foss PLATFORM=$Arch O=$fossObjDir MY_STATIC_LINK=1"
            cmd.exe /c $cmd
            if ($LASTEXITCODE -ne 0) { throw "nmake failed for Format7zF (FOSS)" }

            $builtDll = Join-Path $bundleDir "$fossObjDir\7z.dll"
            if (-not (Test-Path $builtDll)) {
                throw "Expected FOSS 7z.dll not found at $builtDll"
            }

            if (Get-ChildItem -LiteralPath (Join-Path $bundleDir $fossObjDir) -Filter "Rar*.obj" -File) {
                throw "Residual RAR object files detected in the FOSS object directory."
            }
            Copy-Item $builtDll (Join-Path $outDir "7z.dll") -Force
            $sizeMb = [math]::Round((Get-Item (Join-Path $outDir "7z.dll")).Length / 1MB, 2)
            Write-Host "Built FOSS: $(Join-Path $outDir '7z.dll') ($sizeMb MB)"
        } finally {
            Remove-Item -Path $fossArcPath, $fossMakPath -Force -ErrorAction SilentlyContinue
        }
    } else {
        Write-Host "Building native 7z.dll ($Upstream / $Arch) via nmake..."

        $cmd = "call `"$vcvars`" >nul && cd /d `"$bundleDir`" && nmake /NOLOGO PLATFORM=$Arch MY_STATIC_LINK=1"
        cmd.exe /c $cmd
        if ($LASTEXITCODE -ne 0) { throw "nmake failed for Format7zF" }

        $builtDll = Join-Path $bundleDir "$Arch\7z.dll"
        if (-not (Test-Path $builtDll)) {
            throw "Expected 7z.dll not found at $builtDll"
        }

        Copy-Item $builtDll (Join-Path $outDir "7z.dll") -Force
        $sizeMb = [math]::Round((Get-Item (Join-Path $outDir "7z.dll")).Length / 1MB, 2)
        Write-Host "Built: $(Join-Path $outDir '7z.dll') ($sizeMb MB)"
    }
}

if ($BuildCliTool) {
    $cliDir = Join-Path $vendorDir "CPP\7zip\UI\Console"
    Write-Host "Building helper 7z.exe for test archive generation..."
    $cliCmd = "call `"$vcvars`" >nul && cd /d `"$cliDir`" && nmake /NOLOGO PLATFORM=$Arch MY_STATIC_LINK=1"
    cmd.exe /c $cliCmd
    if ($LASTEXITCODE -ne 0) { throw "nmake failed for UI\Console" }
    $builtExe = Join-Path $cliDir "$Arch\7z.exe"
    if (Test-Path $builtExe) {
        Copy-Item $builtExe (Join-Path $outDir "7z.exe") -Force
        Write-Host "Built helper: $(Join-Path $outDir '7z.exe')"
    }
}

if ($BuildSfx) {
    $sfxTargets = @(
        @{ Bundle = "SFXWin"; Output = "7z.sfx" },
        @{ Bundle = "SFXCon"; Output = "7zCon.sfx" }
    )

    foreach ($target in $sfxTargets) {
        $sfxDir = Join-Path $vendorDir ("CPP\7zip\Bundles\" + $target.Bundle)
        Write-Host "Building SFX module $($target.Output) ($($target.Bundle) / $Arch) via nmake..."
        $sfxCmd = "call `"$vcvars`" >nul && cd /d `"$sfxDir`" && nmake /NOLOGO PLATFORM=$Arch MY_STATIC_LINK=1"
        cmd.exe /c $sfxCmd
        if ($LASTEXITCODE -ne 0) { throw "nmake failed for $($target.Bundle)" }

        $builtSfx = Join-Path $sfxDir "$Arch\$($target.Output)"
        if (-not (Test-Path $builtSfx)) {
            throw "Expected $($target.Output) not found at $builtSfx"
        }

        $destSfx = Join-Path $outDir $target.Output
        Copy-Item $builtSfx $destSfx -Force
        $sizeKb = [math]::Round((Get-Item $destSfx).Length / 1KB, 2)
        Write-Host "Built SFX: $destSfx ($sizeKb KB)"
    }
}

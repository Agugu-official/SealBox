# Shared by stage-app and package-win-portable. The build record stays under target/.
# It detects accidental cross-flavor reuse, not the authenticity of external binaries.
param(
    [Parameter(Mandatory)][string]$BinDir,
    [Parameter(Mandatory)][string]$NativeDll,
    [Parameter(Mandatory)][ValidateSet("full", "foss")][string]$Flavor,
    [switch]$SkipBuild
)
$ErrorActionPreference = "Stop"

function Get-ArtifactDigest([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Required file missing: '$Path'. Build the matching native library and binaries first."
    }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

$dllHash = Get-ArtifactDigest $NativeDll
if ($Flavor -eq "foss") {
    $full = Join-Path $PSScriptRoot "..\build\native\win-x64\7z.dll"
    if ((Test-Path -LiteralPath $full -PathType Leaf) -and ($dllHash -eq (Get-ArtifactDigest $full))) {
        throw "The FOSS DLL matches the full DLL. Rebuild with scripts/build-7z.ps1 -Foss."
    }
}

$stamp = Join-Path $BinDir ".sealbox-build.sha256"
$record = @(
    $Flavor
    (Get-ArtifactDigest (Join-Path $BinDir "sealbox-desktop.exe"))
    (Get-ArtifactDigest (Join-Path $BinDir "sealbox.exe"))
    $dllHash
) -join " "
if ($SkipBuild) {
    if (-not (Test-Path -LiteralPath $stamp -PathType Leaf) -or
        [IO.File]::ReadAllText($stamp) -cne $record) {
        throw "Missing or mismatched $Flavor build record. Re-run without -SkipBuild."
    }
} else {
    [IO.File]::WriteAllText($stamp, $record, [Text.Encoding]::ASCII)
}

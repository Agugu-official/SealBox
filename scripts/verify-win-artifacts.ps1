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

$native = Split-Path -Parent $NativeDll
$stamp = Join-Path $BinDir ".sealbox-build.sha256"
$record = @(
    $Flavor
    (Get-ArtifactDigest (Join-Path $PSScriptRoot "core-release.json"))
    (Get-ArtifactDigest (Join-Path $BinDir "sealbox-desktop.exe"))
    (Get-ArtifactDigest (Join-Path $native "sealbox.exe"))
    (Get-ArtifactDigest $NativeDll)
    (Get-ArtifactDigest (Join-Path $native "7z.sfx"))
    (Get-ArtifactDigest (Join-Path $native "7zCon.sfx"))
) -join " "
if ($SkipBuild) {
    if (-not (Test-Path -LiteralPath $stamp -PathType Leaf) -or
        [IO.File]::ReadAllText($stamp) -cne $record) {
        throw "Missing or mismatched $Flavor build record. Re-run without -SkipBuild."
    }
} else {
    [IO.File]::WriteAllText($stamp, $record, [Text.Encoding]::ASCII)
}

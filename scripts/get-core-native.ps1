# Fetch immutable Core release assets or opt into an explicit local build.
# Windows PowerShell 5.1 and PowerShell 7. The only success output is the native directory.
param(
    [ValidateSet("win-x64", "linux-x64", "macos-arm64", "macos-x64")]
    [string]$Target = "win-x64",
    [switch]$Foss,
    [string]$LocalCoreDir
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$root = Split-Path -Parent $PSScriptRoot
$pin = Get-Content -LiteralPath (Join-Path $PSScriptRoot "core-release.json") -Raw | ConvertFrom-Json
$tag = $pin.tag
if ($tag -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$') { throw "Invalid core version." }
$flavor = if ($Foss) { "foss" } else { "full" }
$suffix = if ($Foss) { "-foss" } else { "" }
$windows = $Target -eq "win-x64"
$lib = if ($windows) { "7z.dll" } elseif ($Target -eq "linux-x64") { "7z.so" } else { "7z.dylib" }
$cli = if ($windows) { "sealbox.exe" } else { "sealbox" }
$files = @($lib, $cli, "LICENSE-APACHE", "LICENSE-MIT", "THIRD_PARTY_NOTICES.md", "LICENSE")
if ($windows) { $files += @("7z.sfx", "7zCon.sfx") }
$nativeRoot = Join-Path $root "build/native"
$dest = Join-Path $nativeRoot "$Target$suffix"
$cache = Join-Path $root "build/core-cache/$tag"
$release = "https://github.com/Agugu-official/sealbox-core/releases/download/$tag"
$local = ![string]::IsNullOrWhiteSpace($LocalCoreDir)

function Get-VerifiedCoreAsset([string]$Name, [string]$Expected) {
    if ($Expected -notmatch '^[a-f0-9]{64}$') { throw "Missing or invalid SHA-256 for $Name" }
    $path = Join-Path $cache $Name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        $part = Join-Path $scratch $Name
        Invoke-WebRequest -Uri "$release/$Name" -OutFile $part -UseBasicParsing -TimeoutSec 120
        if ((Get-FileHash -LiteralPath $part -Algorithm SHA256).Hash -ne $Expected) {
            throw "SHA-256 mismatch for downloaded $Name"
        }
        Move-Item -LiteralPath $part -Destination $path
    }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $Expected) {
        throw "Untrusted cache entry: '$path'. Remove that file and retry."
    }
    return $path
}

function Get-CoreReleasePackage([string]$Variant) {
    $ext = if ($windows) { "zip" } else { "tar.gz" }
    $name = "sealbox-core-$tag-$Target-$Variant.$ext"
    $matchesForName = @(Get-Content -LiteralPath $sums | Where-Object {
        $_ -cmatch ('^[0-9a-fA-F]{64}  ' + [regex]::Escape($name) + '$')
    })
    if ($matchesForName.Count -ne 1) { throw "Expected one entry for '$name' in SHA256SUMS.txt." }
    return Get-VerifiedCoreAsset $name $matchesForName[0].Substring(0, 64)
}

function Read-NativeZip([string]$Package, [string]$Directory, [string[]]$Entries) {
    $archive = [IO.Compression.ZipFile]::OpenRead($Package)
    try {
        foreach ($name in $Entries) {
            $entriesForName = @($archive.Entries | Where-Object { $_.FullName -ceq $name })
            if ($entriesForName.Count -ne 1) { throw "Missing or duplicate '$name' in $Package" }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entriesForName[0], (Join-Path $Directory $name))
        }
    } finally {
        $archive.Dispose()
    }
}

function Assert-DifferentLibraries([string]$First, [string]$Second) {
    if ((Get-FileHash -LiteralPath $First -Algorithm SHA256).Hash -eq
        (Get-FileHash -LiteralPath $Second -Algorithm SHA256).Hash) {
        throw "Full and FOSS native libraries are identical. Refusing to stage."
    }
}

New-Item -ItemType Directory -Force -Path $nativeRoot | Out-Null
$scratch = Join-Path $nativeRoot (".core-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    if ($local) {
        $repo = (Resolve-Path -LiteralPath $LocalCoreDir).ProviderPath
        $bin = if ($Foss) { "target/foss/release" } else { "target/release" }
        $localNative = Join-Path $repo "build/native/$Target$suffix"
        foreach ($name in $files) {
            $from = if ($name -eq $cli) { Join-Path $repo $bin }
                elseif ($name -like "LICENSE*" -or $name -eq "THIRD_PARTY_NOTICES.md") { $repo }
                else { $localNative }
            Copy-Item -LiteralPath (Join-Path $from $name) -Destination $scratch
        }
        if ($windows) {
            $fullLib = Join-Path $repo "build/native/win-x64/7z.dll"
            $fossLib = Join-Path $repo "build/native/win-x64-foss/7z.dll"
            Assert-DifferentLibraries $fullLib $fossLib
            # The FOSS adapter masks RAR even when given the full library.
            $counts = foreach ($dll in @($fullLib, $fossLib)) {
                $info = & (Join-Path $scratch $cli) --sevenzip-lib $dll info
                if ($LASTEXITCODE -or $info -cnotcontains "SealBox CLI $tag") { throw "Wrong local CLI version or engine." }
                $count = $info | Where-Object { $_ -match '^Discovered Formats: [0-9]+$' }
                if (!$count) { throw "Local CLI did not report its native format count." }
                [int]($count -replace '^Discovered Formats: ', '')
            }
            if (($Foss -and $counts[0] -ne $counts[1]) -or (!$Foss -and $counts[0] -le $counts[1])) {
                throw "Local CLI and native flavor do not match."
            }
        }
    } else {
        if ($Target -like 'macos-*') { throw "macOS previews require -LocalCoreDir." }
        New-Item -ItemType Directory -Path $cache -Force | Out-Null
        $sums = Get-VerifiedCoreAsset "SHA256SUMS.txt" $pin.checksumsSha256
        $asset = Get-CoreReleasePackage $flavor
        if ($windows) {
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            Read-NativeZip $asset $scratch $files
            # Compare with the verified peer even when the cache started empty.
            $peer = if ($Foss) { "full" } else { "foss" }
            $other = Join-Path $scratch "peer"
            New-Item -ItemType Directory -Path $other | Out-Null
            Read-NativeZip (Get-CoreReleasePackage $peer) $other @($lib)
            Assert-DifferentLibraries (Join-Path $scratch $lib) (Join-Path $other $lib)
        } else {
            & tar -xzf $asset -C $scratch @files
            if ($LASTEXITCODE) { throw "Cannot unpack $asset" }
        }
    }
    foreach ($name in $files) {
        $item = Get-Item -LiteralPath (Join-Path $scratch $name)
        if (!$item.Length -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Invalid native package entry '$name'."
        }
    }
    $opposite = if ($Foss) { $Target } else { "$Target-foss" }
    $otherLib = Join-Path $nativeRoot "$opposite/$lib"
    if (Test-Path -LiteralPath $otherLib -PathType Leaf) {
        Assert-DifferentLibraries (Join-Path $scratch $lib) $otherLib
    }
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    foreach ($name in $files) {
        $src = Join-Path $scratch $name
        $to = Join-Path $dest $name
        if ((Test-Path -LiteralPath $to -PathType Leaf) -and
            (Get-FileHash -LiteralPath $src).Hash -eq (Get-FileHash -LiteralPath $to).Hash) { continue }
        Copy-Item -LiteralPath $src -Destination $to -Force
    }
    Write-Host "SealBox Core $tag / $Target / $flavor -> $dest"
    return $dest
} finally {
    if ((Split-Path -Parent $scratch) -eq $nativeRoot -and (Split-Path -Leaf $scratch) -match '^\.core-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $scratch -Recurse -Force
    }
}

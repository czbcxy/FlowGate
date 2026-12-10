[CmdletBinding()]
param(
    [string]$DistDir = "dist",
    [string]$Configuration = "Release",
    [string]$AppProject = "windows\FlowGate.App\FlowGate.App.csproj"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.IO.Compression.FileSystem

$expectedWintunAmd64Hash = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'

function Get-RepoRoot {
    return (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
}

function Find-MsBuild {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        $found = & $vswhere -latest -prerelease -products * -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
        if ($found -and (Test-Path $found)) {
            return $found
        }
    }
    $cmd = Get-Command msbuild.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    throw "Could not locate MSBuild.exe via vswhere or PATH."
}

function Get-ZipEntrySha256 {
    param(
        [Parameter(Mandatory = $true)][System.IO.Compression.ZipArchive]$Archive,
        [Parameter(Mandatory = $true)][string]$NormalizedEntryPath
    )
    $entry = $Archive.Entries | Where-Object {
        ($_.FullName -replace '\\', '/') -ieq $NormalizedEntryPath
    } | Select-Object -First 1
    if ($null -eq $entry) {
        return $null
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = $entry.Open()
        try {
            $hashBytes = $sha.ComputeHash($stream)
            return ([System.BitConverter]::ToString($hashBytes) -replace '-', '')
        }
        finally {
            $stream.Dispose()
        }
    }
    finally {
        $sha.Dispose()
    }
}

$repoRoot = Get-RepoRoot
$resolvedDist = (Resolve-Path (Join-Path $repoRoot $DistDir)).Path
$daemonExe = Join-Path $resolvedDist 'flowgated.exe'
$wintunDll = Join-Path $resolvedDist 'wintun.dll'
$appProjPath = (Resolve-Path (Join-Path $repoRoot $AppProject)).Path

if (-not (Test-Path $daemonExe)) {
    throw "Missing prebuilt daemon binary: $daemonExe"
}
if (-not (Test-Path $wintunDll)) {
    throw "Missing verified Wintun DLL: $wintunDll"
}

$actualWintunHash = (Get-FileHash -Path $wintunDll -Algorithm SHA256).Hash
if ($actualWintunHash -ne $expectedWintunAmd64Hash) {
    throw "wintun.dll SHA-256 mismatch before packaging: got $actualWintunHash, want $expectedWintunAmd64Hash"
}
$expectedDaemonHash = (Get-FileHash -Path $daemonExe -Algorithm SHA256).Hash
Write-Host "Packaging inputs verified:"
Write-Host "  flowgated.exe SHA-256: $expectedDaemonHash"
Write-Host "  wintun.dll    SHA-256: $actualWintunHash"

# 1. Build unsigned MSIX via Desktop MSBuild (AppxPackageSigningEnabled=false; zero forged certs).
$msbuild = Find-MsBuild
Write-Host "Using MSBuild: $msbuild"

$msixWorkDir = Join-Path $resolvedDist 'msix-work'
if (Test-Path $msixWorkDir) { Remove-Item -Recurse -Force $msixWorkDir }
New-Item -ItemType Directory -Force -Path $msixWorkDir | Out-Null
$msixDirArg = ($msixWorkDir.TrimEnd('\') + '\')

Write-Host "Restoring FlowGate.App for MSIX packaging..."
& dotnet restore $appProjPath -p:Platform=x64 -r win-x64
if ($LASTEXITCODE -ne 0) { throw "dotnet restore failed with exit code $LASTEXITCODE" }

Write-Host "Building unsigned MSIX package..."
& $msbuild $appProjPath `
    /nologo `
    /t:Build `
    /p:Configuration=$Configuration `
    /p:Platform=x64 `
    /p:RuntimeIdentifier=win-x64 `
    /p:WindowsPackageType=MSIX `
    /p:GenerateAppxPackageOnBuild=true `
    /p:AppxPackageSigningEnabled=false `
    /p:AppxBundle=Never `
    /p:UapAppxPackageBuildMode=SideloadOnly `
    /p:WindowsAppSDKSelfContained=true `
    /p:SelfContained=true `
    /p:FlowGateBundleBinariesDir=$resolvedDist `
    /p:AppxPackageDir=$msixDirArg
if ($LASTEXITCODE -ne 0) { throw "MSBuild unsigned MSIX build failed with exit code $LASTEXITCODE" }

$generatedMsix = Get-ChildItem -Path $msixWorkDir -Filter '*.msix' -Recurse | Select-Object -First 1
if ($null -eq $generatedMsix) {
    throw "Expected an unsigned .msix artifact under $msixWorkDir, but none was produced."
}

$finalMsix = Join-Path $resolvedDist 'FlowGate-Windows-x64-unsigned.msix'
Copy-Item -Path $generatedMsix.FullName -Destination $finalMsix -Force
Write-Host "Produced unsigned MSIX: $finalMsix ($($generatedMsix.Length) bytes)"

# Verify MSIX archive contents: AppxManifest.xml present, NO AppxSignature.p7x,
# Bin/flowgated.exe & Bin/wintun.dll hashes match.
$msixZip = [System.IO.Compression.ZipFile]::OpenRead($finalMsix)
try {
    $manifestHash = Get-ZipEntrySha256 -Archive $msixZip -NormalizedEntryPath 'AppxManifest.xml'
    if (-not $manifestHash) {
        throw "MSIX verification failed: AppxManifest.xml missing from $finalMsix"
    }
    $sigEntry = $msixZip.Entries | Where-Object { ($_.FullName -replace '\\', '/') -ieq 'AppxSignature.p7x' } | Select-Object -First 1
    if ($null -ne $sigEntry) {
        throw "MSIX verification failed: expected unsigned MSIX, but found AppxSignature.p7x"
    }
    $msixDaemonHash = Get-ZipEntrySha256 -Archive $msixZip -NormalizedEntryPath 'Bin/flowgated.exe'
    if ($msixDaemonHash -ne $expectedDaemonHash) {
        throw "MSIX verification failed: Bin/flowgated.exe SHA-256 mismatch (got $msixDaemonHash, want $expectedDaemonHash)"
    }
    $msixWintunHash = Get-ZipEntrySha256 -Archive $msixZip -NormalizedEntryPath 'Bin/wintun.dll'
    if ($msixWintunHash -ne $expectedWintunAmd64Hash) {
        throw "MSIX verification failed: Bin/wintun.dll SHA-256 mismatch (got $msixWintunHash, want $expectedWintunAmd64Hash)"
    }
    Write-Host "Verified MSIX contents: AppxManifest.xml present, unsigned (no AppxSignature.p7x), Bin/flowgated.exe & Bin/wintun.dll SHA-256 exact match."
}
finally {
    $msixZip.Dispose()
}

# 2. Build unpackaged self-contained Portable ZIP (contains FlowGate.App + Bin/flowgated.exe + Bin/wintun.dll + signing docs).
$portableStage = Join-Path $resolvedDist 'portable-stage'
if (Test-Path $portableStage) { Remove-Item -Recurse -Force $portableStage }
New-Item -ItemType Directory -Force -Path $portableStage | Out-Null

Write-Host "Publishing unpackaged self-contained FlowGate.App for Portable ZIP..."
& dotnet publish $appProjPath `
    -c $Configuration `
    -r win-x64 `
    -p:Platform=x64 `
    -p:WindowsPackageType=None `
    -p:SelfContained=true `
    -p:WindowsAppSDKSelfContained=true `
    -p:GenerateAppxPackageOnBuild=false `
    -p:AppxPackageSigningEnabled=false `
    -p:FlowGateBundleBinariesDir=$resolvedDist `
    -o $portableStage
if ($LASTEXITCODE -ne 0) { throw "dotnet publish (portable) failed with exit code $LASTEXITCODE" }

$signingDoc = Join-Path $repoRoot 'docs\windows-msix-signing.md'
$noticesDoc = Join-Path $repoRoot 'THIRD_PARTY_NOTICES.md'
if (Test-Path $signingDoc) {
    $stageDocs = Join-Path $portableStage 'docs'
    New-Item -ItemType Directory -Force -Path $stageDocs | Out-Null
    Copy-Item -Path $signingDoc -Destination (Join-Path $stageDocs 'windows-msix-signing.md') -Force
}
if (Test-Path $noticesDoc) {
    Copy-Item -Path $noticesDoc -Destination (Join-Path $portableStage 'THIRD_PARTY_NOTICES.md') -Force
}

$finalPortableZip = Join-Path $resolvedDist 'FlowGate-Windows-x64-portable.zip'
if (Test-Path $finalPortableZip) { Remove-Item -Force $finalPortableZip }
Compress-Archive -Path (Join-Path $portableStage '*') -DestinationPath $finalPortableZip -CompressionLevel Optimal
Write-Host "Produced Portable ZIP: $finalPortableZip ($((Get-Item $finalPortableZip).Length) bytes)"

# Verify Portable ZIP contents.
$portZip = [System.IO.Compression.ZipFile]::OpenRead($finalPortableZip)
try {
    $appExeHash = Get-ZipEntrySha256 -Archive $portZip -NormalizedEntryPath 'FlowGate.App.exe'
    if (-not $appExeHash) {
        throw "Portable ZIP verification failed: FlowGate.App.exe missing"
    }
    $zipDaemonHash = Get-ZipEntrySha256 -Archive $portZip -NormalizedEntryPath 'Bin/flowgated.exe'
    if ($zipDaemonHash -ne $expectedDaemonHash) {
        throw "Portable ZIP verification failed: Bin/flowgated.exe SHA-256 mismatch (got $zipDaemonHash, want $expectedDaemonHash)"
    }
    $zipWintunHash = Get-ZipEntrySha256 -Archive $portZip -NormalizedEntryPath 'Bin/wintun.dll'
    if ($zipWintunHash -ne $expectedWintunAmd64Hash) {
        throw "Portable ZIP verification failed: Bin/wintun.dll SHA-256 mismatch (got $zipWintunHash, want $expectedWintunAmd64Hash)"
    }
    $zipDocHash = Get-ZipEntrySha256 -Archive $portZip -NormalizedEntryPath 'docs/windows-msix-signing.md'
    if (-not $zipDocHash) {
        throw "Portable ZIP verification failed: docs/windows-msix-signing.md missing"
    }
    Write-Host "Verified Portable ZIP contents: FlowGate.App.exe, Bin/flowgated.exe, Bin/wintun.dll, docs/windows-msix-signing.md exact match."
}
finally {
    $portZip.Dispose()
}

# Clean up temporary staging directories.
Remove-Item -Recurse -Force $msixWorkDir, $portableStage
Write-Host "Windows packaging completed successfully."

[CmdletBinding()]
param(
    [string]$OutDir = "dist",
    [string]$TempRoot = $env:RUNNER_TEMP
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$wintunUrl = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
$expectedZipHash   = '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'
$expectedAmd64Hash = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
$expectedArm64Hash = 'F7BA89005544BE9D85231A9E0D5F23B2D15B3311667E2DAD0DEBD344918A3F80'

if ([string]::IsNullOrWhiteSpace($TempRoot)) {
    $TempRoot = [System.IO.Path]::GetTempPath()
}

$zipPath = Join-Path $TempRoot 'wintun-0.14.1.zip'
$extractDir = Join-Path $TempRoot 'wintun-0.14.1'

Write-Host "Downloading official Wintun 0.14.1 from $wintunUrl ..."
Invoke-WebRequest -Uri $wintunUrl -OutFile $zipPath -UseBasicParsing

$actualZipHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash
if ($actualZipHash -ne $expectedZipHash) {
    throw "Wintun ZIP SHA-256 mismatch: got $actualZipHash, want $expectedZipHash"
}
Write-Host "Verified wintun-0.14.1.zip SHA-256: $actualZipHash"

if (Test-Path $extractDir) {
    Remove-Item -Recurse -Force $extractDir
}
Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

$amd64Dll = Join-Path $extractDir 'wintun\bin\amd64\wintun.dll'
$arm64Dll = Join-Path $extractDir 'wintun\bin\arm64\wintun.dll'

$actualAmd64Hash = (Get-FileHash -Path $amd64Dll -Algorithm SHA256).Hash
if ($actualAmd64Hash -ne $expectedAmd64Hash) {
    throw "Wintun amd64 DLL SHA-256 mismatch: got $actualAmd64Hash, want $expectedAmd64Hash"
}
$actualArm64Hash = (Get-FileHash -Path $arm64Dll -Algorithm SHA256).Hash
if ($actualArm64Hash -ne $expectedArm64Hash) {
    throw "Wintun arm64 DLL SHA-256 mismatch: got $actualArm64Hash, want $expectedArm64Hash"
}
Write-Host "Verified amd64/arm64 wintun.dll SHA-256 checksums"

foreach ($dll in @($amd64Dll, $arm64Dll)) {
    $sig = Get-AuthenticodeSignature -FilePath $dll
    $subject = if ($null -ne $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '<none>' }
    Write-Host "Authenticode [$dll]: Status=$($sig.Status) Subject=$subject"
    if ($sig.Status -ne 'Valid') {
        throw "Authenticode signature invalid for $dll (Status=$($sig.Status), Message=$($sig.StatusMessage))"
    }
    if ($subject -notlike '*WireGuard LLC*') {
        throw "Unexpected Authenticode signer for ${dll}: $subject (expected WireGuard LLC)"
    }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$resolvedOutDir = (Resolve-Path $OutDir).Path
$distDll = Join-Path $resolvedOutDir 'wintun.dll'
Copy-Item -Path $amd64Dll -Destination $distDll -Force

Write-Host "Staged verified official Wintun 0.14.1 amd64 DLL -> $distDll"
if ($env:GITHUB_ENV) {
    "FLOWGATE_TEST_WINTUN_DLL=$distDll" | Out-File -FilePath $env:GITHUB_ENV -Append -Encoding utf8
}

# Installs the pinned analysis tools (tools/versions.lock) into tools/bin on Windows,
# then downloads Grype's CVE database once. No admin rights and no PATH change needed:
# the backend looks in tools/bin before PATH.
#
#   powershell -ExecutionPolicy Bypass -File scripts\install_tools.ps1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is very slow with the progress bar

$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'tools\bin'
New-Item -ItemType Directory -Force $bin | Out-Null

$versions = @{}
foreach ($line in Get-Content (Join-Path $root 'tools\versions.lock')) {
    if ($line -match '^\s*([a-z]+)\s+([0-9][^\s]*)') { $versions[$Matches[1]] = $Matches[2] }
}

$tools = @(
    @{ name = 'gitleaks';   url = "https://github.com/gitleaks/gitleaks/releases/download/v{0}/gitleaks_{0}_windows_x64.zip" },
    @{ name = 'trufflehog'; url = "https://github.com/trufflesecurity/trufflehog/releases/download/v{0}/trufflehog_{0}_windows_amd64.tar.gz" },
    @{ name = 'grype';      url = "https://github.com/anchore/grype/releases/download/v{0}/grype_{0}_windows_amd64.zip" }
)

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("fwsec-tools-" + [guid]::NewGuid())
New-Item -ItemType Directory -Force $tmp | Out-Null
try {
    foreach ($t in $tools) {
        $version = $versions[$t.name]
        $url = $t.url -f $version
        $archive = Join-Path $tmp ([IO.Path]::GetFileName($url))
        Write-Host "Downloading $($t.name) $version"
        Invoke-WebRequest -Uri $url -OutFile $archive -UseBasicParsing
        $out = Join-Path $tmp $t.name
        New-Item -ItemType Directory -Force $out | Out-Null
        if ($archive.EndsWith('.zip')) { Expand-Archive -Path $archive -DestinationPath $out -Force }
        else { tar -xzf $archive -C $out }   # tar.exe ships with Windows 10 1803+
        Copy-Item (Join-Path $out "$($t.name).exe") $bin -Force
    }
} finally {
    Remove-Item -Recurse -Force $tmp
}

Write-Host "Downloading the Grype CVE database (once; analyses run offline)"
& (Join-Path $bin 'grype.exe') db update

Write-Host ""
& (Join-Path $root 'scripts\check_tools.ps1')

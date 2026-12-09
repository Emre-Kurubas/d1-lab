# Prints the version of every analysis tool the backend will use, and which ones are missing.
$ErrorActionPreference = 'Continue'   # tools write their version to stderr; that is not an error
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'tools\bin'
$missing = 0
foreach ($name in 'gitleaks', 'trufflehog', 'grype') {
    $exe = Join-Path $bin "$name.exe"
    if (-not (Test-Path $exe)) { $cmd = Get-Command $name -ErrorAction SilentlyContinue; $exe = if ($cmd) { $cmd.Source } else { $null } }
    if ($exe) {
        $arg = if ($name -eq 'trufflehog') { '--version' } else { 'version' }
        $v = & $exe $arg 2>&1 | ForEach-Object { "$_" } | Select-Object -First 2
        Write-Host ("{0,-11} {1}" -f $name, (($v | Out-String).Trim() -replace '\s+', ' '))
    } else {
        Write-Host ("{0,-11} MISSING - run scripts\install_tools.ps1" -f $name); $missing++
    }
}
exit $missing

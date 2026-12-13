[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TorExe
)

$ErrorActionPreference = "Stop"

# Resolve project and Tor paths
$Root = $PSScriptRoot
$TorExe = (Resolve-Path -LiteralPath $TorExe).Path

if (-not (Test-Path -LiteralPath $TorExe -PathType Leaf)) {
    throw "tor.exe was not found: $TorExe"
}

# Validate the course authorization key
$AuthPath = Join-Path $Root "netsec.auth"

if (-not (Test-Path -LiteralPath $AuthPath -PathType Leaf)) {
    throw "netsec.auth is missing from the project folder."
}

$AuthLine = Get-Content -LiteralPath $AuthPath |
    ForEach-Object { $_.Trim() } |
    Where-Object {
        $_ -ne "" -and -not $_.StartsWith("#")
    } |
    Select-Object -First 1

if ([string]::IsNullOrWhiteSpace($AuthLine)) {
    throw "netsec.auth is empty."
}

if ($AuthLine -match '^descriptor:x25519:([A-Z2-7]{52})$') {
    $AuthLine = "descriptor:x25519:$($Matches[1])"
}
elseif ($AuthLine -match '^([A-Z2-7]{52})$') {
    $AuthLine = "descriptor:x25519:$($Matches[1])"
}
else {
    throw "Invalid netsec.auth format. Expected a descriptor:x25519 line with a 52-character Base32 public key."
}

# Create runtime directories inside the project folder
$Directories = @(
    "tor-data",
    "hidden_service",
    "hidden_service\authorized_clients",
    "logs"
)

foreach ($Directory in $Directories) {
    New-Item -ItemType Directory -Force `
        -Path (Join-Path $Root $Directory) | Out-Null
}

# Install the public authorization key
$AuthorizedDir = Join-Path $Root "hidden_service\authorized_clients"

Set-Content `
    -LiteralPath (Join-Path $AuthorizedDir "course.auth") `
    -Value $AuthLine `
    -Encoding ascii

# Convert Windows paths to Tor-compatible paths
function Convert-ToTorPath([string]$Path) {
    return ([IO.Path]::GetFullPath($Path) -replace '\\', '/')
}

$TorData = Convert-ToTorPath (Join-Path $Root "tor-data")
$HiddenDir = Convert-ToTorPath (Join-Path $Root "hidden_service")

# Generate torrc
$Torrc = @"
DataDirectory "$TorData"
Log notice stdout
HiddenServiceDir "$HiddenDir"
HiddenServiceVersion 3
HiddenServicePort 80 127.0.0.1:8080
"@

Set-Content `
    -LiteralPath (Join-Path $Root "torrc") `
    -Value $Torrc `
    -Encoding ascii

# Generate local configuration
$Config = [ordered]@{
    ProjectRoot = $Root
    TorExe = $TorExe
    Torrc = Join-Path $Root "torrc"
    PythonCommand = "py"
    OnionBackendIP = "127.0.0.1"
    OnionBackendPort = 8080
    VPNPort = 8090
}

$Config |
    ConvertTo-Json -Depth 4 |
    Set-Content `
        -LiteralPath (Join-Path $Root "config.json") `
        -Encoding utf8

Write-Host ""
Write-Host "task_5 setup completed successfully."
Write-Host "Project folder: $Root"
Write-Host "Tor executable: $TorExe"
Write-Host "Authorization key installed."
Write-Host "Configuration and runtime directories created."
Write-Host ""
Write-Host "You can now run start.ps1."
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$VpnIP
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot

# Load project configuration
$ConfigPath = Join-Path $Root "config.json"

if (-not (Test-Path $ConfigPath)) {
    throw "config.json not found. Run setup.ps1 first."
}

$Config = Get-Content $ConfigPath -Raw | ConvertFrom-Json

# Verify that the VPN address belongs to this computer
$Address = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $VpnIP `
    -ErrorAction SilentlyContinue

if (-not $Address) {
    throw "The specified VPN IP is not assigned to this computer."
}

# Check required ports
foreach ($Port in @(8080, 8090)) {
    $Listener = Get-NetTCPConnection -State Listen -LocalPort $Port `
        -ErrorAction SilentlyContinue

    if ($Listener) {
        throw "TCP port $Port is already in use."
    }
}

# Verify Python
$Python = Join-Path $env:LOCALAPPDATA "Python\bin\python.exe"

if (-not (Test-Path $Python)) {
    throw "Python executable not found: $Python"
}

# Create log directory
$LogDir = Join-Path $Root "logs"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

# Start Python server
$ServerScript = Join-Path $Root "server.py"
$PythonArgs = "`"$ServerScript`" --vpn-ip `"$VpnIP`""

$ServerProc = Start-Process -FilePath $Python `
    -ArgumentList $PythonArgs `
    -WorkingDirectory $Root `
    -RedirectStandardOutput (Join-Path $LogDir "server.out.log") `
    -RedirectStandardError (Join-Path $LogDir "server.err.log") `
    -PassThru

Start-Sleep -Seconds 2

if ($ServerProc.HasExited) {
    throw "Python server failed. Check logs/server.err.log."
}

# Start Tor
$TorConfig = Join-Path $Root "torrc"
$TorArgs = "-f `"$TorConfig`""

$TorProc = Start-Process -FilePath $Config.TorExe `
    -ArgumentList $TorArgs `
    -WorkingDirectory $Root `
    -RedirectStandardOutput (Join-Path $LogDir "tor.out.log") `
    -RedirectStandardError (Join-Path $LogDir "tor.err.log") `
    -PassThru

Start-Sleep -Seconds 2

if ($TorProc.HasExited) {
    throw "Tor failed to start. Check logs/tor.err.log."
}

# Save process information
@{
    ServerPid = $ServerProc.Id
    TorPid = $TorProc.Id
    TorExe = $Config.TorExe
    VpnIP = $VpnIP
} | ConvertTo-Json | Set-Content (Join-Path $Root "runtime.json")

Write-Host "task_5 services started."
Write-Host "VPN endpoint: http://${VpnIP}:8090/claim"
Write-Host "Check logs/tor.out.log for Tor bootstrap progress."
Write-Host "Onioin hostname:" 
Get-Content .\hidden_service\hostname
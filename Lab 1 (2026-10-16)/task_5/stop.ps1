$ErrorActionPreference = "Continue"
$Root = $PSScriptRoot
$RuntimePath = Join-Path $Root "runtime.json"

if (-not (Test-Path $RuntimePath)) {
    Write-Host "No running project processes recorded."
    exit 0
}

$Runtime = Get-Content $RuntimePath -Raw | ConvertFrom-Json

function Stop-VerifiedProcess {
    param(
        [int]$ProcessId,
        [string]$ExpectedName
    )

    $Process = Get-CimInstance Win32_Process `
        -Filter "ProcessId = $ProcessId" `
        -ErrorAction SilentlyContinue

    if (-not $Process) {
        return
    }

    $Valid = $false

    if ($ExpectedName -eq "tor") {
        $Valid = ($Process.ExecutablePath -eq $Runtime.TorExe)
    }
    elseif ($ExpectedName -eq "python") {
        $Valid = ($Process.CommandLine -like "*server.py*")
    }

    if ($Valid) {
        Stop-Process -Id $ProcessId -Force
        Write-Host "Stopped $ExpectedName process."
    }
    else {
        Write-Warning "Process verification failed. Process was not stopped."
    }
}

Stop-VerifiedProcess -ProcessId $Runtime.TorPid -ExpectedName "tor"
Stop-VerifiedProcess -ProcessId $Runtime.ServerPid -ExpectedName "python"

Remove-Item $RuntimePath -Force
Write-Host "task_5 stopped."
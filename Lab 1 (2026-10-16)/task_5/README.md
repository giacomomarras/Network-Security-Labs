# How to run the Onion Hidden Service

Follow these steps using PowerShell from the project directory.

## 1. Configure Tor

Run the following command:

```powershell
.\setup.ps1 -TorExe "PATH\TO\TOR\TOR.EXE"
```

This script checks the Tor executable and the `netsec.auth` file, creates the required directories and generates the configuration files (`torrc` and `config.json`). It also prepares the client authorization file.

## 2. Start the services

Run:

```powershell
.\start.ps1 -VpnIP "10.8.0.45"
```

Replace `10.8.0.45` with the VPN IP address assigned to your machine.

This script starts the Python HTTP servers and the Tor process. Once started, it displays the onion address and the VPN endpoint.

## 3. Stop the services

When you have finished, run:

```powershell
.\stop.ps1
```

This script stops the Tor and Python server processes started by the project.
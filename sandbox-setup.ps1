# Runs inside Windows Sandbox (or any throwaway VM) to try TotalSec safely.
# Downloads a pinned portable Node.js build, then starts TotalSec in audit mode.

$ErrorActionPreference = 'Stop'
$nodeVersion = 'v22.11.0'
$nodeDir = "$env:TEMP\node-$nodeVersion-win-x64"
$zipPath = "$env:TEMP\node.zip"

if (-not (Test-Path "$nodeDir\node.exe")) {
    Write-Host "Downloading portable Node.js $nodeVersion..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest "https://nodejs.org/dist/$nodeVersion/node-$nodeVersion-win-x64.zip" -OutFile $zipPath
    Expand-Archive $zipPath -DestinationPath $env:TEMP -Force
}

Write-Host "Starting TotalSec in AUDIT mode (read-only, actions disabled)..."
Start-Process "http://localhost:7700"
& "$nodeDir\node.exe" "$PSScriptRoot\server.js" --audit

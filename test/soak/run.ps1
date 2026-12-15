# Soak: does a fragmented relay link truncate request bodies?
#
#   powershell -File test/soak/run.ps1 [-Seconds 90] [-MB 1] [-Old]
#
# Topology: node target service (25099) <- agent B (ondemand) <- relay (24433)
#           <- [fragmenting proxy 24434] <- agent A (always) <- client (25001).
# Every POST carries MB MB of body and the target verifies body bytes against
# Content-Length, i.e. it reproduces the "request body ended before
# Content-Length bytes arrived" failure directly.
# -Old uses the pre-2026-12-15 binaries in target/debug.
param(
    [int]$Seconds = 90,
    [double]$MB = 1,
    [switch]$Old
)
$ErrorActionPreference = 'Stop'
$NODE = Join-Path $env:USERPROFILE 'Documents\node-v26.13.1-win-x64\node.exe'
if (-not (Test-Path $NODE)) { $NODE = 'node' }
$bin = if ($Old) { 'target/debug' } else { 'target/release' }
$log = Join-Path $env:TEMP ('ptun-soak-' + (Get-Date -Format yyyyMMdd-HHmmss))
New-Item -ItemType Directory -Force $log | Out-Null
$env:RUST_LOG = 'info'
Write-Host "soak: bin=$bin log=$log seconds=$Seconds mb=$MB"

$procs = @()
function Start-Exe($file, $argList, $name) {
    # NOTE: $argList must be an ARRAY ($args is a reserved automatic variable,
    # so it cannot be used as a parameter name); a single space-joined string
    # gets quoted as one argument by Start-Process and clap never sees --config.
    $p = Start-Process $file -ArgumentList $argList `
        -RedirectStandardOutput "$log\$name.log" -RedirectStandardError "$log\$name.err" `
        -PassThru -WindowStyle Hidden
    $script:procs += $p
    Start-Sleep -Seconds 1
    return $p
}

Start-Exe $NODE @('test/soak.js', 'serve') 'serve' | Out-Null
Start-Exe "$bin\relayd.exe" @('--config', 'test/soak/relayd.toml') 'relay' | Out-Null
Start-Exe $NODE @('test/soak/proxy.js', '24434', '24433', '97') 'proxy' | Out-Null
Start-Exe "$bin\ptun-agent.exe" @('--config', 'test/soak/agent-b.toml') 'agent-b' | Out-Null
Start-Exe "$bin\ptun-agent.exe" @('--config', 'test/soak/agent-a-proxied.toml') 'agent-a' | Out-Null

$env:SOAK_SECONDS = "$Seconds"
$env:SOAK_GAP_MS = '200'
& $NODE test/soak.js client 5 $MB | Where-Object { $_ -match 'FAIL|ERROR|done' }

Stop-Process -Id $procs.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

Write-Host "`n--- frame/stream errors ---" -ForegroundColor Cyan
$hits = Select-String -Path "$log\*.log", "$log\*.err" -Pattern `
    'unknown frame type|heartbeat lost|data for unknown stream|data before open|buffer overflow|TRUNCATED|ABORTED|tunnel failed'
if ($hits) { $hits | ForEach-Object { Write-Host ($_.Filename + ': ' + $_.Line) } } else { Write-Host 'none' }
Write-Host "`nlogs: $log"

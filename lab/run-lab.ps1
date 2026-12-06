<#
.SYNOPSIS
  Builds the isolated FTP lab, captures each scenario with tcpdump and writes ground-truth labels.

.EXAMPLE
  .\lab\run-lab.ps1                         # all scenarios except the 10-minute "slow" one
  .\lab\run-lab.ps1 -Scenario hydra_hit
  .\lab\run-lab.ps1 -Evaluate -Tshark "C:\Program Files\Wireshark\tshark.exe"

Scenarios: hydra_miss, hydra_hit, medusa_miss, spray, slow, legit_office, noisy_cron, mixed.
Captures and labels land in lab\captures\ (git-ignored). The lab network is internal: the
containers can reach neither the Internet nor your computer.
#>
param(
    [string[]]$Scenario = @('hydra_miss', 'hydra_hit', 'medusa_miss', 'spray', 'legit_office', 'noisy_cron', 'mixed'),
    [switch]$IncludeSlow,
    [switch]$SkipBuild,
    [switch]$KeepRunning,
    [switch]$Evaluate,
    [string]$Python = 'python',
    [string]$Tshark = 'tshark'
)

$ErrorActionPreference = 'Stop'
$lab = $PSScriptRoot
$repo = Split-Path $lab -Parent
$composeFile = Join-Path $lab 'docker-compose.yml'
$captures = Join-Path $lab 'captures'
New-Item -ItemType Directory -Force $captures | Out-Null
if ($IncludeSlow -and ($Scenario -notcontains 'slow')) { $Scenario += 'slow' }

function Invoke-Compose {
    # docker writes progress to stderr; in Windows PowerShell 5.1 that would abort a 'Stop' script
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { docker compose -f $composeFile @args 2>&1 | ForEach-Object { "$_" } | Write-Host }
    finally { $ErrorActionPreference = $previous }
    if ($LASTEXITCODE -ne 0) { throw "docker compose $($args -join ' ') failed ($LASTEXITCODE)" }
}

function Start-Capture([string]$name) {
    $env:CAPTURE_NAME = $name
    Invoke-Compose up -d capture
    Start-Sleep -Seconds 3
}

function Stop-Capture {
    Start-Sleep -Seconds 3   # let the last packets reach tcpdump before it is stopped
    Invoke-Compose stop capture
    Start-Sleep -Seconds 1
}

function Start-Clients([int]$sessions) {
    # three clients with different addresses work in parallel; returns the running processes
    1..3 | ForEach-Object {
        Start-Process -FilePath docker -PassThru -WindowStyle Hidden -ArgumentList @(
            'compose', '-f', $composeFile, 'exec', '-T', '-e', "LEGIT_SESSIONS=$sessions", "client$_",
            '/bin/bash', '/lab/tools/scenario.sh', 'legit_office')
    }
}

function Invoke-Scenario([string]$name) {
    switch ($name) {
        'legit_office' {
            $procs = Start-Clients 20
            $procs | Wait-Process
        }
        'noisy_cron' {
            Invoke-Compose exec -T client3 /bin/bash /lab/tools/scenario.sh noisy_cron
        }
        'mixed' {
            $procs = Start-Clients 25
            Invoke-Compose exec -T attacker /bin/bash /lab/tools/scenario.sh hydra_miss mixed
            $procs | Wait-Process
        }
        default {
            Invoke-Compose exec -T attacker /bin/bash /lab/tools/scenario.sh $name
        }
    }
}

try {
    if (-not $SkipBuild) { Invoke-Compose build }
    Invoke-Compose up -d vsftpd attacker client1 client2 client3
    Start-Sleep -Seconds 3

    foreach ($name in $Scenario) {
        Write-Host "=== $name ===" -ForegroundColor Cyan
        Remove-Item -ErrorAction SilentlyContinue (Join-Path $captures "$name.*")
        Start-Capture $name
        try { Invoke-Scenario $name } finally { Stop-Capture }
    }

    & $Python (Join-Path $lab 'make_labels.py') $captures
    if ($Evaluate) {
        foreach ($name in $Scenario) {
            $pcap = Join-Path $captures "$name.pcap"
            $labels = Join-Path $captures "$name.labels.json"
            if (Test-Path $labels) {
                & $Python (Join-Path $repo 'evaluation\real.py') -f $pcap --labels $labels --tshark $Tshark `
                    --out (Join-Path $repo 'results\real')
            }
        }
    }
}
finally {
    if (-not $KeepRunning) { Invoke-Compose down }
}

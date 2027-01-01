param(
  [int]$DelaySeconds = 0,
  [int]$MaxConsecutiveFastCrashes = 10
)

$ErrorActionPreference = 'Stop'
$Dir = $PSScriptRoot
$DataDir = Join-Path $Dir 'data'
$Log = Join-Path $DataDir 'daemon.log'
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

function Write-DaemonLog([string]$Message) {
  # Rotate daemon.log if it exceeds 5 MB
  if ((Test-Path $Log) -and ((Get-Item $Log).Length -gt 5MB)) {
    Move-Item -Path $Log -Destination ($Log + '.1') -Force -ErrorAction SilentlyContinue
  }
  Add-Content -Path $Log -Value ("[{0}] {1}" -f (Get-Date -Format 's'), $Message)
}

# Atomic single-instance mutex
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, 'Local\PCCommanderMCP_Daemon', [ref]$createdNew)
if (-not $createdNew) {
  Write-DaemonLog 'Another pc-commander-mcp daemon instance holds the mutex; exiting.'
  exit 0
}

try {
  if ($DelaySeconds -gt 0) {
    Write-DaemonLog ("Startup delay: waiting {0}s before starting pc-commander-mcp..." -f $DelaySeconds)
    Start-Sleep -Seconds $DelaySeconds
  }

  $already = Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue
  if ($already) {
    Write-DaemonLog ("Port 8765 already listening (PID {0}); exiting." -f $already[0].OwningProcess)
    exit 0
  }

  Set-Location $Dir
  $NodeCmd = Get-Command node -ErrorAction SilentlyContinue
  $NodeExe = if ($NodeCmd) { $NodeCmd.Source } else { 'C:\Program Files\nodejs\node.exe' }
  if (-not (Test-Path $NodeExe)) {
    Write-DaemonLog ("FATAL: Node.js executable not found at '{0}'. Exiting." -f $NodeExe)
    exit 1
  }

  $fastCrashes = 0
  $backoffSec = 5

  while ($true) {
    $startedAt = Get-Date
    foreach ($f in @('stdout.log', 'stderr.log')) {
      $fp = Join-Path $DataDir $f
      if ((Test-Path $fp) -and ((Get-Item $fp).Length -gt 5MB)) {
        Move-Item -Path $fp -Destination ($fp + '.1') -Force -ErrorAction SilentlyContinue
      }
    }
    Write-DaemonLog 'Starting pc-commander-mcp server...'
    $p = Start-Process -FilePath $NodeExe -ArgumentList 'server.mjs' -WorkingDirectory $Dir -WindowStyle Hidden -PassThru -RedirectStandardError (Join-Path $DataDir 'stderr.log') -RedirectStandardOutput (Join-Path $DataDir 'stdout.log')
    $p.WaitForExit()
    $ranSeconds = ((Get-Date) - $startedAt).TotalSeconds

    if ($ranSeconds -ge 60) {
      $fastCrashes = 0
      $backoffSec = 5
    } else {
      $fastCrashes++
      $backoffSec = [Math]::Min(60, $backoffSec * 2)
    }

    Write-DaemonLog ("Server exited with code {0} after {1:N1}s (fastCrashes={2})." -f $p.ExitCode, $ranSeconds, $fastCrashes)
    if ($fastCrashes -ge $MaxConsecutiveFastCrashes) {
      Write-DaemonLog ("FATAL: Reached max consecutive fast crashes ({0}). Stopping daemon." -f $MaxConsecutiveFastCrashes)
      exit 1
    }
    Write-DaemonLog ("Restarting in {0}s..." -f $backoffSec)
    Start-Sleep -Seconds $backoffSec
  }
} finally {
  $mutex.ReleaseMutex() | Out-Null
  $mutex.Dispose()
}

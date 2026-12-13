<#
.SYNOPSIS
  Measures startup time, memory, CPU and threads of the NetPulse release binary,
  optionally next to Windows Resource Monitor.
.PARAMETER Exe
  Path to the executable (default target\release\netpulse.exe).
.PARAMETER Seconds
  Measurement window per app in seconds (default 60).
.PARAMETER IncludeResmon
  Also measure Resource Monitor. resmon.exe is only a launcher: it starts
  "perfmon.exe /res" (manifest: highestAvailable) and exits, so the script measures
  that perfmon.exe process. Run from an elevated PowerShell to avoid the UAC prompt
  and access-denied errors when reading the elevated process' CPU time.
#>
param(
    [string]$Exe = "target\release\netpulse.exe",
    [int]$Seconds = 60,
    [switch]$IncludeResmon
)

$ErrorActionPreference = 'Stop'
$cores = [Environment]::ProcessorCount

function Wait-ForWindow {
    param($Proc, $Stopwatch, [string]$Label)
    while ($Stopwatch.Elapsed.TotalSeconds -lt 30) {
        $Proc.Refresh()
        if ($Proc.HasExited) { throw "$Label exited early (code $($Proc.ExitCode))" }
        if ($Proc.MainWindowHandle -ne [IntPtr]::Zero) { return $Stopwatch.Elapsed.TotalMilliseconds }
        Start-Sleep -Milliseconds 10
    }
    return [double]::NaN
}

function Measure-Proc {
    param([string]$Path, [string]$Label, [int]$Secs, [string]$FollowProcess)

    Write-Host ("[{0}] starting, measuring for {1} s ..." -f $Label, $Secs)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $launchedAt = Get-Date
    $p = Start-Process -FilePath $Path -PassThru

    if ($FollowProcess) {
        # The launcher hands off to another process; find the one started after us.
        $p = $null
        while (-not $p -and $sw.Elapsed.TotalSeconds -lt 30) {
            $p = Get-Process -Name $FollowProcess -ErrorAction SilentlyContinue |
                Where-Object { try { $_.StartTime -ge $launchedAt.AddSeconds(-1) } catch { $true } } |
                Select-Object -First 1
            if (-not $p) { Start-Sleep -Milliseconds 20 }
        }
        if (-not $p) { throw "$Label did not start $FollowProcess.exe within 30 s (UAC declined?)" }
    }

    $startupMs = Wait-ForWindow -Proc $p -Stopwatch $sw -Label $Label
    Write-Host ("[{0}] window after {1:N0} ms" -f $Label, $startupMs)

    $t0 = Get-Date
    $p.Refresh()
    $cpu0 = $p.TotalProcessorTime

    $wait = [Math]::Min(10, $Secs) - $sw.Elapsed.TotalSeconds
    if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
    $p.Refresh()
    $ws10 = $p.WorkingSet64
    $priv10 = $p.PrivateMemorySize64
    Write-Host ("[{0}] 10 s: working set {1:N1} MB" -f $Label, ($ws10 / 1MB))

    $remaining = $Secs - $sw.Elapsed.TotalSeconds
    if ($remaining -gt 0) { Start-Sleep -Milliseconds ([int]($remaining * 1000)) }
    $p.Refresh()
    $cpu1 = $p.TotalProcessorTime
    $t1 = Get-Date
    $wsEnd = $p.WorkingSet64
    $privEnd = $p.PrivateMemorySize64
    $threads = $p.Threads.Count

    $wall = ($t1 - $t0).TotalSeconds
    $cpuPct = if ($null -ne $cpu0 -and $null -ne $cpu1) {
        (($cpu1 - $cpu0).TotalSeconds / $wall / $cores) * 100.0
    } else { [double]::NaN }

    try { $size = (Get-Item $Path).Length } catch { $size = 0 }
    try { Stop-Process -Id $p.Id -Force } catch { }
    Write-Host ("[{0}] done, closed" -f $Label)

    [pscustomobject]@{
        Label   = $Label
        StartMs = $startupMs
        Ws10    = $ws10 / 1MB
        Priv10  = $priv10 / 1MB
        WsEnd   = $wsEnd / 1MB
        PrivEnd = $privEnd / 1MB
        Cpu     = $cpuPct
        Threads = $threads
        Size    = $size
    }
}

$results = @()
$resolved = (Resolve-Path $Exe).Path
$results += Measure-Proc -Path $resolved -Label "netpulse" -Secs $Seconds

if ($IncludeResmon) {
    $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $elevated) {
        Write-Warning "Not elevated: Resource Monitor will show a UAC prompt and its CPU time may be unreadable. Prefer an Administrator PowerShell."
    }
    Get-Process -Name perfmon -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $resmon = Join-Path $env:SystemRoot "System32\resmon.exe"
    $results += Measure-Proc -Path $resmon -Label "resmon (perfmon /res)" -Secs $Seconds -FollowProcess "perfmon"
}

Write-Output ""
Write-Output ("Logical cores: {0}, window: {1} s" -f $cores, $Seconds)
Write-Output ""
Write-Output "| App | Startup (ms) | WS 10s (MB) | Private 10s (MB) | WS end (MB) | Private end (MB) | CPU avg (%) | Threads | Binary (bytes) |"
Write-Output "|---|---|---|---|---|---|---|---|---|"
foreach ($r in $results) {
    Write-Output ("| {0} | {1:N0} | {2:N1} | {3:N1} | {4:N1} | {5:N1} | {6:N2} | {7} | {8} |" -f `
        $r.Label, $r.StartMs, $r.Ws10, $r.Priv10, $r.WsEnd, $r.PrivEnd, $r.Cpu, $r.Threads, $r.Size)
}

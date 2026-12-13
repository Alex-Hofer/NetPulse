<#
.SYNOPSIS
  End-to-end checks against the real netpulse.exe: CLI, GUI smoke test, admin cleanup.
.PARAMETER SkipBuild
  Do not run "cargo build --release" first; use the existing target\release\netpulse.exe.
.PARAMETER NoGui
  Skip the GUI smoke test and the admin section (for headless CI runners).
.NOTES
  The admin section (WFP/ETW cleanup) runs only from an elevated PowerShell and is
  reported as SKIP otherwise. Exit code 1 if any step FAILs, else 0.
#>
param(
    [switch]$SkipBuild,
    [switch]$NoGui
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\release\netpulse.exe'
$env:PATH = (Join-Path $env:USERPROFILE '.cargo\bin') + ';' + $env:PATH
Set-Location $root

$script:results = New-Object System.Collections.ArrayList

function Add-Result([string]$Name, [string]$Status, [string]$Detail) {
    [void]$script:results.Add([pscustomobject]@{ Step = $Name; Status = $Status; Detail = $Detail })
    $color = @{ PASS = 'Green'; FAIL = 'Red'; SKIP = 'Yellow' }[$Status]
    Write-Host ("[{0}] {1} - {2}" -f $Status, $Name, $Detail) -ForegroundColor $color
}

# Runs a check; the body returns a detail string and throws on failure.
function Invoke-Check([string]$Name, [scriptblock]$Body) {
    try {
        $detail = & $Body
        Add-Result $Name 'PASS' ([string]$detail)
    } catch {
        Add-Result $Name 'FAIL' $_.Exception.Message
    }
}

function Assert([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

# Runs a native program, captures stdout/stderr separately, never throws on exit codes.
function Invoke-Native([string]$File, [string]$Arguments, [int]$TimeoutSec = 60) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $File
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $root
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $p = [Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()
    $outTask = $p.StandardOutput.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        try { $p.Kill() } catch { }
        throw "$File timed out after $TimeoutSec s"
    }
    $p.WaitForExit()
    [pscustomobject]@{ Code = $p.ExitCode; Out = $outTask.Result; Err = $errTask.Result }
}

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Stop-NetPulse {
    $procs = @(Get-Process -Name netpulse -ErrorAction SilentlyContinue)
    foreach ($p in $procs) {
        try { $p.Kill() } catch { }
    }
    foreach ($p in $procs) {
        try { [void]$p.WaitForExit(5000) } catch { }
    }
    $procs.Count
}

# Starts the GUI, waits until it has a titled main window; returns the process.
function Start-Gui([string]$GuiArgs) {
    $p = if ($GuiArgs) { Start-Process -FilePath $exe -ArgumentList $GuiArgs -PassThru }
         else { Start-Process -FilePath $exe -PassThru }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 10) {
        $p.Refresh()
        if ($p.HasExited) { throw "GUI exited early with code $($p.ExitCode)" }
        if ($p.MainWindowHandle -ne [IntPtr]::Zero -and $p.MainWindowTitle) { return $p }
        Start-Sleep -Milliseconds 100
    }
    throw 'no main window within 10 s'
}

# Asks the window to close and requires the process to exit within 5 s.
function Close-Gui($Proc) {
    [void]$Proc.CloseMainWindow()
    if (-not $Proc.WaitForExit(5000)) { throw 'process still running 5 s after CloseMainWindow' }
}

$elevated = Test-Elevated
Write-Host ("netpulse e2e: root={0} elevated={1} skipBuild={2} noGui={3}" -f $root, $elevated, $SkipBuild, $NoGui)

try {
    $killed = Stop-NetPulse
    if ($killed -gt 0) { Write-Host "note: stopped $killed running netpulse process(es)" }

    # a) build
    if ($SkipBuild) {
        Add-Result 'build release' 'SKIP' '-SkipBuild'
    } else {
        Invoke-Check 'build release' {
            $r = Invoke-Native 'cargo' 'build --release' 1800
            $tail = ($r.Err -split "`r?`n" | Where-Object { $_ } | Select-Object -Last 3) -join ' | '
            Assert ($r.Code -eq 0) "cargo build exited $($r.Code): $tail"
            'target\release\netpulse.exe built'
        }
    }

    if (-not (Test-Path $exe)) {
        Add-Result 'binary present' 'FAIL' "$exe not found"
    } else {
        # b) CLI checks
        Invoke-Check '--help exits 0' {
            $r = Invoke-Native $exe '--help'
            Assert ($r.Code -eq 0) "exit code $($r.Code)"
            Assert ($r.Out -match 'USAGE:') 'usage text missing'
            'exit 0, usage printed'
        }
        Invoke-Check '--version matches Cargo.toml' {
            $m = Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
            Assert ($null -ne $m) 'version not found in Cargo.toml'
            $expected = 'netpulse ' + $m.Matches[0].Groups[1].Value
            $r = Invoke-Native $exe '--version'
            Assert ($r.Code -eq 0) "exit code $($r.Code)"
            Assert ($r.Out.Trim() -eq $expected) "got '$($r.Out.Trim())', expected '$expected'"
            $expected
        }
        Invoke-Check '--frobnicate exits 2' {
            $r = Invoke-Native $exe '--frobnicate'
            Assert ($r.Code -eq 2) "exit code $($r.Code), expected 2"
            'exit 2'
        }
        Invoke-Check '--dump-connections is valid JSON' {
            $r = Invoke-Native $exe '--dump-connections --compact' 120
            Assert ($r.Code -eq 0) "exit code $($r.Code): $($r.Err)"
            $j = $r.Out | ConvertFrom-Json
            $items = @($j.items)
            Assert ($j.count -gt 0) 'count is 0'
            Assert ($j.count -eq $items.Count) "count $($j.count) != items $($items.Count)"
            "$($j.count) sockets"
        }
        Invoke-Check '--dump-apps --demo is valid and has curl.exe' {
            $r = Invoke-Native $exe '--dump-apps --demo --compact'
            Assert ($r.Code -eq 0) "exit code $($r.Code): $($r.Err)"
            $j = $r.Out | ConvertFrom-Json
            Assert ($j.items.etw.status -eq 'running') "etw.status is '$($j.items.etw.status)'"
            $curl = @($j.items.apps | Where-Object { $_.name -eq 'curl.exe' })
            Assert ($curl.Count -eq 1) 'curl.exe not in the demo apps'
            "etw running, $($j.count) apps, curl.exe present"
        }

        # c) GUI smoke test
        if ($NoGui) {
            Add-Result 'GUI smoke (--demo)' 'SKIP' '-NoGui'
        } else {
            Invoke-Check 'GUI smoke (--demo)' {
                $p = Start-Gui '--demo'
                $title = $p.MainWindowTitle
                Assert ($title -like '*Demo*') "window title '$title' has no 'Demo'"
                Close-Gui $p
                Start-Sleep -Milliseconds 300
                $left = @(Get-Process -Name netpulse -ErrorAction SilentlyContinue).Count
                Assert ($left -eq 0) "$left netpulse process(es) still running"
                "title '$title', clean exit"
            }
        }

        # d) admin section
        if ($NoGui) {
            Add-Result 'admin section' 'SKIP' '-NoGui'
        } elseif (-not $elevated) {
            Add-Result 'admin section' 'SKIP' 'not elevated; rerun from an Administrator PowerShell'
        } else {
            Invoke-Check 'cargo test --release --lib (firewall, sys::wfp)' {
                $r = Invoke-Native 'cargo' 'test --release --lib -- firewall sys::wfp' 1800
                $tail = ($r.Out -split "`r?`n" | Where-Object { $_ -match 'test result|FAILED|panicked' } | Select-Object -First 3) -join ' | '
                Assert ($r.Code -eq 0) "exit $($r.Code): $tail"
                $tail
            }
            Invoke-Check '--dump-apps --sample 3 (ETW running)' {
                $r = Invoke-Native $exe '--dump-apps --sample 3 --compact' 60
                Assert ($r.Code -eq 0) "exit code $($r.Code): $($r.Err)"
                $j = $r.Out | ConvertFrom-Json
                Assert ($j.elevated -eq $true) 'netpulse does not see itself as elevated'
                Assert ($j.items.etw.status -eq 'running') "etw.status is '$($j.items.etw.status)'"
                "etw running, $($j.count) apps"
            }
            $xml = Join-Path ([IO.Path]::GetTempPath()) ('netpulse-wfp-' + [Guid]::NewGuid().ToString('N') + '.xml')
            try {
                Invoke-Check 'GUI start/close (admin)' {
                    $script:gui = Start-Gui ''
                    # Informational: proves the cleanup check below is not vacuous.
                    $sw = [Diagnostics.Stopwatch]::StartNew()
                    $seen = $false
                    while (-not $seen -and $sw.Elapsed.TotalSeconds -lt 8) {
                        $seen = (Invoke-Native 'logman' 'query -ets').Out -match 'NetPulse-KernelNetwork'
                        if (-not $seen) { Start-Sleep -Milliseconds 500 }
                    }
                    Write-Host ("info: ETW session visible while running: {0}" -f $seen)
                    Close-Gui $script:gui
                    'window opened, process exited after close'
                }
                Start-Sleep -Milliseconds 500
                Invoke-Check 'cleanup: no ETW session left' {
                    $out = (Invoke-Native 'logman' 'query -ets').Out
                    Assert ($out -notmatch 'NetPulse-KernelNetwork') 'ETW session NetPulse-KernelNetwork still exists'
                    'logman query -ets has no NetPulse session'
                }
                Invoke-Check 'cleanup: no WFP filter left' {
                    $r = Invoke-Native 'netsh' ('wfp show filters file="{0}"' -f $xml) 120
                    Assert ((Test-Path $xml) -and (Get-Item $xml).Length -gt 0) "netsh wfp produced no file (exit $($r.Code)): $($r.Out)"
                    $text = [IO.File]::ReadAllText($xml)
                    $hits = [regex]::Matches($text, '<name>\s*NetPulse block').Count
                    Assert ($hits -eq 0) "$hits filter(s) named 'NetPulse block...' remain"
                    'no NetPulse filter in wfp dump'
                }
            } finally {
                if (Test-Path $xml) { Remove-Item $xml -Force -ErrorAction SilentlyContinue }
            }
        }
    }
} catch {
    Add-Result 'e2e script' 'FAIL' $_.Exception.Message
} finally {
    [void](Stop-NetPulse)
}

Write-Host ''
Write-Host 'Summary'
$script:results | Format-Table Step, Status, Detail -AutoSize -Wrap | Out-String -Width 200 | Write-Host
$counts = $script:results | Group-Object Status | ForEach-Object { '{0}: {1}' -f $_.Name, $_.Count }
Write-Host ('Totals - ' + ($counts -join ', '))
$failed = @($script:results | Where-Object { $_.Status -eq 'FAIL' }).Count
if ($failed -gt 0) { exit 1 }
exit 0

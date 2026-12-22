# Record an xperf CPU trace of whatever build is running now, to see where its kernel time
# goes. It starts and stops nothing but the trace: start the build yourself, in an ordinary
# window, then run this from an ELEVATED one while the build is busy.
#
#   window 1, ordinary (vcvars64):  buildozer ninja -C <build folder> <targets>
#   window 2, elevated:             powershell -ExecutionPolicy Bypass -File tools\trace_build.ps1 -Label buildozer
#
# For a comparison, clean the same targets and do it again with plain ninja and
# `-Label plain`.
#
#   -Label <name>    names the files (default: trace)
#   -Seconds <n>     length of the recording (default 20)
#   -Delay <n>       seconds to wait first (default 0)
#   -Switches        also record context switches with stacks: shows what threads wait for,
#                    for a trace several times larger. Use a short -Seconds.
#   -Symbols         name kernel functions in the exported table. Downloads symbols from
#                    Microsoft's server into C:\symbols the first time, which takes minutes.
#   -OutDir <dir>    default: .scratch\trace in this repository
#
# Writes <label>.etl (open it in WPA), <label>.txt (kernel and user share, what was running,
# the file system filter drivers) and <label>-profile.csv (samples by process and module),
# which tools\analyze_profile.py reads: python tools\analyze_profile.py <label>-profile.csv
#
# ASCII only and no PowerShell 7 syntax: an elevated window is often Windows PowerShell 5.1.

param(
    [string]$Label = 'trace',
    [int]$Seconds = 20,
    [int]$Delay = 0,
    [switch]$Switches,
    [switch]$Symbols,
    [string]$OutDir = (Join-Path $PSScriptRoot '..\.scratch\trace')
)

$ErrorActionPreference = 'Stop'

# The machine's cumulative processor time, in 100 ns units summed over every logical
# processor: the difference of two readings is the total, with no sampling to get wrong.
function Get-CpuTotals {
    $c = Get-CimInstance Win32_PerfRawData_PerfOS_Processor -Filter "Name='_Total'"
    [pscustomobject]@{
        Idle       = [double]$c.PercentIdleTime
        Privileged = [double]$c.PercentPrivilegedTime
        User       = [double]$c.PercentUserTime
    }
}

$xperf = 'C:\Program Files (x86)\Windows Kits\10\Windows Performance Toolkit\xperf.exe'
if (-not (Test-Path $xperf)) {
    $found = Get-Command xperf.exe -ErrorAction SilentlyContinue
    if (-not $found) { throw 'xperf.exe not found: install the Windows Performance Toolkit (Windows ADK)' }
    $xperf = $found.Source
}
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this from an elevated window: only an administrator can record the kernel'
}

New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).ProviderPath
$etl = Join-Path $OutDir "$Label.etl"
$raw = Join-Path $OutDir "$Label-raw.etl"
$txt = Join-Path $OutDir "$Label.txt"
$csv = Join-Path $OutDir "$Label-profile.csv"
$drive = Get-PSDrive ([IO.Path]::GetPathRoot($OutDir).Substring(0, 1))
if ($drive.Free -lt 8GB) { throw "only $([math]::Round($drive.Free / 1GB)) GB free on $($drive.Name): a trace needs up to a few GB, twice while it is merged" }

function Get-BuildProcesses {
    Get-Process | Group-Object ProcessName | Sort-Object Count -Descending |
        Where-Object { $_.Name -match '^(buildozer|ninja|clang|clang-cl|cl|lld|lld-link|link|llvm.*|.*-tblgen|cmake|cmd|opt|llc|FileCheck|python)$' } |
        ForEach-Object { '{0} x{1}' -f $_.Name, $_.Count }
}

if ($Delay -gt 0) { Write-Host "waiting $Delay s..."; Start-Sleep -Seconds $Delay }
$before = @(Get-BuildProcesses)
if (-not ($before -match '^(ninja|buildozer) ')) {
    Write-Warning 'neither ninja nor buildozer is running: is the build started?'
}

# Profile with stacks says where processor time goes, kernel and user. Interrupts and DPCs
# are the part of kernel time that no thread's stack explains. VirtualAlloc and hard faults
# are what the between-job reset is most likely to cause.
$flags = 'PROC_THREAD+LOADER+PROFILE+INTERRUPT+DPC+VIRT_ALLOC+HARD_FAULTS'
$stacks = 'Profile+VirtualAlloc'
if ($Switches) {
    $flags += '+CSWITCH+DISPATCHER'
    $stacks += '+CSwitch+ReadyThread'
}

# -f: without it xperf writes to \kernel.etl. Large buffers, so that no event is lost.
& $xperf -on $flags -stackwalk $stacks -buffersize 1024 -minbuffers 256 -maxbuffers 1024 -f $raw
if ($LASTEXITCODE -ne 0) {
    throw "xperf could not start the trace (exit code $LASTEXITCODE). If another kernel trace is running, stop it first: xperf -stop"
}
$stopped = $false
try {
    Write-Host "recording for $Seconds s..."
    $c0 = Get-CpuTotals
    Start-Sleep -Seconds $Seconds
    $c1 = Get-CpuTotals
    $after = @(Get-BuildProcesses)
    Write-Host 'stopping and merging, which can take a minute...'
    & $xperf -stop -d $etl
    $stopped = ($LASTEXITCODE -eq 0)
}
finally {
    # Ctrl+C or an error above: do not leave the kernel logger running.
    if (-not $stopped) { & $xperf -stop | Out-Null }
}
if (-not $stopped -or -not (Test-Path $etl)) { throw "xperf did not write $etl; what it recorded may be in $raw" }
Remove-Item $raw -ErrorAction SilentlyContinue

# The trace is safe from here on: a failed export can be repeated, so only warn.
$ErrorActionPreference = 'Continue'
$kernel = $c1.Privileged - $c0.Privileged
$user = $c1.User - $c0.User
$idle = $c1.Idle - $c0.Idle
$all = $kernel + $user + $idle
$busy = $kernel + $user
$report = @(
    "label:      $Label, $Seconds s, $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
    ('processor:  {0:P1} busy; kernel {1:P1} of all, {2:P1} of busy time (interrupts included)' -f ($busy / $all), ($kernel / $all), ($kernel / $busy))
    "before:     $($before -join ', ')"
    "after:      $($after -join ', ')"
    ''
    'file system filter drivers (fltmc), security software among them:'
)
$report += @(& fltmc.exe filters 2>&1 | ForEach-Object { "  $_" })
$report | Set-Content -Encoding UTF8 $txt
$report | Select-Object -First 4 | ForEach-Object { Write-Host $_ }

$export = @('-i', $etl)
if ($Symbols) {
    if (-not $env:_NT_SYMBOL_PATH) { $env:_NT_SYMBOL_PATH = 'srv*C:\symbols*https://msdl.microsoft.com/download/symbols' }
    Write-Host 'exporting with symbols...'
    $export += '-symbols'
}
# -tle -tti before -a, or xperf takes them for options of the action; -detail gives the
# samples by process and module.
$export += @('-tle', '-tti', '-o', $csv, '-a', 'profile', '-detail')
& $xperf @export
if (-not (Test-Path $csv) -or (Get-Item $csv).Length -eq 0) {
    Write-Warning "the export is empty; $etl is intact, open it in WPA"
}
Get-Item $etl, $txt, $csv -ErrorAction SilentlyContinue |
    Select-Object @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }, FullName | Format-Table -AutoSize

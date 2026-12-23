# Nothing Windows does by itself when nobody uses it: no display timeout, sleep or maintenance.
#
#   windows-no-idle.ps1 [-Out FILE]
#
# Run by scripts/windows-gpu-template.sh, as SYSTEM. Windows PowerShell 5.1.
#
# The template is left alone for 20 minutes before it is saved, and every clone goes on from there.
#
#   Display. Windows turns it off after 5 minutes, so every clone started with a black screen, for
#   the screenshots, for the console and on the card, until something moved the mouse. The ordinary
#   template does not have this: its emulated card has no monitor Windows can turn off.
#   Sleep. After 15 minutes, for a guest whose display driver allows it.
#   Maintenance. It starts when the machine is idle, and a golden image that was off for weeks has
#   it all pending: a memory diagnostic and the .NET compiler were running when the template was
#   saved, and went on in every clone, in its trace.
param([string]$Out = '')
$ErrorActionPreference = 'Stop'
$r = @()
try {
  foreach ($timer in 'monitor-timeout-ac', 'monitor-timeout-dc', 'standby-timeout-ac', 'standby-timeout-dc') {
    & "$env:SystemRoot\System32\powercfg.exe" /change $timer 0
    if ($LASTEXITCODE -ne 0) { throw "powercfg /change $timer 0: exit $LASTEXITCODE" }
    $r += "${timer}: never"
  }
  $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\Maintenance'
  if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key | Out-Null }
  Set-ItemProperty -LiteralPath $key -Name MaintenanceDisabled -Value 1 -Type DWord
  $r += 'automatic maintenance: off'
  $r += 'OK'
} catch { $r += "FAILED: $_" }
if ($Out) { Set-Content -LiteralPath $Out -Value $r -Encoding ASCII } else { $r }
if ($r[-1] -ne 'OK') { exit 1 }

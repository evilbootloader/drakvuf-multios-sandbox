# Give Windows' own display drivers the name of the display card this image has a driver for.
#
#   windows-display-name.ps1 [-Out FILE] [-Name TEXT]
#
# Run by scripts/windows-gpu-template.sh, as SYSTEM, before the template's last boot. Windows
# PowerShell 5.1.
#
# Two displays can be in a guest beside the card. The emulated one, which Windows 11 has no driver
# for and calls "Microsoft Basic Display Adapter"; and without one, Windows' fallback device
# ROOT\BasicDisplay, "Microsoft Basic Display Driver". EnumDisplayDevicesW lists either of them
# FIRST, so a program that reads one adapter name reads that one with the real card in the machine
# (the goyim DLL, December 2026). The fallback cannot be disabled ("Cannot disable critical system
# device"), and with its driver disabled Windows does not reach the desktop. The name can be
# changed. Windows reads it when the display starts, so this takes effect at the next boot.
#
# The name is the installed card's own, from its device node; -Name overrides it.
param([string]$Out = '', [string]$Name = '')
$ErrorActionPreference = 'Stop'
$enum = 'HKLM:\SYSTEM\CurrentControlSet\Enum'
$display = '{4d36e968-e325-11ce-bfc1-08002be10318}'
$r = @()
try {
  # A device keeps its key when it is not in the machine
  $cards = @(); $generic = @(Get-ChildItem -LiteralPath "$enum\ROOT\BasicDisplay")
  foreach ($id in Get-ChildItem -LiteralPath "$enum\PCI") {
    foreach ($device in Get-ChildItem -LiteralPath $id.PSPath) {
      if ($device.GetValue('ClassGUID') -ne $display) { continue }
      $service = [string]$device.GetValue('Service')
      if ($service -eq 'BasicDisplay') { $generic += $device }
      elseif ($service) { $cards += ([string]$device.GetValue('DeviceDesc') -split ';')[-1] }
    }
  }
  if (-not $Name) {
    $cards = @($cards | Select-Object -Unique)
    if ($cards.Count -ne 1) { throw "no single display card with a driver of its own in this image: $($cards -join ', ')" }
    $Name = $cards[0]
  }
  if (-not $generic) { throw 'this image has no display of Windows'' own' }
  foreach ($device in $generic) {
    $old = $device.GetValue('DeviceDesc')
    Set-ItemProperty -LiteralPath $device.PSPath -Name DeviceDesc -Value $Name
    if ($device.GetValue('FriendlyName')) { Set-ItemProperty -LiteralPath $device.PSPath -Name FriendlyName -Value $Name }
    $driver = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$($device.GetValue('Driver'))"
    Set-ItemProperty -LiteralPath $driver -Name DriverDesc -Value $Name
    Set-ItemProperty -LiteralPath $driver -Name HardwareInformation.AdapterString -Value $Name
    $r += "$($device.Name -replace '^.*\\Enum\\', ''): $old -> $Name"
  }
  $r += 'OK'
} catch { $r += "FAILED: $_" }
if ($Out) { Set-Content -LiteralPath $Out -Value $r -Encoding ASCII } else { $r }
if ($r[-1] -ne 'OK') { exit 1 }

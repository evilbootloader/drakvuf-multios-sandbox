# Show the display card's desktop on the emulated display as well, at 1920x1080.
#
#   windows-display-mirror.ps1 [-Out FILE] [-Width N] [-Height N]
#
# Run by scripts/windows-gpu-template.sh from explorer.exe (the desktop's session), once, while the
# template has the card. Windows PowerShell 5.1, whose Add-Type compiles C# 5.
#
# Dom0 sees a guest's screen through the emulated display: the screenshots and the live console
# both read QEMU's VNC. With the card in the machine the desktop is on the card. Duplicating it is
# Windows' own "Duplicate" (Win+P), and Windows remembers it for this pair of monitors: every clone
# that gets the card comes up mirrored, with nothing run in it.
param([string]$Out = '', [int]$Width = 1920, [int]$Height = 1080)
$ErrorActionPreference = 'Stop'
$r = @()
try {
  Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class Mirror {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] public struct Mode {
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
    public short dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
    public int dmFields, dmPositionX, dmPositionY, dmDisplayOrientation, dmDisplayFixedOutput;
    public short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
    public short dmLogPixels;
    public int dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency,
               dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight; }
  [DllImport("user32.dll")] static extern int SetDisplayConfig(uint paths, IntPtr path, uint modes, IntPtr mode, uint flags);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int ChangeDisplaySettingsExW(string device, ref Mode mode, IntPtr window, int flags, IntPtr param);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool EnumDisplaySettingsW(string device, int which, ref Mode mode);
  // SDC_APPLY | SDC_TOPOLOGY_CLONE
  public static int Clone() { return SetDisplayConfig(0, IntPtr.Zero, 0, IntPtr.Zero, 0x82); }
  static Mode New() { Mode m = new Mode(); m.dmSize = (short)Marshal.SizeOf(typeof(Mode)); return m; }
  // DM_PELSWIDTH | DM_PELSHEIGHT, CDS_UPDATEREGISTRY, on the primary display
  public static int Size(int w, int h) { Mode m = New(); m.dmFields = 0x180000; m.dmPelsWidth = w; m.dmPelsHeight = h; return ChangeDisplaySettingsExW(null, ref m, IntPtr.Zero, 1, IntPtr.Zero); }
  public static string Now() { Mode m = New(); return EnumDisplaySettingsW(null, -1, ref m) ? m.dmPelsWidth + "x" + m.dmPelsHeight : "?"; }
}
'@
  $code = [Mirror]::Clone()
  if ($code -ne 0) { throw "SetDisplayConfig: error $code (31: only one of the two displays is there)" }
  Start-Sleep -Seconds 5
  $code = [Mirror]::Size($Width, $Height)
  if ($code -ne 0) { throw "ChangeDisplaySettingsEx: $code for ${Width}x$Height" }
  Start-Sleep -Seconds 3
  $now = [Mirror]::Now()
  if ($now -ne "${Width}x$Height") { throw "the desktop is $now" }
  $r += "mirrored at $now"
  $r += 'OK'
} catch { $r += "FAILED: $_" }
if ($Out) { Set-Content -LiteralPath $Out -Value $r -Encoding ASCII } else { $r }
if ($r[-1] -ne 'OK') { exit 1 }

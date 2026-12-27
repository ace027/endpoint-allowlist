Add-Type -AssemblyName System.Windows.Forms,System.Drawing
Add-Type 'using System; using System.Runtime.InteropServices; public class W { [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t); [StructLayout(LayoutKind.Sequential)] public struct R { public int l,t,r,b; } [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out R r); }'
$screen = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$picture = New-Object System.Drawing.Bitmap $screen.Width, $screen.Height
$graphics = [System.Drawing.Graphics]::FromImage($picture)
$graphics.CopyFromScreen(0, 0, 0, 0, $picture.Size)
$picture.Save("$env:RUNNER_TEMP\first.png")
while ($true) {
  $window = [W]::FindWindow([NullString]::Value, "Website blocked: example.com")
  if ($window -ne [IntPtr]::Zero) {
    Start-Sleep 1
    $graphics.CopyFromScreen(0, 0, 0, 0, $picture.Size)
    $picture.Save("$env:RUNNER_TEMP\screen.png"); break
  }
  Start-Sleep -Milliseconds 200
}

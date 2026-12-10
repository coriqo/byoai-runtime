# Coriqo Shield tray app (Windows)

A native C#/.NET 8 tray app (WinForms `NotifyIcon` + WebView2), the Windows
counterpart of `desktop/macos`. It only reads Shield's local API
(`GET /api/feed`, `/api/verify`, `/api/coriqo` on `127.0.0.1:<BYOAI_SHIELD_PORT or 17831>`,
every 10 s) and never POSTs. Capture on/off and Start Shield run
`byoai-shield.exe` from `C:\Program Files\Coriqo Shield`.

`shield.ico` wraps `src/byoai/browser_extension/icons/icon128.png`.

Build (works on macOS/Linux too thanks to `EnableWindowsTargeting`):

```
dotnet publish desktop/windows/CoriqoShieldTray.csproj -c Release
```

Output: `desktop/windows/build/CoriqoShieldTray.exe` (self-contained, single file, win-x64).
WebView2 needs the Evergreen runtime, which ships with Windows 10/11.

using System.Diagnostics;
using System.Drawing.Drawing2D;

namespace CoriqoShield;

public static class Program
{
    [STAThread]
    public static void Main()
    {
        using var mutex = new Mutex(true, @"Local\CoriqoShieldTray", out var first);
        if (!first) return;
        ApplicationConfiguration.Initialize();
        Application.Run(new TrayApp());
    }
}

/// Tray icon + menu, mirroring the macOS menu-bar app.
public sealed class TrayApp : ApplicationContext
{
    private static string InstallDir => ShieldOwner.InstallDir;
    private static string ShieldExe => ShieldOwner.ShieldExe;

    private readonly ShieldClient _client = new();
    private readonly NotifyIcon _tray = new();
    private readonly Icon _baseIcon;
    private readonly Dictionary<ShieldStateKind, Icon> _icons = new();
    private ConsoleWindow? _window;
    private readonly DateTime _launched = DateTime.UtcNow;
    private bool _askedToConnect;

    private readonly ToolStripMenuItem _status = new() { Enabled = false };
    private readonly ToolStripMenuItem _detail = new() { Enabled = false, Visible = false };
    private readonly ToolStripMenuItem _today = new() { Enabled = false };
    private readonly ToolStripMenuItem _start = new("Start Shield");
    private readonly ToolStripMenuItem _captureOn = new("Capture on");
    private readonly ToolStripMenuItem _captureOff = new("Capture off");

    public TrayApp()
    {
        using (var s = typeof(TrayApp).Assembly.GetManifestResourceStream("shield.ico")!)
            _baseIcon = new Icon(s, SystemInformation.SmallIconSize);

        var menu = new ContextMenuStrip();
        menu.Items.Add(_status);
        menu.Items.Add(_detail);
        menu.Items.Add(_today);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Open Shield", null, (_, _) => ShowWindow("shield"));
        menu.Items.Add("Shield settings", null, (_, _) => ShowWindow("shield?tab=settings"));
        menu.Items.Add("Connect to Coriqo", null, (_, _) => OpenConnectPage());
        menu.Items.Add(new ToolStripSeparator());
        _captureOn.Click += (_, _) => RunShield("capture");
        _captureOff.Click += (_, _) => RunShield("capture --stop");
        menu.Items.Add(_captureOn);
        menu.Items.Add(_captureOff);
        _start.Click += (_, _) => StartShield();
        menu.Items.Add(_start);
        menu.Items.Add("Check again", null, async (_, _) => await _client.RefreshAsync());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Quit", null, (_, _) => Quit());

        _tray.ContextMenuStrip = menu;
        _tray.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) ShowWindow("shield"); };
        _tray.Visible = true;

        _client.Changed += Render;
        _client.Changed += AskToConnectOnce;
        Render();
        _ = _client.RefreshAsync();
    }

    private static void OpenConnectPage() =>
        ConsoleWindow.OpenExternal(new Uri(ShieldClient.Base, "coriqo/connect").ToString());

    /// Opens the page at most once per launch when the organisation requires an account. With an
    /// enrolment token from IT on this PC, the enrolment at logon (which waits up to 2 minutes)
    /// gets to finish first, so most people never see the page.
    private void AskToConnectOnce()
    {
        var c = _client.Coriqo;
        if (_askedToConnect || c?.MustConnect != true) return;
        if (c.EnrolTokenWaiting == true && DateTime.UtcNow - _launched < TimeSpan.FromMinutes(3)) return;
        _askedToConnect = true;
        OpenConnectPage();
    }

    private void Render()
    {
        var st = _client.State;
        var (label, colour) = st.Kind switch
        {
            ShieldStateKind.Protecting => ("Shield is protecting this PC", Color.FromArgb(0x22, 0xA0, 0x5A)),
            ShieldStateKind.Attention => ("Shield needs attention", Color.FromArgb(0xE0, 0x9B, 0x16)),
            ShieldStateKind.AccountRequired => ("Connect this PC to Coriqo", Color.FromArgb(0xE0, 0x9B, 0x16)),
            ShieldStateKind.Stopped => ("Shield is not running", Color.FromArgb(0xD9, 0x3A, 0x3A)),
            _ => ("Shield is starting…", Color.FromArgb(0x8A, 0x8F, 0x99)),
        };
        _status.Text = label;
        _detail.Text = st.Message ?? "";
        _detail.Visible = st.Message != null;

        var s = _client.Feed?.Summary;
        _today.Text = s == null ? "Today: —"
            : $"Today: {s.Checked} checked · {s.Flagged} flagged · {s.HighRisk} high risk";

        var running = st.Kind != ShieldStateKind.Stopped;
        _start.Visible = !running;
        var hasExe = File.Exists(ShieldExe);
        _start.Enabled = _captureOn.Enabled = _captureOff.Enabled = hasExe;

        _tray.Icon = IconFor(st.Kind, colour);
        // NotifyIcon.Text is limited to 127 characters.
        var tip = st.Message == null ? $"Coriqo Shield: {label}" : $"Coriqo Shield: {label}. {st.Message}";
        _tray.Text = tip.Length > 127 ? tip[..126] + "…" : tip;
    }

    /// The seal with a small state-coloured dot in the corner.
    private Icon IconFor(ShieldStateKind kind, Color colour)
    {
        if (_icons.TryGetValue(kind, out var cached)) return cached;
        var size = _baseIcon.Size;
        using var bmp = new Bitmap(size.Width, size.Height);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.DrawIcon(_baseIcon, new Rectangle(Point.Empty, size));
            var d = Math.Max(6, size.Width * 7 / 16);
            var r = new Rectangle(size.Width - d, size.Height - d, d - 1, d - 1);
            using var b = new SolidBrush(colour);
            g.FillEllipse(b, r);
            using var p = new Pen(Color.White, Math.Max(1, d / 6f));
            g.DrawEllipse(p, r);
        }
        var icon = (Icon)Icon.FromHandle(bmp.GetHicon()).Clone();
        _icons[kind] = icon;
        return icon;
    }

    private void ShowWindow(string path)
    {
        if (_window == null || _window.IsDisposed) _window = new ConsoleWindow(_baseIcon);
        _window.Go(path);
        _window.Show();
        if (_window.WindowState == FormWindowState.Minimized) _window.WindowState = FormWindowState.Normal;
        _window.Activate();
    }

    private static Process? RunShield(string args)
    {
        if (!File.Exists(ShieldExe)) return null;
        try
        {
            return Process.Start(new ProcessStartInfo(ShieldExe, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = InstallDir,
            });
        }
        catch (Exception e)
        {
            MessageBox.Show($"Couldn't run Shield: {e.Message}", "Coriqo Shield",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return null;
        }
    }

    /// Start byoai-shield.exe only when nothing answers (state Stopped).
    private async void StartShield()
    {
        if (_client.State.Kind != ShieldStateKind.Stopped) return;
        if (RunShield("") == null) return;
        _client.SetStarting();
        await Task.Delay(3000);
        await _client.RefreshAsync();
    }

    private void Quit()
    {
        _tray.Visible = false;
        _window?.Dispose();
        _client.Dispose();
        ExitThread();
    }
}

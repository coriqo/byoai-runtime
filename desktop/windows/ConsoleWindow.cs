using System.Diagnostics;
using System.Net;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace CoriqoShield;

/// A window on Shield's own pages. Links off 127.0.0.1:<port> open in the
/// default browser; when Shield is not reachable a retry page is shown.
public sealed class ConsoleWindow : Form
{
    private readonly WebView2 _web = new() { Dock = DockStyle.Fill };
    private string _wanted = "shield";

    public ConsoleWindow(Icon icon)
    {
        Text = "Coriqo Shield";
        Icon = icon;
        Width = 1100; Height = 760;
        StartPosition = FormStartPosition.CenterScreen;
        Controls.Add(_web);
        _ = InitAsync();
    }

    private async Task InitAsync()
    {
        var data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Coriqo Shield", "WebView2");
        var env = await CoreWebView2Environment.CreateAsync(null, data);
        await _web.EnsureCoreWebView2Async(env);
        var core = _web.CoreWebView2;
        core.Settings.AreDevToolsEnabled = false;
        core.NavigationStarting += (_, e) =>
        {
            if (e.Uri.StartsWith("data:") || e.Uri == "about:blank") return;
            if (IsShield(e.Uri))
            {
                // Only Shield itself may serve this window: not a program that took its port.
                var owner = ShieldOwner.Check(ShieldClient.Port);
                if (owner == ShieldOwner.Owner.Shield) return;
                e.Cancel = true;
                if (owner == ShieldOwner.Owner.Nobody) ShowRetry(); else ShowNotShield();
                return;
            }
            e.Cancel = true;
            OpenExternal(e.Uri);
        };
        core.NewWindowRequested += (_, e) =>
        {
            e.Handled = true;
            if (IsShield(e.Uri)) core.Navigate(e.Uri); else OpenExternal(e.Uri);
        };
        core.NavigationCompleted += (_, e) =>
        {
            if (!e.IsSuccess && e.WebErrorStatus != CoreWebView2WebErrorStatus.OperationCanceled)
                ShowRetry();
        };
        core.WebMessageReceived += (_, e) =>
        {
            if (e.TryGetWebMessageAsString() == "retry") Go(_wanted);
        };
        Go(_wanted);
    }

    /// Show a Shield page, e.g. "shield" or "shield?tab=settings".
    public void Go(string path)
    {
        _wanted = path;
        _web.CoreWebView2?.Navigate(new Uri(ShieldClient.Base, path).ToString());
    }

    private static bool IsShield(string uri) =>
        Uri.TryCreate(uri, UriKind.Absolute, out var u)
        && u.Scheme == "http" && u.Host == "127.0.0.1" && u.Port == ShieldClient.Port;

    public static void OpenExternal(string uri)
    {
        if (!Uri.TryCreate(uri, UriKind.Absolute, out var u) || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "mailto"))
            return;
        try { Process.Start(new ProcessStartInfo(u.ToString()) { UseShellExecute = true }); } catch { }
    }

    private void ShowRetry() => ShowMessage("Shield isn't answering",
        $"Nothing answered on {ShieldClient.Base}. Start Shield from the tray menu, then try again.");

    private void ShowNotShield() => ShowMessage("Another program is using Shield's address",
        $"Something other than Coriqo Shield is listening on {ShieldClient.Base}, so this window won't show it. " +
        "Quit that program or restart this PC, then try again.");

    private void ShowMessage(string title, string text)
    {
        var html = $$$"""
            <!doctype html><html><head><meta charset="utf-8"><style>
            body{font-family:Segoe UI,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;background:#f6f7f9;color:#1d2433}
            @media (prefers-color-scheme:dark){body{background:#16181d;color:#e6e8ee}}
            div{text-align:center;max-width:420px}button{font:inherit;padding:8px 18px;border-radius:8px;border:0;background:#2f6bff;color:#fff;cursor:pointer}
            </style></head><body><div><h2>{{{WebUtility.HtmlEncode(title)}}}</h2>
            <p>{{{WebUtility.HtmlEncode(text)}}}</p>
            <button onclick="chrome.webview.postMessage('retry')">Try again</button></div></body></html>
            """;
        _web.CoreWebView2?.NavigateToString(html);
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        // Closing hides the window; the tray app keeps running.
        if (e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); return; }
        base.OnFormClosing(e);
    }
}

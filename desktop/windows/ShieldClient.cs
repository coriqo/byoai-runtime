using System.Globalization;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CoriqoShield;

// Reads the local Shield (byoai-shield) API. GET only: the app never changes
// settings itself; that happens in the Shield window, which Shield guards.

public sealed record FeedSummary(
    [property: JsonPropertyName("checked")] int Checked,
    [property: JsonPropertyName("flagged")] int Flagged,
    [property: JsonPropertyName("high_risk")] int HighRisk);

public sealed record FeedItem(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("surface")] string? Surface,
    [property: JsonPropertyName("verb")] string? Verb,
    [property: JsonPropertyName("ts")] string? Ts,
    [property: JsonPropertyName("verdict")] string? Verdict,
    [property: JsonPropertyName("tier")] string? Tier);

public sealed record Feed(
    [property: JsonPropertyName("summary")] FeedSummary Summary,
    [property: JsonPropertyName("items")] List<FeedItem> Items);

public sealed record Verify([property: JsonPropertyName("tamper_evident")] bool? TamperEvident);

public sealed record CoriqoStatus(
    [property: JsonPropertyName("connected")] bool? Connected,
    // The organisation requires this PC to be connected. Missing from an older Shield: null.
    [property: JsonPropertyName("account_required")] bool? AccountRequired,
    // IT's own enrolment may still connect this PC with nobody signing in.
    [property: JsonPropertyName("enrol_token_waiting")] bool? EnrolTokenWaiting,
    [property: JsonPropertyName("tenant")] string? Tenant,
    [property: JsonPropertyName("last_error")] string? LastError,
    [property: JsonPropertyName("needs_attention")] bool? NeedsAttention)
{
    [JsonIgnore]
    public bool MustConnect => AccountRequired == true && Connected == false;
}

public enum ShieldStateKind { Starting, Protecting, Attention, AccountRequired, Stopped }

public sealed record ShieldState(ShieldStateKind Kind, string? Message = null)
{
    public static readonly ShieldState Starting = new(ShieldStateKind.Starting);
    public static readonly ShieldState Protecting = new(ShieldStateKind.Protecting);
    public static readonly ShieldState Stopped = new(ShieldStateKind.Stopped);
    public static ShieldState Attention(string m) => new(ShieldStateKind.Attention, m);
}

public sealed class ShieldClient : IDisposable
{
    public static readonly int Port = ReadPort();
    public static readonly Uri Base = new($"http://127.0.0.1:{Port}/");

    public ShieldState State { get; private set; } = ShieldState.Starting;
    public Feed? Feed { get; private set; }
    public CoriqoStatus? Coriqo { get; private set; }
    public DateTime? Updated { get; private set; }

    /// Raised on the UI thread (the timer is a WinForms timer) after each refresh.
    public event Action? Changed;

    private readonly HttpClient _http = new(new SocketsHttpHandler { UseProxy = false })
    {
        BaseAddress = Base,
        Timeout = TimeSpan.FromSeconds(3),
    };
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 10_000 };
    private bool _busy;

    public ShieldClient()
    {
        _timer.Tick += async (_, _) => await RefreshAsync();
        _timer.Start();
    }

    private static int ReadPort()
    {
        var s = Environment.GetEnvironmentVariable("BYOAI_SHIELD_PORT");
        return int.TryParse(s, out var p) && p is >= 1 and <= 65535 ? p : 17831;
    }

    public void SetStarting()
    {
        State = ShieldState.Starting;
        Changed?.Invoke();
    }

    public async Task RefreshAsync()
    {
        if (_busy) return;
        _busy = true;
        try
        {
            if (ShieldOwner.Check(Port) == ShieldOwner.Owner.Other)
            {
                // Never read figures from a program that took Shield's port.
                Feed = null; Coriqo = null;
                State = ShieldState.Attention("Another program is using Shield's address, so Shield can't start. Quit it or restart this PC.");
                return;
            }
            var today = DateTime.Now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            var fReq = Get<Feed>($"api/feed?limit=5&summary_since={today}");
            var vReq = Get<Verify>("api/verify");
            var cReq = Get<CoriqoStatus>("api/coriqo");
            try
            {
                var f = await fReq;
                var v = await TryGet(vReq);
                var c = await TryGet(cReq);
                Feed = f; Coriqo = c; Updated = DateTime.Now;
                if (v?.TamperEvident == false)
                    State = ShieldState.Attention("The record on this PC was changed outside Shield. Open Shield to see what changed.");
                else if (c?.MustConnect == true)
                    State = new(ShieldStateKind.AccountRequired,
                        "Your organisation requires it. Choose Connect to Coriqo and sign in.");
                else if (c?.NeedsAttention == true)
                    State = ShieldState.Attention(c.LastError ?? "Coriqo needs attention.");
                else
                    State = ShieldState.Protecting;
            }
            catch (Exception e)
            {
                await TryGet(vReq); await TryGet(cReq);
                Feed = null; Coriqo = null;
                // Only "nothing is listening" means stopped. A slow or erroring
                // Shield is still running and must not be offered a restart.
                State = IsRefused(e)
                    ? ShieldState.Stopped
                    : ShieldState.Attention("Shield is running but slow to answer. This usually clears on its own.");
            }
        }
        finally
        {
            _busy = false;
            Changed?.Invoke();
        }
    }

    private static bool IsRefused(Exception e)
    {
        for (var x = e; x != null; x = x.InnerException)
            if (x is SocketException se &&
                se.SocketErrorCode is SocketError.ConnectionRefused or SocketError.HostNotFound)
                return true;
        return false;
    }

    private static async Task<T?> TryGet<T>(Task<T> t) where T : class
    {
        try { return await t; } catch { return null; }
    }

    private async Task<T> Get<T>(string path)
    {
        using var resp = await _http.GetAsync(path);
        if (resp.StatusCode != System.Net.HttpStatusCode.OK)
            throw new HttpRequestException($"HTTP {(int)resp.StatusCode}");
        await using var s = await resp.Content.ReadAsStreamAsync();
        return await JsonSerializer.DeserializeAsync<T>(s) ?? throw new JsonException("empty");
    }

    public void Dispose()
    {
        _timer.Dispose();
        _http.Dispose();
    }
}

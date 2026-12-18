using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Nathan;

// Nathan - a read-only health dashboard for this PC, in its own window.
// The window shows a page served from inside this program on 127.0.0.1 only,
// and nothing here changes anything on the PC.
public static class Program
{
    public static string DataDir { get; private set; } = "";

    [STAThread]
    public static void Main(string[] args)
    {
        // --headless runs without a window (used by the automated build test).
        var headless = args.Contains("--headless") || args.Contains("--no-browser");

        DataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Nathan");
        Directory.CreateDirectory(DataDir);

        using var single = new Mutex(true, "Nathan.SingleInstance", out var first);
        if (!first)
        {
            if (!headless) MessageBox.Show("Nathan is already running. Look for it on the taskbar.", "Nathan");
            return;
        }

        // --fix <name> [value] runs one fix without a window and exits (used by the automated build test).
        var fixAt = Array.IndexOf(args, "--fix");
        if (fixAt >= 0 && fixAt + 1 < args.Length)
        {
            var action = args[fixAt + 1];
            var arg = fixAt + 2 < args.Length ? args[fixAt + 2] : null;
            var testLive = new LiveSampler();
            var testScanner = new Scanner(testLive, DataDir);
            testScanner.ScanNow();
            var testFixes = new Fixes(testScanner, DataDir);
            var described = testFixes.Describe(action, arg);
            if (described == null)
            {
                Log($"fix refused: {action} {arg}");
                Environment.Exit(2);
            }
            var job = testFixes.RunNow(action, arg, described.Value.title);
            Log("fix output: " + job.Output.Replace("\n", " | "));
            Environment.Exit(job.Status == "done" ? 0 : 1);
        }

        var port = FindPort(47800);
        var url = $"http://127.0.0.1:{port}/";

        var builder = WebApplication.CreateSlimBuilder(args);
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port));
        var app = builder.Build();

        var live = new LiveSampler();
        live.Start();
        var scanner = new Scanner(live, DataDir);
        scanner.Trigger();
        var fixes = new Fixes(scanner, DataDir);
        // Re-scan every 6 hours while the app stays open.
        using var rescan = new System.Threading.Timer(_ => scanner.Trigger(), null, TimeSpan.FromHours(6), TimeSpan.FromHours(6));

        // Only answer requests addressed to this machine by its local name, and only accept
        // changes that carry our own header. This stops websites open in a browser on this PC
        // from talking to Nathan behind your back.
        app.Use(async (ctx, next) =>
        {
            var host = ctx.Request.Host.Host;
            if (host != "127.0.0.1" && host != "localhost")
            {
                ctx.Response.StatusCode = 403;
                return;
            }
            if (!HttpMethods.IsGet(ctx.Request.Method) && ctx.Request.Headers["X-Nathan"] != "1")
            {
                ctx.Response.StatusCode = 403;
                return;
            }
            ctx.Response.Headers["Cache-Control"] = "no-store";
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            await next();
        });

        var html = ReadResource("index.html");
        var logo = ReadResource("logo.svg");
        app.MapGet("/logo.svg", () => Results.Content(logo, "image/svg+xml"));
        app.MapGet("/", () => Results.Content(html, "text/html; charset=utf-8"));
        app.MapGet("/api/live", () => Results.Json(live.Snapshot));
        app.MapGet("/api/scan", () => Results.Json(scanner.State));
        app.MapGet("/api/jobs", () => Results.Json(fixes.State));
        // Fixes are deliberately not reachable here: they can only be asked for from Nathan's own window.
        app.MapPost("/api/scan", () => { scanner.Trigger(); return Results.Json(new { ok = true }); });
        app.MapPost("/api/dismiss", (DismissRequest r) => { scanner.Dismiss(r.Id, r.Restore); return Results.Json(new { ok = true }); });

        Log($"started on {url}" + (headless ? " (headless)" : ""));

        if (headless)
        {
            app.Run();
            return;
        }

        app.StartAsync().GetAwaiter().GetResult();
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.Run(new MainWindow(url, fixes));
        try { app.StopAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult(); } catch { }
    }

    public static void Log(string message)
    {
        try { File.AppendAllText(Path.Combine(DataDir, "nathan.log"), $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {message}{Environment.NewLine}"); }
        catch { }
    }

    static int FindPort(int start)
    {
        for (var p = start; p < start + 20; p++)
        {
            try
            {
                var l = new TcpListener(IPAddress.Loopback, p);
                l.Start();
                l.Stop();
                return p;
            }
            catch (SocketException) { }
        }
        return start;
    }

    static string ReadResource(string name)
    {
        using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name)
            ?? throw new InvalidOperationException("Missing resource " + name);
        using var r = new StreamReader(s);
        return r.ReadToEnd();
    }
}

public record DismissRequest(string Id, bool Restore);

/// <summary>Nathan's own window. The dashboard is drawn by the WebView2 component that ships with Windows.</summary>
public sealed class MainWindow : Form
{
    readonly string _url;
    readonly Fixes _fixes;
    readonly WebView2 _view = new() { Dock = DockStyle.Fill, DefaultBackgroundColor = Color.FromArgb(0x14, 0x16, 0x1a) };

    public MainWindow(string url, Fixes fixes)
    {
        _url = url;
        _fixes = fixes;
        Text = "Nathan";
        BackColor = Color.FromArgb(0x14, 0x16, 0x1a);
        StartPosition = FormStartPosition.CenterScreen;
        var area = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1600, 1000);
        Size = new Size(Math.Min(1500, area.Width - 80), Math.Min(1000, area.Height - 60));
        MinimumSize = new Size(700, 500);
        try { Icon = Icon.ExtractAssociatedIcon(Environment.ProcessPath!); } catch { }
        Controls.Add(_view);
        Load += async (_, _) => await StartView();
    }

    /// <summary>The dashboard asked for a fix. Check it, confirm it with the person, then run it.</summary>
    void OnPageRequest(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return;
            var action = root.TryGetProperty("action", out var a) && a.ValueKind == JsonValueKind.String ? a.GetString()! : "";
            var arg = root.TryGetProperty("arg", out var g) && g.ValueKind == JsonValueKind.String ? g.GetString() : null;

            if (action == "open") { _fixes.Open(arg); return; }

            var described = _fixes.Describe(action, arg);
            if (described == null) return;
            var (title, confirm) = described.Value;
            if (_fixes.IsRunning(action, arg))
            {
                MessageBox.Show(this, "That is already running. Its progress is shown at the top of the window.", "Nathan", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var answer = MessageBox.Show(this, confirm, title, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
            if (answer == DialogResult.Yes) _fixes.Start(action, arg, title);
        }
        catch (Exception ex)
        {
            Program.Log("page request failed: " + ex.Message);
        }
    }

    async Task StartView()
    {
        try
        {
            var env = await CoreWebView2Environment.CreateAsync(null, Path.Combine(Program.DataDir, "WebView2"));
            await _view.EnsureCoreWebView2Async(env);
            var s = _view.CoreWebView2.Settings;
            s.AreDefaultContextMenusEnabled = false;
            s.AreDevToolsEnabled = false;
            s.IsStatusBarEnabled = false;
            s.IsZoomControlEnabled = true;
            // Nathan only ever shows its own page; anything else opens in the normal browser.
            _view.CoreWebView2.NewWindowRequested += (_, e) => e.Handled = true;
            _view.CoreWebView2.NavigationStarting += (_, e) =>
            {
                if (!e.Uri.StartsWith(_url, StringComparison.OrdinalIgnoreCase)) e.Cancel = true;
            };
            _view.CoreWebView2.WebMessageReceived += (_, e) => OnPageRequest(e.WebMessageAsJson);
            _view.CoreWebView2.Navigate(_url);
            Program.Log("window ready");
        }
        catch (Exception ex)
        {
            // WebView2 is part of Windows 10/11; if it is missing or broken, fall back to the browser.
            Program.Log("window failed: " + ex.Message);
            Controls.Remove(_view);
            Controls.Add(new Label
            {
                Dock = DockStyle.Fill,
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 11),
                TextAlign = ContentAlignment.MiddleCenter,
                Text = "Nathan could not open its own window on this PC, so the dashboard has opened in your browser instead.\n\n" +
                       "Keep this window open while you use it. Close it to stop Nathan.\n\n" + _url,
            });
            try { Process.Start(new ProcessStartInfo("explorer.exe", _url) { UseShellExecute = false }); } catch { }
        }
    }
}

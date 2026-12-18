using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using Nathan;

// Nathan - a read-only health dashboard for this PC.
// It serves a web page on this machine only (127.0.0.1) and never changes anything on the PC.

var noBrowser = args.Contains("--no-browser");
var port = FindPort(47800);

var builder = WebApplication.CreateSlimBuilder(args);
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port));
var app = builder.Build();

var dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Nathan");
Directory.CreateDirectory(dataDir);

var live = new LiveSampler();
live.Start();
var scanner = new Scanner(live, dataDir);
scanner.Trigger();
// Re-scan every 6 hours while the app stays open.
var rescan = new System.Threading.Timer(_ => scanner.Trigger(), null, TimeSpan.FromHours(6), TimeSpan.FromHours(6));

// Only answer requests addressed to this machine by its local name, and only accept
// changes that carry our own header. This stops other websites open in the browser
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
app.MapGet("/", () => Results.Content(html, "text/html; charset=utf-8"));
app.MapGet("/api/live", () => Results.Json(live.Snapshot));
app.MapGet("/api/scan", () => Results.Json(scanner.State));
app.MapPost("/api/scan", () => { scanner.Trigger(); return Results.Json(new { ok = true }); });
app.MapPost("/api/dismiss", (DismissRequest r) => { scanner.Dismiss(r.Id, r.Restore); return Results.Json(new { ok = true }); });

var url = $"http://127.0.0.1:{port}/";
Console.Title = "Nathan";
Console.WriteLine();
Console.WriteLine("  Nathan is running.");
Console.WriteLine($"  Dashboard: {url}");
Console.WriteLine();
Console.WriteLine("  Keep this window open while you use the dashboard.");
Console.WriteLine("  Close this window to stop Nathan.");
Console.WriteLine();

if (!noBrowser)
{
    app.Lifetime.ApplicationStarted.Register(() =>
    {
        // Started through Explorer so the browser opens normally rather than as administrator.
        try { Process.Start(new ProcessStartInfo("explorer.exe", url) { UseShellExecute = false }); }
        catch { /* the address is printed above */ }
    });
}

app.Run();
GC.KeepAlive(rescan);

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

public record DismissRequest(string Id, bool Restore);

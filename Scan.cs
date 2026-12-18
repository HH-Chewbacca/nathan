using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;

namespace Nathan;

public record VolumeInfo(string Letter, string Label, string Format, long TotalBytes, long FreeBytes);
public record DiskInfo(string Name, string Type, string Health, long SizeBytes, int? TempC, int? WearPercent, long? PowerOnHours, long? ReadErrors);
public record FirewallProfile(string Name, bool Enabled);
public record SecurityInfo(bool? RealTime, string? Antivirus, List<FirewallProfile> Firewall, bool? SecureBoot,
    int? DefinitionAgeDays, int? QuickScanAgeDays, int? FullScanAgeDays, bool? Uac, bool RestartPending);
public record CrashEvent(DateTime Time, string Kind, string What, string Detail);
public record StabilityInfo(int BlueScreens, int UnexpectedRestarts, int ProgramCrashes, int Freezes, int GraphicsResets, List<CrashEvent> Events);
public record StartupItem(string Key, string Name, string Command, string Source, bool Enabled);
public record UpdateItem(string Name, string Id, string Current, string Available);
public record UpdatesInfo(bool Checked, List<UpdateItem> Items, string? Note);
public record CleanupItem(string Name, string Path, long Bytes);
public record PcInfo(string Name, string Maker, string Model, string Windows, string WindowsVersion, DateTime? WindowsInstalled,
    string Processor, int Cores, long MemoryBytes, string Graphics, string Board, string BiosVersion, DateTime? BiosDate);
public record Problem(string Id, string Severity, string Title, string Area, string Evidence, string Fix, string Page,
    string? FixAction = null, string? FixArg = null, string? FixLabel = null);
public record FolderBackup(string Name, string Path, string Protection);
public record BackupInfo(List<FolderBackup> Folders, List<string> Software, DateTime? LastRestorePoint, DateTime? FileHistoryLast);
public record AdapterInfo(string Name, string Type, long SpeedMbps, string Ip, string Gateway, string Dns);
public record NetworkInfo(List<AdapterInfo> Adapters, double? GatewayMs, double? InternetMs, double? DnsMs, bool Online);
public record ListeningPort(int Port, string Address, string Process);
public record ExposureInfo(List<ListeningPort> Ports, bool? RemoteDesktop, bool? Smb1, List<string> Shares, bool? GuestEnabled, List<string> NetworkProfiles);
public record DriverInfo(string Device, string Class, string Maker, string Version, DateTime? Date);
public record DriversInfo(List<DriverInfo> Key, List<string> ProblemDevices);
public record WindowsUpdateInfo(bool Checked, List<string> Pending, string? Note);
public record Snapshot(DateTime Time, Dictionary<string, string> Problems, Dictionary<string, long> FreeBytes, int BlueScreens, int Crashes);

public record ScanResult(DateTime Time, double Seconds, List<VolumeInfo> Volumes, List<DiskInfo> Disks, SecurityInfo Security,
    StabilityInfo Stability, List<StartupItem> Startup, int AppsInstalled, UpdatesInfo Updates, List<CleanupItem> Cleanup,
    PcInfo Pc, BackupInfo Backups, NetworkInfo Network, ExposureInfo Exposure, DriversInfo Drivers, WindowsUpdateInfo WindowsUpdate,
    long RecycleBinBytes, List<Problem> Problems, List<string> Errors);

/// <summary>Looks the PC over and writes up what it finds. Read-only: it never changes anything.</summary>
public sealed class Scanner
{
    readonly LiveSampler _live;
    readonly string _dismissedFile;
    readonly HashSet<string> _dismissed = new();
    readonly string _historyFile;
    List<Snapshot> _history = new();
    int _busy;
    volatile ScanResult? _result;

    public Scanner(LiveSampler live, string dataDir)
    {
        _live = live;
        _dismissedFile = Path.Combine(dataDir, "dismissed.json");
        try
        {
            if (File.Exists(_dismissedFile))
                foreach (var id in JsonSerializer.Deserialize<string[]>(File.ReadAllText(_dismissedFile)) ?? [])
                    _dismissed.Add(id);
        }
        catch { /* start with nothing dismissed */ }
        _historyFile = Path.Combine(dataDir, "history.json");
        try
        {
            if (File.Exists(_historyFile))
                _history = JsonSerializer.Deserialize<List<Snapshot>>(File.ReadAllText(_historyFile)) ?? new();
        }
        catch { _history = new(); }
    }

    public ScanResult? Last => _result;
    public bool Scanning => _busy == 1;

    public object State
    {
        get
        {
            string[] dismissed;
            lock (_dismissed) dismissed = _dismissed.ToArray();
            Snapshot[] history;
            lock (_dismissed) history = _history.ToArray();
            return new { scanning = _busy == 1, result = _result, dismissed, history };
        }
    }

    public void Dismiss(string id, bool restore)
    {
        if (string.IsNullOrWhiteSpace(id) || id.Length > 200) return;
        lock (_dismissed)
        {
            if (restore) _dismissed.Remove(id); else _dismissed.Add(id);
            try { File.WriteAllText(_dismissedFile, JsonSerializer.Serialize(_dismissed.ToArray())); } catch { }
        }
    }

    public void Trigger()
    {
        if (Interlocked.Exchange(ref _busy, 1) == 1) return;
        Task.Run(() =>
        {
            try { _result = RunScan(); Remember(_result); }
            catch { /* keep the previous result */ }
            finally { Interlocked.Exchange(ref _busy, 0); }
        });
    }

    /// <summary>Runs a scan and waits for it. Used by the automated build test.</summary>
    public ScanResult ScanNow() { _result = RunScan(); return _result; }

    void Remember(ScanResult r)
    {
        var snap = new Snapshot(r.Time, r.Problems.ToDictionary(p => p.Id, p => p.Title),
            r.Volumes.ToDictionary(v => v.Letter, v => v.FreeBytes), r.Stability.BlueScreens,
            r.Stability.ProgramCrashes + r.Stability.Freezes);
        lock (_dismissed)
        {
            // Keep one snapshot per hour at most, and about two months of them.
            if (_history.Count > 0 && (snap.Time - _history[^1].Time).TotalMinutes < 60) _history[^1] = snap;
            else _history.Add(snap);
            if (_history.Count > 400) _history.RemoveRange(0, _history.Count - 400);
            try { File.WriteAllText(_historyFile, JsonSerializer.Serialize(_history)); } catch { }
        }
    }

    ScanResult RunScan()
    {
        var sw = Stopwatch.StartNew();
        var errors = new ConcurrentBag<string>();
        T Safe<T>(string what, Func<T> f, T fallback)
        {
            try { return f(); }
            catch (Exception ex) { errors.Add($"{what}: {ex.Message}"); return fallback; }
        }

        var tVolumes = Task.Run(() => Safe("Drives", Volumes, new List<VolumeInfo>()));
        var tDisks = Task.Run(() => Safe("Drive health", () => Disks(errors), new List<DiskInfo>()));
        var tSecurity = Task.Run(() => Security(errors));
        var tStability = Task.Run(() => Stability(errors));
        var tStartup = Task.Run(() => Safe("Startup", Startup, new List<StartupItem>()));
        var tApps = Task.Run(() => Safe("Installed apps", InstalledApps, new List<string>()));
        var tUpdates = Task.Run(() => Safe("Updates", Updates, new UpdatesInfo(false, new(), "Could not check for updates.")));
        var tCleanup = Task.Run(() => Safe("Cleanup", Cleanup, new List<CleanupItem>()));
        var tPc = Task.Run(() => Pc(errors));
        var tNetwork = Task.Run(() => Safe("Network", Network, new NetworkInfo(new(), null, null, null, true)));
        var tExposure = Task.Run(() => Exposure(errors));
        var tDrivers = Task.Run(() => Safe("Drivers", Drivers, new DriversInfo(new(), new())));
        var tWu = Task.Run(() => WindowsUpdate());
        var tBin = Task.Run(() => Safe("Recycle Bin", RecycleBinBytes, 0L));
        Task.WaitAll(tVolumes, tDisks, tSecurity, tStability, tStartup, tApps, tUpdates, tCleanup, tPc, tNetwork, tExposure, tDrivers, tWu, tBin);
        var backups = Safe("Backups", () => Backups(tApps.Result), new BackupInfo(new(), new(), null, null));

        var problems = BuildProblems(tVolumes.Result, tDisks.Result, tSecurity.Result, tStability.Result,
            tStartup.Result, tUpdates.Result, tCleanup.Result, tPc.Result, backups, tNetwork.Result, tExposure.Result,
            tDrivers.Result, tWu.Result);

        return new ScanResult(DateTime.UtcNow, Math.Round(sw.Elapsed.TotalSeconds, 1), tVolumes.Result, tDisks.Result,
            tSecurity.Result, tStability.Result, tStartup.Result, tApps.Result.Count, tUpdates.Result, tCleanup.Result,
            tPc.Result, backups, tNetwork.Result, tExposure.Result, tDrivers.Result, tWu.Result, tBin.Result,
            problems, errors.Distinct().ToList());
    }

    // ---------- helpers ----------

    static List<Dictionary<string, object?>> Wmi(string scope, string query)
    {
        var list = new List<Dictionary<string, object?>>();
        using var s = new ManagementObjectSearcher(new ManagementScope(scope), new ObjectQuery(query));
        foreach (ManagementObject o in s.Get())
        {
            var d = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (PropertyData p in o.Properties) d[p.Name] = p.Value;
            list.Add(d);
            o.Dispose();
        }
        return list;
    }

    static string Str(Dictionary<string, object?> d, string key) =>
        d.TryGetValue(key, out var v) && v != null ? (v.ToString() ?? "").Trim() : "";

    static long? Num(Dictionary<string, object?> d, string key)
    {
        if (!d.TryGetValue(key, out var v) || v == null) return null;
        try { return Convert.ToInt64(v); } catch { return null; }
    }

    static bool? Flag(Dictionary<string, object?> d, string key)
    {
        if (!d.TryGetValue(key, out var v) || v == null) return null;
        try { return Convert.ToBoolean(v); } catch { return null; }
    }

    static DateTime? WmiDate(string s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        try { return ManagementDateTimeConverter.ToDateTime(s).ToUniversalTime(); } catch { return null; }
    }

    // ---------- drives ----------

    static List<VolumeInfo> Volumes()
    {
        var list = new List<VolumeInfo>();
        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (d.DriveType != DriveType.Fixed || !d.IsReady) continue;
                list.Add(new VolumeInfo(d.Name.TrimEnd('\\'), d.VolumeLabel, d.DriveFormat, d.TotalSize, d.TotalFreeSpace));
            }
            catch { }
        }
        return list.OrderBy(v => v.Letter).ToList();
    }

    static List<DiskInfo> Disks(ConcurrentBag<string> errors)
    {
        const string scope = @"root\Microsoft\Windows\Storage";
        var disks = Wmi(scope, "SELECT DeviceId, FriendlyName, MediaType, HealthStatus, Size FROM MSFT_PhysicalDisk");
        var counters = new Dictionary<string, Dictionary<string, object?>>();
        try
        {
            foreach (var c in Wmi(scope, "SELECT DeviceId, Temperature, Wear, PowerOnHours, ReadErrorsUncorrected FROM MSFT_StorageReliabilityCounter"))
                counters[Str(c, "DeviceId")] = c;
        }
        catch (Exception ex) { errors.Add("Drive temperature and wear: " + ex.Message); }

        var list = new List<DiskInfo>();
        foreach (var d in disks)
        {
            counters.TryGetValue(Str(d, "DeviceId"), out var c);
            var type = Num(d, "MediaType") switch { 3 => "Hard disk", 4 => "SSD", 5 => "Storage-class memory", _ => "Unknown type" };
            var health = Num(d, "HealthStatus") switch { 0 => "Healthy", 1 => "Warning", 2 => "Unhealthy", _ => "Unknown" };
            var temp = c != null ? Num(c, "Temperature") : null;
            var wear = c != null ? Num(c, "Wear") : null;
            list.Add(new DiskInfo(Str(d, "FriendlyName"), type, health, Num(d, "Size") ?? 0,
                temp is > 0 and < 120 ? (int)temp : null,
                wear is >= 0 and <= 100 ? (int)wear : null,
                c != null ? Num(c, "PowerOnHours") : null,
                c != null ? Num(c, "ReadErrorsUncorrected") : null));
        }
        return list.OrderBy(d => d.Name).ToList();
    }

    // ---------- security ----------

    static SecurityInfo Security(ConcurrentBag<string> errors)
    {
        bool? realTime = null;
        int? defAge = null, quick = null, full = null;
        try
        {
            var mp = Wmi(@"root\Microsoft\Windows\Defender",
                "SELECT RealTimeProtectionEnabled, AntivirusSignatureAge, QuickScanAge, FullScanAge FROM MSFT_MpComputerStatus").FirstOrDefault();
            if (mp != null)
            {
                realTime = Flag(mp, "RealTimeProtectionEnabled");
                defAge = Age(Num(mp, "AntivirusSignatureAge"));
                quick = Age(Num(mp, "QuickScanAge"));
                full = Age(Num(mp, "FullScanAge"));
            }
        }
        catch (Exception ex) { errors.Add("Defender: " + ex.Message); }

        // Another antivirus that is switched on counts as real-time protection.
        string? av = null;
        try
        {
            foreach (var p in Wmi(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct"))
            {
                var name = Str(p, "displayName");
                var state = Num(p, "productState") ?? 0;
                var on = ((state >> 12) & 0xF) == 1;
                if (!on) continue;
                if (av == null || !name.Contains("Defender", StringComparison.OrdinalIgnoreCase)) av = name;
            }
            if (av != null && realTime != true && !av.Contains("Defender", StringComparison.OrdinalIgnoreCase)) realTime = true;
        }
        catch { /* not present on Windows Server */ }
        if (av == null && realTime == true) av = "Microsoft Defender";

        var firewall = new List<FirewallProfile>();
        try
        {
            foreach (var p in Wmi(@"root\StandardCimv2", "SELECT Name, Enabled FROM MSFT_NetFirewallProfile"))
                firewall.Add(new FirewallProfile(Str(p, "Name"), (Num(p, "Enabled") ?? 0) == 1));
        }
        catch (Exception ex) { errors.Add("Firewall: " + ex.Message); }

        bool? secureBoot = null;
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
            if (k?.GetValue("UEFISecureBootEnabled") is int v) secureBoot = v == 1;
        }
        catch { }

        bool? uac = null;
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
            if (k?.GetValue("EnableLUA") is int v) uac = v == 1;
        }
        catch { }

        var restart = false;
        try
        {
            using var a = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
            using var b = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
            restart = a != null || b != null;
        }
        catch { }

        return new SecurityInfo(realTime, av, firewall, secureBoot, defAge, quick, full, uac, restart);

        static int? Age(long? v) => v is null or >= 65535 ? null : (int)v;
    }

    // ---------- stability ----------

    static StabilityInfo Stability(ConcurrentBag<string> errors)
    {
        const long days30 = 30L * 24 * 60 * 60 * 1000;
        var events = new List<CrashEvent>();

        List<EventRecord> Query(string log, string provider, int id)
        {
            var found = new List<EventRecord>();
            try
            {
                var xpath = $"*[System[Provider[@Name='{provider}'] and (EventID={id}) and TimeCreated[timediff(@SystemTime) <= {days30}]]]";
                using var reader = new EventLogReader(new EventLogQuery(log, PathType.LogName, xpath) { ReverseDirection = true });
                for (var e = reader.ReadEvent(); e != null && found.Count < 300; e = reader.ReadEvent()) found.Add(e);
            }
            catch (Exception ex) { errors.Add($"Event log ({provider}): {ex.Message}"); }
            return found;
        }

        static string Prop(EventRecord e, int i)
        {
            try { return i < e.Properties.Count ? (e.Properties[i].Value?.ToString() ?? "").Trim() : ""; }
            catch { return ""; }
        }

        static DateTime When(EventRecord e) => (e.TimeCreated ?? DateTime.Now).ToUniversalTime();

        int Collect(string log, string provider, int id, string kind, Func<EventRecord, (string what, string detail)> describe)
        {
            var found = Query(log, provider, id);
            foreach (var e in found)
            {
                try
                {
                    var (what, detail) = describe(e);
                    events.Add(new CrashEvent(When(e), kind, what, detail));
                }
                catch { }
                finally { e.Dispose(); }
            }
            return found.Count;
        }

        var blue = Collect("System", "Microsoft-Windows-WER-SystemErrorReporting", 1001, "Blue screen",
            e => ("Windows stopped with a blue screen", "Stop code " + Prop(e, 0)));
        var restarts = Collect("System", "Microsoft-Windows-Kernel-Power", 41, "Unexpected restart",
            e => ("The PC restarted without shutting down cleanly", "Power cut, hard reset, freeze or blue screen"));
        var crashes = Collect("Application", "Application Error", 1000, "Program crash",
            e => (Prop(e, 0), "Faulting module " + Prop(e, 3)));
        var freezes = Collect("Application", "Application Hang", 1002, "Freeze",
            e => (Prop(e, 0), "Stopped responding and was closed"));
        var gpu = Collect("System", "Display", 4101, "Graphics driver reset",
            e => ("The graphics driver stopped responding and recovered", Prop(e, 0)));

        return new StabilityInfo(blue, restarts, crashes, freezes, gpu,
            events.OrderByDescending(e => e.Time).Take(400).ToList());
    }

    // ---------- startup ----------

    static List<StartupItem> Startup()
    {
        var list = new List<StartupItem>();

        HashSet<string> Disabled(RegistryKey hive, string sub)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using var k = hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\" + sub);
                if (k == null) return set;
                foreach (var name in k.GetValueNames())
                    if (k.GetValue(name) is byte[] b && b.Length > 0 && (b[0] & 1) == 1) set.Add(name);
            }
            catch { }
            return set;
        }

        static string HiveName(RegistryKey hive) => hive == Registry.CurrentUser ? "HKCU" : "HKLM";

        void RunKey(RegistryKey hive, string path, string approved, string source)
        {
            try
            {
                using var k = hive.OpenSubKey(path);
                if (k == null) return;
                var off = Disabled(hive, approved);
                foreach (var name in k.GetValueNames())
                {
                    if (string.IsNullOrEmpty(name)) continue;
                    list.Add(new StartupItem($"{HiveName(hive)}|{approved}|{name}", name, k.GetValue(name)?.ToString() ?? "", source, !off.Contains(name)));
                }
            }
            catch { }
        }

        void Folder(Environment.SpecialFolder folder, RegistryKey hive, string source)
        {
            try
            {
                var dir = Environment.GetFolderPath(folder);
                if (!Directory.Exists(dir)) return;
                var off = Disabled(hive, "StartupFolder");
                foreach (var f in Directory.GetFiles(dir))
                {
                    var file = Path.GetFileName(f);
                    if (file.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    list.Add(new StartupItem($"{HiveName(hive)}|StartupFolder|{file}", Path.GetFileNameWithoutExtension(f), f, source, !off.Contains(file)));
                }
            }
            catch { }
        }

        const string run = @"Software\Microsoft\Windows\CurrentVersion\Run";
        RunKey(Registry.CurrentUser, run, "Run", "Your account");
        RunKey(Registry.LocalMachine, run, "Run", "All users");
        RunKey(Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run32", "All users");
        Folder(Environment.SpecialFolder.Startup, Registry.CurrentUser, "Your Startup folder");
        Folder(Environment.SpecialFolder.CommonStartup, Registry.LocalMachine, "Shared Startup folder");
        return list.OrderByDescending(i => i.Enabled).ThenBy(i => i.Name).ToList();
    }

    static List<string> InstalledApps()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Read(RegistryKey hive, string path)
        {
            try
            {
                using var k = hive.OpenSubKey(path);
                if (k == null) return;
                foreach (var sub in k.GetSubKeyNames())
                {
                    using var a = k.OpenSubKey(sub);
                    if (a == null) continue;
                    var name = a.GetValue("DisplayName") as string;
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    if (a.GetValue("SystemComponent") is int sc && sc == 1) continue;
                    if (a.GetValue("ParentKeyName") != null) continue;
                    names.Add(name.Trim());
                }
            }
            catch { }
        }
        const string u = @"Software\Microsoft\Windows\CurrentVersion\Uninstall";
        Read(Registry.LocalMachine, u);
        Read(Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall");
        Read(Registry.CurrentUser, u);
        return names.OrderBy(n => n).ToList();
    }

    // ---------- updates ----------

    static UpdatesInfo Updates()
    {
        var output = Run.Capture("winget", "upgrade --source winget --disable-interactivity", 90_000);
        if (output == null)
            return new UpdatesInfo(false, new(), "Could not ask winget for updates. It may not be installed on this PC.");
        return new UpdatesInfo(true, ParseWinget(output), null);
    }

    /// <summary>Reads the table printed by "winget upgrade".</summary>
    public static List<UpdateItem> ParseWinget(string output)
    {
        var items = new List<UpdateItem>();
        // winget redraws a progress spinner with carriage returns; keep only the final text of each line.
        var lines = output.Replace("\r\n", "\n").Split('\n')
            .Select(l => l.Contains('\r') ? l[(l.LastIndexOf('\r') + 1)..] : l).ToList();
        var header = lines.FindIndex(l => l.TrimStart().StartsWith("Name") && l.Contains("Id") && l.Contains("Version") && l.Contains("Available"));
        if (header < 0) return items;
        var h = lines[header];
        int cId = h.IndexOf("Id", StringComparison.Ordinal), cVer = h.IndexOf("Version", StringComparison.Ordinal),
            cAvail = h.IndexOf("Available", StringComparison.Ordinal), cSrc = h.IndexOf("Source", StringComparison.Ordinal);
        for (var i = header + 1; i < lines.Count; i++)
        {
            var l = lines[i];
            if (l.StartsWith("---")) continue;
            if (string.IsNullOrWhiteSpace(l) || l.Length < cAvail) break; // table ends at the first blank or summary line
            string Cut(int from, int to) => from >= l.Length ? "" : l[from..Math.Min(l.Length, to < 0 ? l.Length : to)].Trim();
            var item = new UpdateItem(Cut(0, cId), Cut(cId, cVer), Cut(cVer, cAvail), Cut(cAvail, cSrc));
            if (item.Name.Length > 0 && item.Available.Length > 0) items.Add(item);
        }
        return items;
    }

    // ---------- cleanup ----------

    public static (string name, string path)[] CleanupPlaces()
    {
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var places = new (string name, string path)[]
        {
            ("Your temporary files", Path.GetTempPath()),
            ("Windows temporary files", Path.Combine(win, "Temp")),
            ("Windows Update downloads", Path.Combine(win, "SoftwareDistribution", "Download")),
            ("Program crash dumps", Path.Combine(local, "CrashDumps")),
            ("Windows error reports", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows", "WER")),
        };
        return places;
    }

    static List<CleanupItem> Cleanup()
    {
        var places = CleanupPlaces();
        var deadline = Stopwatch.StartNew();
        var list = new List<CleanupItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, path) in places)
        {
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            if (!seen.Add(full) || !Directory.Exists(full)) continue;
            list.Add(new CleanupItem(name, full, FolderSize(full, deadline)));
        }
        return list;
    }

    static long FolderSize(string path, Stopwatch deadline)
    {
        long total = 0;
        try
        {
            var options = new System.IO.EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = true,
                AttributesToSkip = FileAttributes.ReparsePoint,
            };
            foreach (var f in new DirectoryInfo(path).EnumerateFiles("*", options))
            {
                if (Fixes.IsProtectedTemp(f.FullName)) continue;
                try { total += f.Length; } catch { }
                if (deadline.Elapsed.TotalSeconds > 25) break;
            }
        }
        catch { }
        return total;
    }


    // ---------- backups ----------

    static readonly string[] BackupProducts =
    {
        "Backblaze", "Veeam", "Macrium", "Acronis", "Synology Drive", "Synology Active Backup", "CrashPlan", "IDrive", "Carbonite",
        "Duplicati", "Arq", "Cove Data Protection", "Backup Manager", "Datto", "EaseUS Todo", "AOMEI Backupper", "Hyper Backup",
        "SyncBack", "FreeFileSync", "Dropbox", "Google Drive", "pCloud", "Sync.com", "Nextcloud", "Resilio", "Syncthing", "UrBackup",
    };

    static BackupInfo Backups(List<string> installedApps)
    {
        var roots = new List<(string path, string name)>();
        foreach (var v in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
        {
            var p = Environment.GetEnvironmentVariable(v);
            if (!string.IsNullOrWhiteSpace(p)) roots.Add((Path.TrimEndingDirectorySeparator(p), "OneDrive"));
        }

        DateTime? fhLast = null;
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\FileHistory");
            if (k?.GetValue("ProtectedUpToTime") is long ft && ft > 0) fhLast = DateTime.FromFileTimeUtc(ft);
        }
        catch { }
        var fhRecent = fhLast.HasValue && (DateTime.UtcNow - fhLast.Value).TotalDays < 8;

        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var folders = new (string name, string path, bool library)[]
        {
            ("Desktop", Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), true),
            ("Documents", Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), true),
            ("Pictures", Environment.GetFolderPath(Environment.SpecialFolder.MyPictures), true),
            ("Videos", Environment.GetFolderPath(Environment.SpecialFolder.MyVideos), true),
            ("Music", Environment.GetFolderPath(Environment.SpecialFolder.MyMusic), true),
            ("Downloads", Path.Combine(profile, "Downloads"), false),
        };
        var list = new List<FolderBackup>();
        foreach (var (name, path, library) in folders)
        {
            if (string.IsNullOrEmpty(path) || !Directory.Exists(path)) continue;
            var protection = "None";
            var root = roots.FirstOrDefault(r => path.StartsWith(r.path + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
            if (root.name != null) protection = "OneDrive";
            else if (path.Contains(@"\Dropbox\", StringComparison.OrdinalIgnoreCase)) protection = "Dropbox";
            else if (path.Contains(@"\Google Drive\", StringComparison.OrdinalIgnoreCase) || path.Contains(@"\My Drive\", StringComparison.OrdinalIgnoreCase)) protection = "Google Drive";
            else if (library && fhRecent) protection = "File History";
            else
            {
                // An empty folder has nothing to lose.
                try { if (!Directory.EnumerateFileSystemEntries(path).Any(e => !e.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase))) protection = "Empty"; }
                catch { }
            }
            list.Add(new FolderBackup(name, path, protection));
        }

        var software = installedApps
            .Where(a => BackupProducts.Any(b => a.Contains(b, StringComparison.OrdinalIgnoreCase)))
            .Distinct(StringComparer.OrdinalIgnoreCase).Take(10).ToList();

        DateTime? restore = null;
        try
        {
            foreach (var r in Wmi(@"root\default", "SELECT CreationTime FROM SystemRestore"))
            {
                var d = WmiDate(Str(r, "CreationTime"));
                if (d.HasValue && (restore == null || d > restore)) restore = d;
            }
        }
        catch { /* System Restore is not available on every edition */ }

        return new BackupInfo(list, software, restore, fhLast);
    }

    // ---------- network ----------

    static NetworkInfo Network()
    {
        var adapters = new List<AdapterInfo>();
        IPAddress? gateway = null;
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                var ip = ni.GetIPProperties();
                var v4 = ip.UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?.Address;
                var gw = ip.GatewayAddresses.FirstOrDefault(g => g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?.Address;
                if (v4 == null) continue;
                if (gw != null && gateway == null) gateway = gw;
                var type = ni.NetworkInterfaceType switch
                {
                    NetworkInterfaceType.Wireless80211 => "Wi-Fi",
                    NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet => "Ethernet",
                    _ => ni.NetworkInterfaceType.ToString(),
                };
                var virtualAdapter = ni.Description.Contains("Virtual", StringComparison.OrdinalIgnoreCase) || ni.Description.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase)
                    || ni.Description.Contains("VPN", StringComparison.OrdinalIgnoreCase) || ni.Description.Contains("TAP", StringComparison.Ordinal);
                if (virtualAdapter && type == "Ethernet") type = "Virtual";
                adapters.Add(new AdapterInfo(ni.Name, type, ni.Speed > 0 ? ni.Speed / 1_000_000 : 0, v4.ToString(), gw?.ToString() ?? "",
                    string.Join(", ", ip.DnsAddresses.Where(d => d.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork).Select(d => d.ToString()))));
            }
            catch { }
        }

        static double? PingMs(IPAddress? target)
        {
            if (target == null) return null;
            var times = new List<long>();
            try
            {
                using var ping = new Ping();
                for (var i = 0; i < 3; i++)
                {
                    var r = ping.Send(target, 1500);
                    if (r.Status == IPStatus.Success) times.Add(r.RoundtripTime);
                }
            }
            catch { }
            return times.Count > 0 ? Math.Round(times.Average(), 1) : null;
        }

        var gatewayMs = PingMs(gateway);
        var internetMs = PingMs(IPAddress.Parse("1.1.1.1")) ?? PingMs(IPAddress.Parse("8.8.8.8"));
        double? dnsMs = null;
        try
        {
            var sw = Stopwatch.StartNew();
            var lookup = Dns.GetHostAddressesAsync("www.microsoft.com");
            if (lookup.Wait(4000) && lookup.Result.Length > 0) dnsMs = Math.Round(sw.Elapsed.TotalMilliseconds, 0);
        }
        catch { }
        return new NetworkInfo(adapters, gatewayMs, internetMs, dnsMs, internetMs.HasValue || dnsMs.HasValue);
    }

    // ---------- exposure ----------

    static ExposureInfo Exposure(ConcurrentBag<string> errors)
    {
        var ports = new List<ListeningPort>();
        try
        {
            var names = new Dictionary<long, string>();
            foreach (var c in Wmi(@"root\StandardCimv2", "SELECT LocalAddress, LocalPort, OwningProcess FROM MSFT_NetTCPConnection WHERE State = 2"))
            {
                var addr = Str(c, "LocalAddress");
                if (addr.StartsWith("127.") || addr == "::1") continue;
                var pid = Num(c, "OwningProcess") ?? 0;
                if (!names.TryGetValue(pid, out var name))
                {
                    try { using var p = Process.GetProcessById((int)pid); name = p.ProcessName; }
                    catch { name = pid == 4 ? "System" : "Unknown"; }
                    names[pid] = name;
                }
                var port = (int)(Num(c, "LocalPort") ?? 0);
                if (!ports.Any(x => x.Port == port && x.Process == name))
                    ports.Add(new ListeningPort(port, addr is "0.0.0.0" or "::" ? "All networks" : addr, name));
            }
        }
        catch (Exception ex) { errors.Add("Open ports: " + ex.Message); }

        bool? rdp = null;
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server");
            if (k?.GetValue("fDenyTSConnections") is int v) rdp = v == 0;
        }
        catch { }

        bool? smb1 = null;
        try
        {
            var c = Wmi(@"root\Microsoft\Windows\SMB", "SELECT EnableSMB1Protocol FROM MSFT_SmbServerConfiguration").FirstOrDefault();
            if (c != null) smb1 = Flag(c, "EnableSMB1Protocol");
        }
        catch { }

        var shares = new List<string>();
        try
        {
            foreach (var s in Wmi(@"root\cimv2", "SELECT Name, Path, Type FROM Win32_Share"))
            {
                var name = Str(s, "Name");
                if ((Num(s, "Type") ?? -1) != 0 || name.EndsWith('$')) continue;
                shares.Add($"{name} ({Str(s, "Path")})");
            }
        }
        catch (Exception ex) { errors.Add("Shared folders: " + ex.Message); }

        bool? guest = null;
        try
        {
            var g = Wmi(@"root\cimv2", "SELECT Disabled FROM Win32_UserAccount WHERE LocalAccount = True AND SID LIKE '%-501'").FirstOrDefault();
            if (g != null) guest = Flag(g, "Disabled") == false;
        }
        catch { }

        var profiles = new List<string>();
        try
        {
            foreach (var n in Wmi(@"root\StandardCimv2", "SELECT Name, NetworkCategory FROM MSFT_NetConnectionProfile"))
                profiles.Add($"{Str(n, "Name")}: {(Num(n, "NetworkCategory") switch { 0 => "Public", 1 => "Private", 2 => "Work domain", _ => "Unknown" })}");
        }
        catch { }

        return new ExposureInfo(ports.OrderBy(p => p.Port).ToList(), rdp, smb1, shares, guest, profiles);
    }

    // ---------- drivers ----------

    static DriversInfo Drivers()
    {
        var key = new List<DriverInfo>();
        var classes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["DISPLAY"] = "Graphics", ["NET"] = "Network", ["MEDIA"] = "Sound", ["SCSIADAPTER"] = "Storage", ["HDC"] = "Storage", ["BLUETOOTH"] = "Bluetooth",
        };
        foreach (var d in Wmi(@"root\cimv2", "SELECT DeviceName, DeviceClass, DriverProviderName, DriverVersion, DriverDate FROM Win32_PnPSignedDriver"))
        {
            var cls = Str(d, "DeviceClass");
            var maker = Str(d, "DriverProviderName");
            if (!classes.TryGetValue(cls, out var friendly)) continue;
            if (maker.Length == 0 || maker.Contains("Microsoft", StringComparison.OrdinalIgnoreCase)) continue;
            var device = Str(d, "DeviceName");
            if (key.Any(k => k.Device == device)) continue;
            key.Add(new DriverInfo(device, friendly, maker, Str(d, "DriverVersion"), WmiDate(Str(d, "DriverDate"))));
        }

        var broken = new List<string>();
        foreach (var d in Wmi(@"root\cimv2", "SELECT Name, ConfigManagerErrorCode FROM Win32_PnPEntity WHERE ConfigManagerErrorCode <> 0"))
        {
            var code = Num(d, "ConfigManagerErrorCode") ?? 0;
            if (code is 22 or 45) continue; // switched off on purpose, or simply unplugged
            var name = Str(d, "Name");
            broken.Add($"{(name.Length > 0 ? name : "Unknown device")} (code {code})");
        }
        return new DriversInfo(key.OrderBy(k => k.Class).ThenBy(k => k.Device).ToList(), broken);
    }

    // ---------- Windows Update ----------

    static WindowsUpdateInfo WindowsUpdate()
    {
        var task = Task.Run(() =>
        {
            var type = Type.GetTypeFromProgID("Microsoft.Update.Session") ?? throw new InvalidOperationException("Windows Update is not available");
            dynamic session = Activator.CreateInstance(type)!;
            dynamic searcher = session.CreateUpdateSearcher();
            dynamic result = searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'");
            var titles = new List<string>();
            int count = result.Updates.Count;
            for (var i = 0; i < count; i++) titles.Add((string)result.Updates[i].Title);
            return titles;
        });
        try
        {
            if (task.Wait(TimeSpan.FromSeconds(150))) return new WindowsUpdateInfo(true, task.Result, null);
            return new WindowsUpdateInfo(false, new(), "Windows Update took too long to answer. Try Scan now again later.");
        }
        catch (Exception ex)
        {
            return new WindowsUpdateInfo(false, new(), "Could not ask Windows Update: " + (ex.InnerException?.Message ?? ex.Message));
        }
    }

    // ---------- recycle bin ----------

    [StructLayout(LayoutKind.Sequential)]
    struct SHQUERYRBINFO { public int cbSize; public long i64Size; public long i64NumItems; }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    static extern int SHQueryRecycleBin(string? root, ref SHQUERYRBINFO info);

    static long RecycleBinBytes()
    {
        var info = new SHQUERYRBINFO { cbSize = Marshal.SizeOf<SHQUERYRBINFO>() };
        return SHQueryRecycleBin(null, ref info) == 0 ? info.i64Size : 0;
    }

    // ---------- this PC ----------

    PcInfo Pc(ConcurrentBag<string> errors)
    {
        string maker = "", model = "", windows = "", version = "", board = "", bios = "", graphics = "";
        long memory = 0;
        DateTime? installed = null, biosDate = null;
        try
        {
            var cs = Wmi(@"root\cimv2", "SELECT Manufacturer, Model, TotalPhysicalMemory FROM Win32_ComputerSystem").FirstOrDefault();
            if (cs != null) { maker = Str(cs, "Manufacturer"); model = Str(cs, "Model"); memory = Num(cs, "TotalPhysicalMemory") ?? 0; }
            var os = Wmi(@"root\cimv2", "SELECT Caption, Version, InstallDate FROM Win32_OperatingSystem").FirstOrDefault();
            if (os != null) { windows = Str(os, "Caption"); version = Str(os, "Version"); installed = WmiDate(Str(os, "InstallDate")); }
            var bb = Wmi(@"root\cimv2", "SELECT Manufacturer, Product FROM Win32_BaseBoard").FirstOrDefault();
            if (bb != null) board = (Str(bb, "Manufacturer") + " " + Str(bb, "Product")).Trim();
            var b = Wmi(@"root\cimv2", "SELECT SMBIOSBIOSVersion, ReleaseDate FROM Win32_BIOS").FirstOrDefault();
            if (b != null) { bios = Str(b, "SMBIOSBIOSVersion"); biosDate = WmiDate(Str(b, "ReleaseDate")); }
            graphics = string.Join(", ", Wmi(@"root\cimv2", "SELECT Name FROM Win32_VideoController").Select(g => Str(g, "Name")).Where(n => n.Length > 0));
        }
        catch (Exception ex) { errors.Add("PC details: " + ex.Message); }
        return new PcInfo(Environment.MachineName, maker, model, windows, version, installed, _live.CpuName,
            _live.LogicalCores, memory, graphics, board, bios, biosDate);
    }

    // ---------- problems ----------

    List<Problem> BuildProblems(List<VolumeInfo> volumes, List<DiskInfo> disks, SecurityInfo sec, StabilityInfo stab,
        List<StartupItem> startup, UpdatesInfo updates, List<CleanupItem> cleanup, PcInfo pc, BackupInfo backups,
        NetworkInfo net, ExposureInfo exp, DriversInfo drivers, WindowsUpdateInfo wu)
    {
        var p = new List<Problem>();
        void Add(string id, string severity, string title, string area, string evidence, string fix, string page,
            string? action = null, string? arg = null, string? label = null) =>
            p.Add(new Problem(id, severity, title, area, evidence, fix, page, action, arg, label));
        static string Gb(double bytes) => bytes >= 1099511627776 ? $"{bytes / 1099511627776:0.0} TB" : $"{bytes / 1073741824:0.0} GB";

        // Security
        if (sec.RealTime == false)
            Add("sec-realtime", "important", "Real-time virus protection is off", "Security",
                "Neither Microsoft Defender nor another antivirus reports that it is watching files as they are opened.",
                "Open Windows Security > Virus & threat protection > Manage settings and turn Real-time protection on.", "security",
                "open", "security", "Open Windows Security");
        foreach (var f in sec.Firewall.Where(f => !f.Enabled))
            Add("sec-firewall-" + f.Name.ToLowerInvariant(), "important", $"The firewall is off for {f.Name} networks", "Security",
                $"Windows Firewall reports the {f.Name} profile as disabled.",
                "Open Windows Security > Firewall & network protection and turn the firewall on for that network type. Leave it off only if another firewall product has replaced it.", "security",
                "firewall-on", f.Name, "Turn it on");
        if (sec.Uac == false)
            Add("sec-uac", "important", "User Account Control is off", "Security",
                "Programs can make changes to the whole PC without asking first.",
                "Search for \"Change User Account Control settings\" and move the slider back to the default level, then restart.", "security");
        if (sec.SecureBoot == false)
            Add("sec-secureboot", "worth", "Secure Boot is off", "Security",
                "The PC does not check that Windows starts from trusted, unmodified boot files.",
                "Secure Boot is turned on in the BIOS/UEFI setup screen, usually under Boot or Security. Check the drive uses GPT and the BIOS is in UEFI mode first, otherwise Windows may not start.", "security");
        if (sec.DefinitionAgeDays is > 7)
            Add("sec-definitions", "worth", $"Virus definitions are {sec.DefinitionAgeDays} days old", "Security",
                "Defender normally refreshes its definitions at least daily.",
                "Open Windows Security > Virus & threat protection > Protection updates and choose Check for updates.", "security",
                "defender-update", null, "Update now");
        if (sec.QuickScanAgeDays is > 14 && sec.FullScanAgeDays is null or > 14)
            Add("sec-scan", "minor", $"No virus scan for {sec.QuickScanAgeDays} days", "Security",
                "Defender has not completed a quick or full scan recently.",
                "Open Windows Security > Virus & threat protection and run a Quick scan.", "security",
                "defender-quick-scan", null, "Run a quick scan");
        if (sec.RestartPending)
            Add("sec-restart", "minor", "Windows is waiting for a restart to finish updates", "Updates",
                "An update has been installed but will not take effect until the PC restarts.",
                "Save your work and restart the PC.", "security");

        // Drives
        foreach (var d in disks.Where(d => d.Health is "Warning" or "Unhealthy"))
            Add("disk-health-" + d.Name, "important", $"Drive \"{d.Name}\" reports {d.Health.ToLowerInvariant()} health", "Drive health",
                "The drive's own self-monitoring says it is degrading.",
                "Back up anything on this drive that is not backed up elsewhere now, then plan to replace it.", "drives");
        foreach (var d in disks.Where(d => d.ReadErrors is > 0))
            Add("disk-errors-" + d.Name, "worth", $"Drive \"{d.Name}\" has had {d.ReadErrors} unrecoverable read errors", "Drive health",
                "Read errors that the drive could not correct are an early sign of failure.",
                "Make sure the contents are backed up and keep an eye on whether the count rises.", "drives");
        foreach (var d in disks.Where(d => d.TempC is >= 60))
            Add("disk-temp-" + d.Name, "worth", $"Drive \"{d.Name}\" is running hot at {d.TempC} °C", "Drive health",
                "Drives last longer below about 50 °C.",
                "Check case airflow and fans, and clear dust from intakes.", "drives");
        foreach (var d in disks.Where(d => d.WearPercent is >= 80))
            Add("disk-wear-" + d.Name, "worth", $"SSD \"{d.Name}\" has used {d.WearPercent}% of its rated life", "Drive health",
                "The drive reports its own wear level.",
                "Plan a replacement and keep backups current.", "drives");
        foreach (var v in volumes.Where(v => v.TotalBytes > 0))
        {
            var freePct = 100.0 * v.FreeBytes / v.TotalBytes;
            if (freePct < 5)
                Add("vol-full-" + v.Letter, v.Letter.StartsWith("C", StringComparison.OrdinalIgnoreCase) ? "important" : "worth",
                    $"Drive {v.Letter} is almost full", "Drives",
                    $"{Gb(v.FreeBytes)} free of {Gb(v.TotalBytes)} ({freePct:0}% free).",
                    "Move or delete large files you no longer need. Windows needs free space on C: to install updates.", "drives");
            else if (freePct < 10)
                Add("vol-low-" + v.Letter, "minor", $"Drive {v.Letter} is getting full", "Drives",
                    $"{Gb(v.FreeBytes)} free of {Gb(v.TotalBytes)} ({freePct:0}% free).",
                    "Worth clearing some space before it becomes a problem.", "drives");
        }

        // Stability
        if (stab.BlueScreens > 0)
            Add("stab-bluescreen", stab.BlueScreens >= 3 ? "important" : "worth",
                stab.BlueScreens == 1 ? "1 blue screen in the last 30 days" : $"{stab.BlueScreens} blue screens in the last 30 days", "Crashes",
                "Windows stopped completely and had to restart. The Crashes page lists each one with its stop code.",
                "A single one can be a fluke. Repeats usually point to a driver, memory or overheating: update graphics and chipset drivers, and run Windows Memory Diagnostic if the stop codes vary.", "crashes");
        var hardRestarts = Math.Max(0, stab.UnexpectedRestarts - stab.BlueScreens);
        if (hardRestarts > 0)
            Add("stab-restarts", "minor", hardRestarts == 1 ? "1 unexpected restart in the last 30 days" : $"{hardRestarts} unexpected restarts in the last 30 days", "Crashes",
                "The PC lost power or was reset without shutting down, apart from any blue screens.",
                "If these were not power cuts or you holding the power button, check the power supply and cables.", "crashes");
        if (stab.GraphicsResets >= 3)
            Add("stab-gpu", "worth", $"The graphics driver reset {stab.GraphicsResets} times in the last 30 days", "Crashes",
                "The screen will have gone black for a moment each time.",
                "Install the current graphics driver from the card maker's website.", "crashes");
        var repeat = stab.Events.Where(e => e.Kind is "Program crash" or "Freeze").GroupBy(e => e.What, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() >= 5 && g.Key.Length > 0).OrderByDescending(g => g.Count()).Take(5);
        foreach (var g in repeat)
            Add("stab-app-" + g.Key.ToLowerInvariant(), "minor", $"{g.Key} crashed or froze {g.Count()} times in the last 30 days", "Crashes",
                "The same program keeps failing.", "Update or reinstall that program.", "crashes");

        // Startup
        var enabled = startup.Count(s => s.Enabled);
        if (enabled > 15)
            Add("startup-many", "worth", $"{enabled} programs start with Windows", "Startup",
                "Each one lengthens start-up and keeps using memory afterwards.",
                "Switch off the ones you do not need on the Startup page. Switching off does not uninstall anything and can be undone.", "startup");

        // Updates
        if (updates.Checked && updates.Items.Count > 0)
            Add("updates-apps", updates.Items.Count > 20 ? "worth" : "minor",
                updates.Items.Count == 1 ? "1 app has a newer version" : $"{updates.Items.Count} apps have newer versions", "Updates",
                "winget, the Windows package manager, lists newer versions for these apps.",
                "Updates often fix security holes. In a terminal run \"winget upgrade --all\", or update the ones you care about from the Updates page list.", "updates",
                "update-all-apps", null, "Update all");

        // Cleanup
        var junk = cleanup.Sum(c => c.Bytes);
        if (junk > 5L * 1073741824)
            Add("cleanup", "minor", $"{Gb(junk)} of temporary files can be cleared", "Cleanup",
                "Temporary files, old update downloads and crash dumps.",
                "Clear them from the Cleanup page.", "cleanup", "clean-temp", null, "Clear them");


        // Windows Update
        if (wu.Checked && wu.Pending.Count > 0)
            Add("winupdate", wu.Pending.Any(t => t.Contains("Security", StringComparison.OrdinalIgnoreCase) || t.Contains("Cumulative", StringComparison.OrdinalIgnoreCase)) ? "worth" : "minor",
                wu.Pending.Count == 1 ? "1 Windows update is waiting" : $"{wu.Pending.Count} Windows updates are waiting", "Updates",
                string.Join("; ", wu.Pending.Take(4)) + (wu.Pending.Count > 4 ? "; and more." : "."),
                "Open Windows Update and install them. Nathan does not install Windows updates itself because they can need a restart at a time of your choosing.", "updates",
                "open", "windowsupdate", "Open Windows Update");

        // Backups
        var unprotected = backups.Folders.Where(f => f.Protection == "None" && f.Name != "Downloads").ToList();
        if (unprotected.Count > 0)
            Add("backup-folders", backups.Software.Count > 0 ? "minor" : "worth",
                unprotected.Count == 1 ? $"Your {unprotected[0].Name} folder has no backup copy that Nathan can see" : $"{unprotected.Count} important folders have no backup copy that Nathan can see", "Backups",
                string.Join(", ", unprotected.Select(f => f.Name)) + " are not inside OneDrive or another synced folder and File History is not running." +
                (backups.Software.Count > 0 ? $" Backup software is installed ({string.Join(", ", backups.Software.Take(3))}), which may already cover them; Nathan cannot see inside it." : ""),
                "If nothing else backs these up, turn on OneDrive folder backup or File History, or add them to your backup software. A drive failure would lose them.", "backups");

        // Network
        if (!net.Online)
            Add("net-offline", "worth", "No internet connection at the time of the scan", "Network",
                "Nathan could not reach the internet or look up a website name.",
                "Check the router and cable or Wi-Fi, then scan again.", "network");
        foreach (var a in net.Adapters.Where(a => a.Type == "Ethernet" && a.SpeedMbps is > 0 and <= 100))
            Add("net-slowlink-" + a.Name, "minor", $"The network cable on \"{a.Name}\" is only connecting at {a.SpeedMbps} Mbps", "Network",
                "Modern wired connections normally link at 1,000 Mbps or more.",
                "Usually a damaged or old cable, or an old switch or router port. Try a different cable first.", "network");
        if (net.GatewayMs is > 30)
            Add("net-gateway", "minor", $"Replies from your router are slow ({net.GatewayMs} ms)", "Network",
                "A router on the same network should answer in a few milliseconds.",
                "On Wi-Fi this usually means a weak signal or a crowded channel. Move closer or use a cable.", "network");

        // Exposure
        if (exp.GuestEnabled == true)
            Add("exp-guest", "important", "The Guest account is switched on", "Exposure",
                "Anyone can sign in to this PC without a password using the Guest account.",
                "Open Computer Management > Local Users and Groups > Users, open Guest and tick \"Account is disabled\".", "exposure");
        if (exp.Smb1 == true)
            Add("exp-smb1", "worth", "The old SMB1 file sharing protocol is switched on", "Exposure",
                "SMB1 is the protocol the WannaCry ransomware spread through. Windows has not needed it for years.",
                "Open \"Turn Windows features on or off\" and untick SMB 1.0/CIFS File Sharing Support. Keep it only if a very old NAS or printer needs it.", "exposure");
        if (exp.RemoteDesktop == true)
            Add("exp-rdp", "minor", "Remote Desktop is switched on", "Exposure",
                "Other computers on the network can attempt to sign in to this PC.",
                "Fine if you use it. Make sure your router does not forward port 3389 from the internet, and switch it off in Settings > System > Remote Desktop if you do not use it.", "exposure");

        // Drivers
        if (drivers.ProblemDevices.Count > 0)
            Add("drv-problem", "worth",
                drivers.ProblemDevices.Count == 1 ? "1 device has a driver problem" : $"{drivers.ProblemDevices.Count} devices have a driver problem", "Drivers",
                string.Join("; ", drivers.ProblemDevices.Take(5)) + ".",
                "Open Device Manager and look for the yellow warning triangle. Install the driver from the device maker's website.", "drivers",
                "open", "devicemanager", "Open Device Manager");
        foreach (var d in drivers.Key.Where(d => d.Class == "Graphics" && d.Date is { } dt && (DateTime.UtcNow - dt).TotalDays > 540))
            Add("drv-old-" + d.Device, "minor", $"The graphics driver for {d.Device} is {(DateTime.UtcNow - d.Date!.Value).TotalDays / 365:0.0} years old", "Drivers",
                $"Version {d.Version} from {d.Maker}.",
                "Newer graphics drivers fix crashes and security issues. Download the current one from the card maker's website. Nathan does not install drivers itself.", "drivers");

        // System Restore
        if (backups.LastRestorePoint is { } rp && (DateTime.UtcNow - rp).TotalDays > 60)
            Add("restore-old", "minor", $"The newest restore point is {(DateTime.UtcNow - rp).TotalDays:0} days old", "Backups",
                "Restore points let you undo a bad driver or update.",
                "Create a fresh one from the Tools page.", "tools", "restore-point", null, "Create one now");

        // BIOS: informational only. Flashing a BIOS carries risk, so this is never more than minor.
        if (pc.BiosDate is { } bd && (DateTime.UtcNow - bd).TotalDays > 3 * 365)
            Add("bios-age", "minor", $"The BIOS ({pc.BiosVersion}) is {(DateTime.UtcNow - bd).TotalDays / 365:0.0} years old", "Drivers",
                "Newer BIOS versions sometimes fix security and stability issues.",
                "Only update if the maker's notes list a fix you need. A failed BIOS update can stop the PC starting, so never do it during a storm or on an unstable machine.", "mypc");

        // Memory and uptime
        if (_live.CommitLimitBytes > 0 && _live.CommitUsedBytes / _live.CommitLimitBytes > 0.9)
            Add("mem-commit", "worth", "Windows is close to running out of memory", "Performance",
                $"Programs have been promised {Gb(_live.CommitUsedBytes)} of the {Gb(_live.CommitLimitBytes)} available.",
                "Close programs you are not using. If this happens often, the PC needs more memory.", "dashboard");
        if (_live.Uptime.TotalDays > 14)
            Add("uptime", "minor", $"The PC has been awake for {_live.Uptime.TotalDays:0} days", "Performance",
                "Long uptimes let small memory leaks build up and hold back updates.",
                "Restart when convenient.", "dashboard");

        var order = new Dictionary<string, int> { ["important"] = 0, ["worth"] = 1, ["minor"] = 2 };
        return p.OrderBy(x => order[x.Severity]).ToList();
    }
}

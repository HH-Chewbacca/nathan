using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Management;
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
public record StartupItem(string Name, string Command, string Source, bool Enabled);
public record UpdateItem(string Name, string Id, string Current, string Available);
public record UpdatesInfo(bool Checked, List<UpdateItem> Items, string? Note);
public record CleanupItem(string Name, string Path, long Bytes);
public record PcInfo(string Name, string Maker, string Model, string Windows, string WindowsVersion, DateTime? WindowsInstalled,
    string Processor, int Cores, long MemoryBytes, string Graphics, string Board, string BiosVersion, DateTime? BiosDate);
public record Problem(string Id, string Severity, string Title, string Area, string Evidence, string Fix, string Page);

public record ScanResult(DateTime Time, double Seconds, List<VolumeInfo> Volumes, List<DiskInfo> Disks, SecurityInfo Security,
    StabilityInfo Stability, List<StartupItem> Startup, int AppsInstalled, UpdatesInfo Updates, List<CleanupItem> Cleanup,
    PcInfo Pc, List<Problem> Problems, List<string> Errors);

/// <summary>Looks the PC over and writes up what it finds. Read-only: it never changes anything.</summary>
public sealed class Scanner
{
    readonly LiveSampler _live;
    readonly string _dismissedFile;
    readonly HashSet<string> _dismissed = new();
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
    }

    public object State
    {
        get
        {
            string[] dismissed;
            lock (_dismissed) dismissed = _dismissed.ToArray();
            return new { scanning = _busy == 1, result = _result, dismissed };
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
            try { _result = RunScan(); }
            catch { /* keep the previous result */ }
            finally { Interlocked.Exchange(ref _busy, 0); }
        });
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
        var tApps = Task.Run(() => Safe("Installed apps", AppsInstalled, 0));
        var tUpdates = Task.Run(() => Safe("Updates", Updates, new UpdatesInfo(false, new(), "Could not check for updates.")));
        var tCleanup = Task.Run(() => Safe("Cleanup", Cleanup, new List<CleanupItem>()));
        var tPc = Task.Run(() => Pc(errors));
        Task.WaitAll(tVolumes, tDisks, tSecurity, tStability, tStartup, tApps, tUpdates, tCleanup, tPc);

        var problems = BuildProblems(tVolumes.Result, tDisks.Result, tSecurity.Result, tStability.Result,
            tStartup.Result, tUpdates.Result, tCleanup.Result, tPc.Result);

        return new ScanResult(DateTime.UtcNow, Math.Round(sw.Elapsed.TotalSeconds, 1), tVolumes.Result, tDisks.Result,
            tSecurity.Result, tStability.Result, tStartup.Result, tApps.Result, tUpdates.Result, tCleanup.Result,
            tPc.Result, problems, errors.Distinct().ToList());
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
                    list.Add(new StartupItem(name, k.GetValue(name)?.ToString() ?? "", source, !off.Contains(name)));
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
                    list.Add(new StartupItem(Path.GetFileNameWithoutExtension(f), f, source, !off.Contains(file)));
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

    static int AppsInstalled()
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
        return names.Count;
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

    static List<CleanupItem> Cleanup()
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
                try { total += f.Length; } catch { }
                if (deadline.Elapsed.TotalSeconds > 25) break;
            }
        }
        catch { }
        return total;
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
        List<StartupItem> startup, UpdatesInfo updates, List<CleanupItem> cleanup, PcInfo pc)
    {
        var p = new List<Problem>();
        void Add(string id, string severity, string title, string area, string evidence, string fix, string page) =>
            p.Add(new Problem(id, severity, title, area, evidence, fix, page));
        static string Gb(double bytes) => bytes >= 1099511627776 ? $"{bytes / 1099511627776:0.0} TB" : $"{bytes / 1073741824:0.0} GB";

        // Security
        if (sec.RealTime == false)
            Add("sec-realtime", "important", "Real-time virus protection is off", "Security",
                "Neither Microsoft Defender nor another antivirus reports that it is watching files as they are opened.",
                "Open Windows Security > Virus & threat protection > Manage settings and turn Real-time protection on.", "security");
        foreach (var f in sec.Firewall.Where(f => !f.Enabled))
            Add("sec-firewall-" + f.Name.ToLowerInvariant(), "important", $"The firewall is off for {f.Name} networks", "Security",
                $"Windows Firewall reports the {f.Name} profile as disabled.",
                "Open Windows Security > Firewall & network protection and turn the firewall on for that network type. Leave it off only if another firewall product has replaced it.", "security");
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
                "Open Windows Security > Virus & threat protection > Protection updates and choose Check for updates.", "security");
        if (sec.QuickScanAgeDays is > 14 && sec.FullScanAgeDays is null or > 14)
            Add("sec-scan", "minor", $"No virus scan for {sec.QuickScanAgeDays} days", "Security",
                "Defender has not completed a quick or full scan recently.",
                "Open Windows Security > Virus & threat protection and run a Quick scan.", "security");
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
                "Open Task Manager > Startup apps and disable the ones you do not need running all the time. Disabling does not uninstall anything.", "startup");

        // Updates
        if (updates.Checked && updates.Items.Count > 0)
            Add("updates-apps", updates.Items.Count > 20 ? "worth" : "minor",
                updates.Items.Count == 1 ? "1 app has a newer version" : $"{updates.Items.Count} apps have newer versions", "Updates",
                "winget, the Windows package manager, lists newer versions for these apps.",
                "Updates often fix security holes. In a terminal run \"winget upgrade --all\", or update the ones you care about from the Updates page list.", "updates");

        // Cleanup
        var junk = cleanup.Sum(c => c.Bytes);
        if (junk > 5L * 1073741824)
            Add("cleanup", "minor", $"{Gb(junk)} of temporary files can be cleared", "Cleanup",
                "Temporary files, old update downloads and crash dumps.",
                "Open Settings > System > Storage > Cleanup recommendations, or run Disk Clean-up.", "dashboard");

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

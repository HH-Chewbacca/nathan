using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Nathan;

public sealed class Job
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N")[..8];
    public string Action { get; init; } = "";
    public string Title { get; init; } = "";
    public DateTime Started { get; init; } = DateTime.UtcNow;
    public DateTime? Finished { get; set; }
    public string Status { get; set; } = "running"; // running, done, failed
    public string Summary { get; set; } = "";
    public string Output { get; set; } = "";
}

public record HistoryEntry(DateTime Time, string Title, string Status, string Summary);

/// <summary>
/// The only place in Nathan that changes anything on the PC. Every fix is a fixed, named action:
/// the dashboard can ask for one by name but can never send a command to run. Anything it passes
/// along (an app id, a startup entry) must match something the last scan actually found.
/// Fixes can only be asked for from Nathan's own window, and each one is confirmed first.
/// </summary>
public sealed class Fixes
{
    readonly Scanner _scanner;
    readonly string _historyFile;
    readonly List<Job> _jobs = new();
    List<HistoryEntry> _history = new();

    static readonly Dictionary<string, string> OpenTargets = new()
    {
        ["windowsupdate"] = "ms-settings:windowsupdate",
        ["storage"] = "ms-settings:storagesense",
        ["startupapps"] = "ms-settings:startupapps",
        ["security"] = "windowsdefender:",
        ["backup"] = "ms-settings:backup",
        ["remotedesktop"] = "ms-settings:remotedesktop",
        ["devicemanager"] = "devmgmt.msc",
    };

    public Fixes(Scanner scanner, string dataDir)
    {
        _scanner = scanner;
        _historyFile = Path.Combine(dataDir, "actions.json");
        try
        {
            if (File.Exists(_historyFile))
                _history = JsonSerializer.Deserialize<List<HistoryEntry>>(File.ReadAllText(_historyFile)) ?? new();
        }
        catch { _history = new(); }
    }

    public object State
    {
        get
        {
            lock (_jobs)
                return new { jobs = _jobs.TakeLast(12).Reverse().ToArray(), history = _history.TakeLast(100).Reverse().ToArray() };
        }
    }

    /// <summary>Checks a request and describes it. Returns null if it is not something Nathan does.</summary>
    public (string title, string confirm)? Describe(string action, string? arg)
    {
        var r = _scanner.Last;
        switch (action)
        {
            case "clean-temp":
                return ("Clear temporary files",
                    "Nathan will permanently delete temporary files, program crash dumps and Windows error reports that are more than a day old.\n\nFiles that are in use are skipped. Your documents, downloads and the Recycle Bin are not touched.\n\nThis cannot be undone. Go ahead?");
            case "empty-recycle-bin":
                return ("Empty the Recycle Bin",
                    "Nathan will permanently delete everything in the Recycle Bin on every drive.\n\nThis cannot be undone. Go ahead?");
            case "update-all-apps":
                if (r == null || r.Updates.Items.Count == 0) return null;
                return ("Update all apps",
                    $"Nathan will ask winget to update {r.Updates.Items.Count} apps to their newest versions, accepting each app's licence terms on your behalf.\n\nApps that are open may close or need restarting. This can take several minutes.\n\nGo ahead?");
            case "update-app":
                var app = r?.Updates.Items.FirstOrDefault(i => i.Id == arg);
                if (app == null || !Regex.IsMatch(app.Id, @"^[A-Za-z0-9][A-Za-z0-9.\-+_]{0,120}$")) return null;
                return ($"Update {app.Name}",
                    $"Nathan will ask winget to update {app.Name} from {app.Current} to {app.Available}, accepting its licence terms on your behalf.\n\nIf the app is open it may close or need restarting.\n\nGo ahead?");
            case "startup-disable":
            case "startup-enable":
                var item = r?.Startup.FirstOrDefault(s => s.Key == arg);
                if (item == null) return null;
                return action == "startup-disable"
                    ? ($"Stop {item.Name} starting with Windows", $"{item.Name} will no longer start when you sign in.\n\nNothing is uninstalled and you can switch it back on here at any time.\n\nGo ahead?")
                    : ($"Let {item.Name} start with Windows", $"{item.Name} will start again when you sign in.\n\nGo ahead?");
            case "defender-update":
                return ("Update virus definitions", "Nathan will ask Microsoft Defender to download its latest virus definitions.\n\nGo ahead?");
            case "defender-quick-scan":
                return ("Run a quick virus scan", "Nathan will ask Microsoft Defender to run a quick scan. It takes a few minutes and the PC stays usable.\n\nGo ahead?");
            case "firewall-on":
                if (arg is not ("Domain" or "Private" or "Public")) return null;
                return ($"Turn the firewall on for {arg} networks", $"Nathan will switch Windows Firewall on for {arg} networks.\n\nIf another firewall product manages this for you, choose No.\n\nGo ahead?");
            case "restore-point":
                return ("Create a restore point", "Nathan will ask Windows to create a System Restore point, so recent changes can be undone later.\n\nWindows only allows one a day, and System Protection must be switched on for drive C:.\n\nGo ahead?");
            case "sfc":
                return ("Check and repair Windows system files", "Nathan will run the Windows System File Checker (sfc /scannow). It checks Windows' own files and replaces any that are damaged.\n\nIt takes 10 to 30 minutes and the PC stays usable.\n\nGo ahead?");
            case "dism":
                return ("Repair the Windows component store", "Nathan will run DISM /Online /Cleanup-Image /RestoreHealth, which repairs the store that Windows updates and System File Checker rely on. It downloads replacements from Windows Update if needed.\n\nIt takes 10 to 30 minutes.\n\nGo ahead?");
            case "flush-dns":
                return ("Clear the DNS cache", "Nathan will clear Windows' memory of website addresses (ipconfig /flushdns). This is harmless and can fix sites that will not load.\n\nGo ahead?");
            default:
                return null;
        }
    }

    /// <summary>Opens a Windows settings page. Changes nothing, so no confirmation.</summary>
    public bool Open(string? target)
    {
        if (target == null || !OpenTargets.TryGetValue(target, out var what)) return false;
        try
        {
            if (what.EndsWith(".msc")) Process.Start(new ProcessStartInfo("mmc.exe", what) { UseShellExecute = true });
            else Process.Start(new ProcessStartInfo("explorer.exe", what) { UseShellExecute = false });
            return true;
        }
        catch { return false; }
    }

    public bool IsRunning(string action, string? arg)
    {
        lock (_jobs) return _jobs.Any(j => j.Status == "running" && (j.Action == action + "|" + arg || action.StartsWith("update-") && j.Action.StartsWith("update-")));
    }

    public void Start(string action, string? arg, string title) => Task.Run(() => RunNow(action, arg, title));

    public Job RunNow(string action, string? arg, string title)
    {
        var job = new Job { Action = action + "|" + arg, Title = title };
        lock (_jobs) _jobs.Add(job);
        Program.Log($"fix started: {title}");
        try
        {
            job.Summary = Execute(job, action, arg);
            job.Status = "done";
        }
        catch (Exception ex)
        {
            job.Status = "failed";
            job.Summary = ex.Message;
        }
        job.Finished = DateTime.UtcNow;
        Program.Log($"fix {job.Status}: {title} - {job.Summary}");
        lock (_jobs)
        {
            _history.Add(new HistoryEntry(job.Finished.Value, title, job.Status, job.Summary));
            if (_history.Count > 500) _history.RemoveRange(0, _history.Count - 500);
            try { File.WriteAllText(_historyFile, JsonSerializer.Serialize(_history)); } catch { }
        }
        _scanner.Trigger();
        return job;
    }

    string Execute(Job job, string action, string? arg)
    {
        var sys = Environment.SystemDirectory;
        switch (action)
        {
            case "clean-temp":
                return CleanTemp(job);

            case "empty-recycle-bin":
            {
                // 1 = no confirmation box, 2 = no progress window, 4 = no sound
                var hr = SHEmptyRecycleBin(IntPtr.Zero, null, 1 | 2 | 4);
                return hr == 0 || hr == unchecked((int)0x8000FFFF) ? "Recycle Bin emptied." : throw new InvalidOperationException($"Windows refused (code 0x{hr:X8}).");
            }

            case "update-all-apps":
            {
                var code = Exec(job, "winget", new[] { "upgrade", "--all", "--source", "winget", "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity" }, 90);
                return code == 0 ? "winget finished updating." : "winget finished, but some apps did not update. See the details.";
            }

            case "update-app":
            {
                var code = Exec(job, "winget", new[] { "upgrade", "--id", arg!, "--exact", "--source", "winget", "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity" }, 45);
                if (code != 0) throw new InvalidOperationException("winget could not update it. See the details.");
                return "Updated.";
            }

            case "startup-disable":
            case "startup-enable":
                return SetStartup(arg!, action == "startup-enable");

            case "defender-update":
            {
                var code = Exec(job, DefenderTool(), new[] { "-SignatureUpdate" }, 15);
                if (code != 0) throw new InvalidOperationException("Defender could not update its definitions. See the details.");
                return "Virus definitions are up to date.";
            }

            case "defender-quick-scan":
            {
                var code = Exec(job, DefenderTool(), new[] { "-Scan", "-ScanType", "1" }, 60);
                return code == 0 ? "Quick scan finished. Nothing found." : "Quick scan finished and Defender reported something. Open Windows Security to see it.";
            }

            case "firewall-on":
            {
                var code = Exec(job, Path.Combine(sys, "netsh.exe"), new[] { "advfirewall", "set", arg!.ToLowerInvariant() + "profile", "state", "on" }, 2);
                if (code != 0) throw new InvalidOperationException("Windows would not switch the firewall on. It may be managed by another product or by policy.");
                return $"Firewall is on for {arg} networks.";
            }

            case "restore-point":
            {
                var code = Exec(job, Path.Combine(sys, @"WindowsPowerShell\v1.0\powershell.exe"),
                    new[] { "-NoProfile", "-NonInteractive", "-Command", "Checkpoint-Computer -Description 'Created by Nathan' -RestorePointType MODIFY_SETTINGS; if ($?) { 'Restore point requested.' }" }, 10);
                if (job.Output.Contains("not supported", StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("This edition of Windows does not have System Restore.");
                if (code != 0 || job.Output.Contains("disabled", StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("Windows did not create a restore point. System Protection is probably switched off for drive C:.");
                return job.Output.Contains("WARNING", StringComparison.OrdinalIgnoreCase)
                    ? "Windows skipped it because a restore point was already made in the last 24 hours."
                    : "Restore point created.";
            }

            case "sfc":
            {
                var code = Exec(job, Path.Combine(sys, "sfc.exe"), new[] { "/scannow" }, 90, Encoding.Unicode);
                return code == 0 ? "System File Checker finished. See the details for what it found." : "System File Checker could not finish. See the details.";
            }

            case "dism":
            {
                var code = Exec(job, Path.Combine(sys, "Dism.exe"), new[] { "/Online", "/Cleanup-Image", "/RestoreHealth" }, 120);
                if (code != 0) throw new InvalidOperationException("DISM could not complete the repair. See the details.");
                return "The component store is healthy.";
            }

            case "flush-dns":
            {
                Exec(job, Path.Combine(sys, "ipconfig.exe"), new[] { "/flushdns" }, 1);
                return "DNS cache cleared.";
            }
        }
        throw new InvalidOperationException("Unknown fix.");
    }

    static string DefenderTool()
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe");
        return File.Exists(path) ? path : throw new InvalidOperationException("Microsoft Defender is not installed on this PC.");
    }

    // ---------- running commands ----------

    static int Exec(Job job, string file, IEnumerable<string> args, int timeoutMinutes, Encoding? encoding = null)
    {
        using var p = new Process();
        p.StartInfo = new ProcessStartInfo(file)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = encoding ?? Encoding.UTF8,
            StandardErrorEncoding = encoding ?? Encoding.UTF8,
        };
        foreach (var a in args) p.StartInfo.ArgumentList.Add(a);

        void Line(string? line)
        {
            if (line == null) return;
            // Progress bars redraw with carriage returns; keep the final text and drop pure decoration.
            var cr = line.LastIndexOf('\r');
            if (cr >= 0) line = line[(cr + 1)..];
            line = line.TrimEnd();
            if (!line.Any(char.IsLetterOrDigit)) return;
            lock (job)
            {
                var text = job.Output + line + "\n";
                job.Output = text.Length > 8000 ? text[^8000..] : text;
            }
        }

        p.OutputDataReceived += (_, e) => Line(e.Data);
        p.ErrorDataReceived += (_, e) => Line(e.Data);
        try { p.Start(); }
        catch (Exception ex) { throw new InvalidOperationException($"Could not start {Path.GetFileName(file)}: {ex.Message}"); }
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        if (!p.WaitForExit(timeoutMinutes * 60_000))
        {
            try { p.Kill(true); } catch { }
            throw new InvalidOperationException($"Stopped after {timeoutMinutes} minutes without finishing.");
        }
        p.WaitForExit();
        return p.ExitCode;
    }

    // ---------- temporary files ----------

    /// <summary>Files Nathan must never delete from a temp folder: its own unpacked program files.</summary>
    public static bool IsProtectedTemp(string path) =>
        path.Contains(@"\.net\", StringComparison.OrdinalIgnoreCase) || path.Contains(@"\Nathan\", StringComparison.OrdinalIgnoreCase);

    static string CleanTemp(Job job)
    {
        var cutoff = DateTime.UtcNow.AddHours(-24);
        long freed = 0;
        int deleted = 0, skipped = 0;
        var options = new System.IO.EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var (name, path) in Scanner.CleanupPlaces())
        {
            // Windows Update's download folder is left alone: clearing it safely means stopping the update service.
            if (name == "Windows Update downloads") continue;
            var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            if (root.Length < 10 || !Directory.Exists(root)) continue;
            long before = freed;
            foreach (var f in new DirectoryInfo(root).EnumerateFiles("*", options))
            {
                try
                {
                    if (IsProtectedTemp(f.FullName) || f.LastWriteTimeUtc > cutoff) continue;
                    var size = f.Length;
                    f.IsReadOnly = false;
                    f.Delete();
                    freed += size;
                    deleted++;
                }
                catch { skipped++; }
            }
            // Remove folders left empty, deepest first.
            try
            {
                foreach (var d in new DirectoryInfo(root).EnumerateDirectories("*", options).OrderByDescending(d => d.FullName.Length))
                {
                    try
                    {
                        if (IsProtectedTemp(d.FullName + "\\") || d.LastWriteTimeUtc > cutoff) continue;
                        if (!d.EnumerateFileSystemInfos().Any()) d.Delete();
                    }
                    catch { }
                }
            }
            catch { }
            job.Output += $"{name}: freed {Size(freed - before)}\n";
        }
        return $"Freed {Size(freed)} by deleting {deleted:N0} files. {skipped:N0} were in use and left alone.";

        static string Size(long b) => b >= 1073741824 ? $"{b / 1073741824.0:0.0} GB" : $"{b / 1048576.0:0} MB";
    }

    // ---------- startup ----------

    static string SetStartup(string key, bool enable)
    {
        // key = "HKCU|Run|Name", the same place Task Manager records its Enabled/Disabled choice.
        var parts = key.Split('|', 3);
        if (parts.Length != 3 || parts[1] is not ("Run" or "Run32" or "StartupFolder")) throw new InvalidOperationException("Unknown startup entry.");
        var hive = parts[0] == "HKCU" ? Registry.CurrentUser : Registry.LocalMachine;
        using var k = hive.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\" + parts[1], true);
        var value = new byte[12];
        if (enable) value[0] = 2;
        else
        {
            value[0] = 3;
            BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc()).CopyTo(value, 4);
        }
        k.SetValue(parts[2], value, RegistryValueKind.Binary);
        return enable ? "Switched on. It will start next time you sign in." : "Switched off. It will not start next time you sign in.";
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    static extern int SHEmptyRecycleBin(IntPtr hwnd, string? root, uint flags);
}

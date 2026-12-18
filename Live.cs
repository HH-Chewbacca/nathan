using System.Diagnostics;
using System.Management;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace Nathan;

/// <summary>Samples what the PC is doing right now, once a second. Read-only.</summary>
public sealed class LiveSampler
{
    const int HistoryLength = 60;

    readonly object _lock = new();
    object _snapshot = new { ready = false };
    readonly HashSet<string> _errors = new();

    PerformanceCounter? _cpuUtil, _cpuPerf, _pageReads, _diskIdle, _diskRead, _diskWrite;
    PerformanceCounterCategory? _procCat, _coreCat, _gpuEngineCat, _gpuMemCat;
    Dictionary<string, CounterSample> _prevCore = new();
    Dictionary<int, CounterSample> _prevProc = new();
    Dictionary<string, CounterSample> _prevGpu = new();
    readonly Dictionary<string, string> _titles = new(StringComparer.OrdinalIgnoreCase);

    readonly Queue<double> _hCpu = new(), _hMem = new(), _hGpu = new(), _hDisk = new(), _hNet = new();

    long _netRx = -1, _netTx = -1;
    DateTime _netAt;

    public string CpuName { get; private set; } = "";
    public int BaseMhz { get; private set; }
    public int LogicalCores { get; } = Environment.ProcessorCount;
    public string GpuName { get; private set; } = "";
    long _gpuTotalBytes;
    string? _nvidiaSmi;

    List<object> _programs = new();
    double? _gpuPct;
    long? _gpuUsedBytes;
    int? _gpuTemp;

    public object Snapshot { get { lock (_lock) return _snapshot; } }

    // Latest plain numbers, used by the scanner when it writes up problems.
    public double CommitUsedBytes { get; private set; }
    public double CommitLimitBytes { get; private set; }
    public TimeSpan Uptime => TimeSpan.FromMilliseconds(Environment.TickCount64);

    public void Start()
    {
        new Thread(Loop) { IsBackground = true, Name = "live" }.Start();
    }

    void Loop()
    {
        Setup();
        var tick = 0;
        while (true)
        {
            try
            {
                Sample(tick);
            }
            catch (Exception ex)
            {
                Note("live", ex);
            }
            tick++;
            Thread.Sleep(1000);
        }
    }

    void Setup()
    {
        try
        {
            using var s = new ManagementObjectSearcher("SELECT Name, MaxClockSpeed FROM Win32_Processor");
            foreach (ManagementObject o in s.Get())
            {
                CpuName = (o["Name"] as string ?? "").Trim();
                BaseMhz = Convert.ToInt32(o["MaxClockSpeed"] ?? 0);
                break;
            }
        }
        catch (Exception ex) { Note("cpu info", ex); }

        try
        {
            using var s = new ManagementObjectSearcher("SELECT Name, AdapterRAM FROM Win32_VideoController");
            long best = -1;
            foreach (ManagementObject o in s.Get())
            {
                var ram = Convert.ToInt64(o["AdapterRAM"] ?? 0L);
                if (ram > best)
                {
                    best = ram;
                    GpuName = (o["Name"] as string ?? "").Trim();
                    _gpuTotalBytes = ram;
                }
            }
        }
        catch (Exception ex) { Note("gpu info", ex); }

        var smi = Path.Combine(Environment.SystemDirectory, "nvidia-smi.exe");
        if (File.Exists(smi)) _nvidiaSmi = smi;

        _cpuUtil = Counter("Processor Information", "% Processor Utility", "_Total")
                   ?? Counter("Processor", "% Processor Time", "_Total");
        _cpuPerf = Counter("Processor Information", "% Processor Performance", "_Total");
        _pageReads = Counter("Memory", "Page Reads/sec", "");
        _diskIdle = Counter("PhysicalDisk", "% Idle Time", "_Total");
        _diskRead = Counter("PhysicalDisk", "Disk Read Bytes/sec", "_Total");
        _diskWrite = Counter("PhysicalDisk", "Disk Write Bytes/sec", "_Total");
        _procCat = Category("Process");
        _coreCat = Category("Processor");
        if (_nvidiaSmi == null)
        {
            _gpuEngineCat = Category("GPU Engine");
            _gpuMemCat = Category("GPU Adapter Memory");
        }
    }

    PerformanceCounter? Counter(string category, string counter, string instance)
    {
        try
        {
            var pc = new PerformanceCounter(category, counter, instance, true);
            pc.NextValue();
            return pc;
        }
        catch (Exception ex)
        {
            Note($"{category} / {counter}", ex);
            return null;
        }
    }

    PerformanceCounterCategory? Category(string name)
    {
        try
        {
            return PerformanceCounterCategory.Exists(name) ? new PerformanceCounterCategory(name) : null;
        }
        catch (Exception ex)
        {
            Note(name, ex);
            return null;
        }
    }

    static double? Read(PerformanceCounter? pc)
    {
        if (pc == null) return null;
        try { return pc.NextValue(); } catch { return null; }
    }

    void Note(string what, Exception ex)
    {
        lock (_errors) _errors.Add($"{what}: {ex.Message}");
    }

    static void Push(Queue<double> q, double v)
    {
        q.Enqueue(Math.Round(v, 1));
        while (q.Count > HistoryLength) q.Dequeue();
    }

    void Sample(int tick)
    {
        // Processor
        var cpu = Math.Clamp(Read(_cpuUtil) ?? 0, 0, 100);
        var perf = Read(_cpuPerf);
        double? mhz = perf.HasValue && BaseMhz > 0 ? perf.Value / 100.0 * BaseMhz : null;
        var busiest = BusiestCore();

        // Memory
        var ms = new MEMORYSTATUSEX();
        GlobalMemoryStatusEx(ms);
        double memTotal = ms.ullTotalPhys, memUsed = ms.ullTotalPhys - ms.ullAvailPhys;
        CommitLimitBytes = ms.ullTotalPageFile;
        CommitUsedBytes = ms.ullTotalPageFile - ms.ullAvailPageFile;
        var memPct = memTotal > 0 ? memUsed / memTotal * 100 : 0;
        var pageReads = Read(_pageReads);

        // Disk
        var idle = Read(_diskIdle);
        var diskPct = idle.HasValue ? Math.Clamp(100 - idle.Value, 0, 100) : 0;
        var diskRead = Read(_diskRead) ?? 0;
        var diskWrite = Read(_diskWrite) ?? 0;

        // Network
        var (down, up) = Network();

        // Slower things: every third second.
        if (tick % 3 == 0)
        {
            try { SamplePrograms(); } catch (Exception ex) { Note("programs", ex); }
            try { SampleGpu(); } catch (Exception ex) { Note("graphics card", ex); }
        }

        // Power
        string power = "Unknown";
        int? battery = null;
        if (GetSystemPowerStatus(out var ps))
        {
            var hasBattery = (ps.BatteryFlag & 128) == 0 && ps.BatteryFlag != 255;
            power = ps.ACLineStatus == 1 ? "Plugged in" : ps.ACLineStatus == 0 ? "On battery" : "Unknown";
            if (hasBattery && ps.BatteryLifePercent <= 100) battery = ps.BatteryLifePercent;
        }

        Push(_hCpu, cpu);
        Push(_hMem, memPct);
        Push(_hGpu, _gpuPct ?? 0);
        Push(_hDisk, diskPct);
        Push(_hNet, (down + up) / 1024.0);

        string[] errors;
        lock (_errors) errors = _errors.ToArray();

        var snap = new
        {
            ready = true,
            time = DateTime.UtcNow,
            cpu = new
            {
                name = CpuName,
                percent = Math.Round(cpu, 1),
                busiestCore = busiest.HasValue ? Math.Round(busiest.Value, 0) : (double?)null,
                mhz = mhz.HasValue ? Math.Round(mhz.Value, 0) : (double?)null,
                baseMhz = BaseMhz,
                cores = LogicalCores,
                history = _hCpu.ToArray(),
            },
            memory = new
            {
                percent = Math.Round(memPct, 1),
                usedBytes = memUsed,
                totalBytes = memTotal,
                commitUsedBytes = CommitUsedBytes,
                commitLimitBytes = CommitLimitBytes,
                pageReadsPerSec = pageReads.HasValue ? Math.Round(pageReads.Value, 0) : (double?)null,
                history = _hMem.ToArray(),
            },
            gpu = new
            {
                name = GpuName,
                percent = _gpuPct.HasValue ? Math.Round(_gpuPct.Value, 0) : (double?)null,
                usedBytes = _gpuUsedBytes,
                totalBytes = _gpuTotalBytes > 0 ? _gpuTotalBytes : (long?)null,
                tempC = _gpuTemp,
                history = _hGpu.ToArray(),
            },
            disk = new
            {
                percent = Math.Round(diskPct, 1),
                readBytesPerSec = Math.Round(diskRead, 0),
                writeBytesPerSec = Math.Round(diskWrite, 0),
                history = _hDisk.ToArray(),
            },
            network = new
            {
                downBytesPerSec = Math.Round(down, 0),
                upBytesPerSec = Math.Round(up, 0),
                history = _hNet.ToArray(),
            },
            programs = _programs,
            power,
            batteryPercent = battery,
            uptimeSeconds = (long)Uptime.TotalSeconds,
            errors,
        };
        lock (_lock) _snapshot = snap;
    }

    double? BusiestCore()
    {
        if (_coreCat == null) return null;
        try
        {
            var data = _coreCat.ReadCategory();
            var col = data["% Processor Time"];
            if (col == null) return null;
            var now = new Dictionary<string, CounterSample>();
            double? max = null;
            foreach (InstanceData d in col.Values)
            {
                if (d.InstanceName == "_Total") continue;
                now[d.InstanceName] = d.Sample;
                if (_prevCore.TryGetValue(d.InstanceName, out var old))
                {
                    var v = Math.Clamp(CounterSample.Calculate(old, d.Sample), 0, 100);
                    if (max == null || v > max) max = v;
                }
            }
            _prevCore = now;
            return max;
        }
        catch (Exception ex)
        {
            Note("processor cores", ex);
            _coreCat = null;
            return null;
        }
    }

    (double down, double up) Network()
    {
        try
        {
            long rx = 0, tx = 0;
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                var st = ni.GetIPStatistics();
                rx += st.BytesReceived;
                tx += st.BytesSent;
            }
            var now = DateTime.UtcNow;
            double down = 0, up = 0;
            if (_netRx >= 0)
            {
                var secs = Math.Max(0.2, (now - _netAt).TotalSeconds);
                down = Math.Max(0, rx - _netRx) / secs;
                up = Math.Max(0, tx - _netTx) / secs;
            }
            _netRx = rx; _netTx = tx; _netAt = now;
            return (down, up);
        }
        catch (Exception ex)
        {
            Note("network", ex);
            return (0, 0);
        }
    }

    void SamplePrograms()
    {
        if (_procCat == null) return;
        var data = _procCat.ReadCategory();
        var cpuCol = data["% Processor Time"];
        var idCol = data["ID Process"];
        var memCol = data["Working Set - Private"];
        if (cpuCol == null || idCol == null || memCol == null) return;

        // Which programs have a window open.
        var windowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
        {
            try { if (p.MainWindowHandle != IntPtr.Zero) windowed.Add(p.ProcessName); }
            catch { }
            finally { p.Dispose(); }
        }

        var now = new Dictionary<int, CounterSample>();
        var groups = new Dictionary<string, (double cpu, long mem, int count, int pid)>(StringComparer.OrdinalIgnoreCase);
        foreach (InstanceData d in cpuCol.Values)
        {
            var inst = d.InstanceName;
            if (inst == "_Total" || inst == "Idle") continue;
            var idData = idCol[inst];
            if (idData == null) continue;
            var pid = (int)idData.RawValue;
            if (pid == 0) continue;
            now[pid] = d.Sample;
            double cpu = 0;
            if (_prevProc.TryGetValue(pid, out var old))
                cpu = Math.Max(0, CounterSample.Calculate(old, d.Sample)) / LogicalCores;
            var mem = memCol[inst]?.RawValue ?? 0;
            var hash = inst.IndexOf('#');
            var name = hash > 0 ? inst[..hash] : inst;
            groups.TryGetValue(name, out var g);
            groups[name] = (g.cpu + cpu, g.mem + mem, g.count + 1, g.count == 0 ? pid : g.pid);
        }
        _prevProc = now;

        _programs = groups
            .OrderByDescending(g => Math.Round(g.Value.cpu, 1))
            .ThenByDescending(g => g.Value.mem)
            .Take(15)
            .Select(g => (object)new
            {
                name = g.Key,
                title = Title(g.Key, g.Value.pid),
                kind = windowed.Contains(g.Key) ? "Open program" : "Runs in the background",
                processes = g.Value.count,
                cpuPercent = Math.Round(Math.Min(100, g.Value.cpu), 1),
                memoryBytes = g.Value.mem,
            })
            .ToList();
    }

    string Title(string name, int pid)
    {
        if (_titles.TryGetValue(name, out var t)) return t;
        var title = name;
        try
        {
            using var p = Process.GetProcessById(pid);
            var desc = p.MainModule?.FileVersionInfo.FileDescription;
            if (!string.IsNullOrWhiteSpace(desc)) title = desc.Trim();
        }
        catch { /* protected system process: keep the plain name */ }
        _titles[name] = title;
        return title;
    }

    void SampleGpu()
    {
        if (_nvidiaSmi != null)
        {
            var output = Run.Capture(_nvidiaSmi,
                "--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu --format=csv,noheader,nounits", 3000);
            var line = output?.Split('\n').FirstOrDefault(l => l.Contains(','));
            if (line != null)
            {
                var parts = line.Split(',').Select(p => p.Trim()).ToArray();
                if (parts.Length >= 4)
                {
                    if (double.TryParse(parts[0], out var u)) _gpuPct = u;
                    if (long.TryParse(parts[1], out var used)) _gpuUsedBytes = used * 1024 * 1024;
                    if (long.TryParse(parts[2], out var total)) _gpuTotalBytes = total * 1024 * 1024;
                    if (int.TryParse(parts[3], out var temp)) _gpuTemp = temp;
                    return;
                }
            }
        }

        if (_gpuEngineCat != null)
        {
            var col = _gpuEngineCat.ReadCategory()["Utilization Percentage"];
            if (col != null)
            {
                var now = new Dictionary<string, CounterSample>();
                var byType = new Dictionary<string, double>();
                foreach (InstanceData d in col.Values)
                {
                    now[d.InstanceName] = d.Sample;
                    if (!_prevGpu.TryGetValue(d.InstanceName, out var old)) continue;
                    var v = Math.Max(0, CounterSample.Calculate(old, d.Sample));
                    var i = d.InstanceName.LastIndexOf("engtype_", StringComparison.Ordinal);
                    var type = i >= 0 ? d.InstanceName[i..] : "other";
                    byType[type] = byType.GetValueOrDefault(type) + v;
                }
                _prevGpu = now;
                _gpuPct = byType.Count > 0 ? Math.Min(100, byType.Values.Max()) : 0;
            }
        }
        if (_gpuMemCat != null)
        {
            var col = _gpuMemCat.ReadCategory()["Dedicated Usage"];
            if (col != null)
            {
                long sum = 0;
                foreach (InstanceData d in col.Values) sum += d.RawValue;
                _gpuUsedBytes = sum;
            }
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    sealed class MEMORYSTATUSEX
    {
        public uint dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>();
        public uint dwMemoryLoad;
        public ulong ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GlobalMemoryStatusEx([In, Out] MEMORYSTATUSEX buffer);

    [StructLayout(LayoutKind.Sequential)]
    struct SYSTEM_POWER_STATUS
    {
        public byte ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag;
        public uint BatteryLifeTime, BatteryFullLifeTime;
    }

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS status);
}

/// <summary>Runs a command and returns what it printed, or null if it failed or took too long.</summary>
public static class Run
{
    public static string? Capture(string file, string arguments, int timeoutMs)
    {
        try
        {
            using var p = new Process();
            p.StartInfo = new ProcessStartInfo(file, arguments)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8,
            };
            p.Start();
            var read = p.StandardOutput.ReadToEndAsync();
            p.ErrorDataReceived += (_, _) => { };
            p.BeginErrorReadLine();
            if (!p.WaitForExit(timeoutMs))
            {
                try { p.Kill(true); } catch { }
                return null;
            }
            return read.Wait(2000) ? read.Result : null;
        }
        catch
        {
            return null;
        }
    }
}

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SekuraNetweaver.Modules;

/// <summary>
/// Event payload emitted when an untrusted outbound TCP connection is observed.
/// </summary>
public sealed record SuspiciousConnectionEvent(
    string ProcessName,
    string RemoteIp,
    string HostName,
    int RemotePort,
    string Publisher,
    bool IsSignatureValid,
    bool IsSuspiciousPath,
    bool IsLolBin,
    bool ShouldNotify);

/// <summary>
/// Monitors active outbound IPv4 and IPv6 TCP connections using iphlpapi.dll,
/// applies cryptographic Authenticode trust, path heuristics, LOLBin auditing,
/// and per-process notification throttling.
/// </summary>
public class ProcessMonitor
{
    public event Action<SuspiciousConnectionEvent>? OnSuspiciousConnection;

    private Thread? _thread;
    private volatile bool _running;
    private volatile bool _enabled = true;
    private volatile AlertNotificationMode _notificationMode = AlertNotificationMode.Balanced;

    // Log dedup: suppresses identical (process, ip, port) log entries for 5 minutes.
    private readonly ConcurrentDictionary<string, DateTime> _logDedup = new(StringComparer.OrdinalIgnoreCase);

    // Notification throttling: suppresses repeated user popups per process according to AlertNotificationMode.
    private readonly ConcurrentDictionary<string, DateTime> _notifyCooldown = new(StringComparer.OrdinalIgnoreCase);

    // Reverse DNS cache (IP -> hostname).
    private readonly ConcurrentDictionary<string, (string host, DateTime expiryUtc)> _dnsCache = new();

    // Cached executable paths by PID to avoid repeated Win32Exception queries on PPL/protected processes.
    private readonly ConcurrentDictionary<int, (string path, DateTime expiryUtc)> _moduleCache = new();

    private DateTime _lastDnsCleanup = DateTime.MinValue;
    private DateTime _lastDedupCleanup = DateTime.MinValue;
    private DateTime _lastModuleCacheCleanup = DateTime.MinValue;

    public bool Enabled
    {
        get => _enabled;
        set => _enabled = value;
    }

    public AlertNotificationMode NotificationMode
    {
        get => _notificationMode;
        set => _notificationMode = value;
    }

    public static string WhitelistPath => Path.Combine(AppSettings.DataDirectory, "user-whitelist.txt");
    public static string DomainWhitelistPath => Path.Combine(AppSettings.DataDirectory, "user-domains.txt");
    public static string LogPath => Path.Combine(AppSettings.DataDirectory, "alerts.log");

    // Static reference prevents the FileSystemWatcher from being garbage-collected.
    private static FileSystemWatcher? _watcher;

    // Volatile references replaced wholesale on reload — safe for lock-free reads on monitor thread.
    private static volatile HashSet<string> _dynamicWhitelist = new(StringComparer.OrdinalIgnoreCase);
    private static volatile HashSet<string> _dynamicSafeDomains = new(StringComparer.OrdinalIgnoreCase);

    public static HashSet<string> DynamicWhitelist => _dynamicWhitelist;
    public static HashSet<string> DynamicSafeDomains => _dynamicSafeDomains;

    static ProcessMonitor()
    {
        Directory.CreateDirectory(AppSettings.DataDirectory);
        LoadDynamicWhitelists();
        SetupWatcher();
    }

    private static void SetupWatcher()
    {
        try
        {
            _watcher = new FileSystemWatcher(AppSettings.DataDirectory)
            {
                Filter = "*.txt",
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size
            };
            _watcher.Changed += OnWhitelistFileEvent;
            _watcher.Created += OnWhitelistFileEvent;
            _watcher.Deleted += OnWhitelistFileEvent;
            _watcher.Renamed += OnWhitelistFileEvent;
            _watcher.EnableRaisingEvents = true;
        }
        catch
        {
            // Dynamic reload unavailable; startup load and explicit API updates still work.
        }
    }

    private static void OnWhitelistFileEvent(object sender, FileSystemEventArgs e)
    {
        var fileName = Path.GetFileName(e.FullPath);
        if (string.Equals(fileName, Path.GetFileName(WhitelistPath), StringComparison.OrdinalIgnoreCase))
            LoadDynamicWhitelist();
        else if (string.Equals(fileName, Path.GetFileName(DomainWhitelistPath), StringComparison.OrdinalIgnoreCase))
            LoadDynamicSafeDomains();
        else
            LoadDynamicWhitelists();
    }

    /// <summary>
    /// Protected Windows / kernel-adjacent processes whose MainModule path frequently
    /// throws AccessDenied (PPL or non-elevated Limited Mode).
    /// IMPORTANT: These names are ONLY trusted when the module path cannot be read
    /// (protected process) OR resides in a standard Windows/Program Files directory —
    /// never from a suspicious path like Temp or Users\Public.
    /// </summary>
    private static readonly HashSet<string> ProtectedSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost", "lsass", "wininit", "services", "explorer", "dwm",
        "csrss", "smss", "winlogon", "spoolsv", "audiodg", "wudfhost",
        "wuauclt", "msmpeng", "mpdefendercoreservice", "securityhealthservice",
        "taskhostw", "searchui", "searchhost", "runtimebroker", "sgrmbroker",
        "fontdrvhost", "systemsettings", "compattelrunner", "ctfmon",
        "smartscreen", "browser_broker", "conhost",
        // Kernel anti-cheat services (PPL-protected, MainModule unreadable from user mode)
        "vgk", "vgc", "beservice", "easyanticheat", "easyanticheat_eos"
    };

    /// <summary>
    /// Living Off the Land Binaries (LOLBins): signed system binaries routinely abused
    /// for payload delivery, proxying, or C2. Validly signed instances in clean paths
    /// are silently recorded in Audit Mode rather than silently ignored; unsigned or
    /// suspicious-path instances always trigger full user alerts.
    /// </summary>
    private static readonly HashSet<string> LolBins = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell",        // script execution / download cradles
        "pwsh",              // PowerShell 7+
        "certutil",          // download + decode base64 payloads
        "certreq",           // HTTP POST exfiltration / download
        "mshta",             // execute HTA / VBScript
        "wscript",           // execute .vbs / .js
        "cscript",           // console variant of wscript
        "regsvr32",          // AppLocker bypass via COM scriptlet
        "rundll32",          // arbitrary DLL / JS execution
        "installutil",       // AppLocker bypass via .NET assembly
        "regasm",            // .NET COM registration abuse
        "regsvcs",           // same as regasm
        "msbuild",           // inline task execution for arbitrary .NET code
        "odbcconf",          // DLL registration abuse
        "hh",                // HTML Help — loads arbitrary CHM / JS
        "forfiles",          // arbitrary command via /c
        "pcalua",            // Program Compatibility Assistant bypass
        "bitsadmin",         // download arbitrary files
        "desktopimgdownldr", // download files to disk
        "esentutl",          // copy locked files for exfil
        "expand",            // expand cabinet from arbitrary paths
        "extrac32",          // same
        "mavinject",         // inject DLLs into running processes
        "msiexec",           // install arbitrary MSI payloads
        "presentationhost",  // execute XAML browser apps
        "replace",           // overwrite system files
        "wmic",              // execute arbitrary processes / scripts
        "xwizard",           // load arbitrary DLLs via COM
        "ieexec",            // download and execute from URL
        "makecab",           // archive exfil
        "curl",              // built-in Windows HTTP transfer utility
    };

    /// <summary>
    /// Reputable software publishers matched strictly by exact CN or O ONLY AFTER
    /// WinVerifyTrust confirms a cryptographically valid Authenticode signature.
    /// General-purpose coverage across OS, hardware, browsers, communication, VPN/mesh,
    /// cloud/productivity, developer tools, and gaming ecosystems.
    /// </summary>
    private static readonly HashSet<string> TrustedPublishers = new(StringComparer.OrdinalIgnoreCase)
    {
        // Operating System & Core Hardware / OEM / Peripherals
        "Microsoft Corporation",
        "Microsoft Windows",
        "Microsoft Windows Publisher",
        "Microsoft Windows Hardware Compatibility Publisher",
        "Microsoft 3rd Party Application Component",
        "Google LLC",
        "Google Inc",
        "Apple Inc.",
        "Intel Corporation",
        "Intel(R) Software Development Products",
        "NVIDIA Corporation",
        "Advanced Micro Devices, Inc.",
        "Realtek Semiconductor Corp.",
        "Realtek Semiconductor, Corp.",
        "Logitech Inc",
        "Logitech",
        "Razer USA Ltd.",
        "Corsair Memory, Inc.",
        "Corsair Gaming, Inc.",
        "Elgato Systems GmbH",
        "SteelSeries ApS",
        "LIAN LI INDUSTRIAL CO., LTD.",
        "NZXT Inc.",
        "NZXT, Inc.",
        "GIGA-BYTE TECHNOLOGY CO., LTD.",
        "ASUSTeK Computer Inc.",
        "ASRock Incorporation",
        "Micro-Star International Co., Ltd.",
        "Cooler Master Technology Inc.",
        "Thermaltake Technology Co., Ltd.",
        "EVGA Corporation",
        "Samsung Electronics CO., LTD.",
        "Samsung Electronics Co., Ltd.",
        "Western Digital Technologies, Inc.",
        "Wacom Co., Ltd.",
        "Synaptics Incorporated",
        "Dell Inc",
        "Dell Technologies Inc.",
        "HP Inc.",
        "Lenovo",

        // Browsers
        "Mozilla Corporation",
        "Brave Software, Inc.",
        "Opera Norway AS",
        "Opera Software AS",
        "Vivaldi Technologies AS",
        "The Browser Company of New York Inc.",

        // Communication & Collaboration
        "Discord Inc.",
        "Slack Technologies, LLC",
        "Slack Technologies, Inc.",
        "Zoom Video Communications, Inc.",
        "Zoom Communications, Inc.",
        "Telegram FZ-LLC",
        "Signal Messenger, LLC",
        "WhatsApp LLC",
        "Meta Platforms, Inc.",
        "TeamSpeak Systems GmbH",

        // VPN, Mesh & Network Security
        "Proton AG",
        "Tailscale Inc.",
        "Mullvad VPN AB",
        "OpenVPN Inc",
        "OpenVPN Technologies, Inc.",
        "WireGuard LLC",
        "Cloudflare, Inc.",
        "Cloudflare Inc.",
        "Tefincom S.A.",
        "Nord Security",
        "Surfshark B.V.",
        "Express VPN International Ltd.",
        "Private Internet Access, Inc.",
        "ZeroTier, Inc.",
        "Cisco Systems, Inc.",
        "Palo Alto Networks",
        "Fortinet, Inc.",

        // Cloud Sync, Productivity, Security & Media
        "Dropbox, Inc.",
        "Nextcloud GmbH",
        "Synology Inc.",
        "Notion Labs, Inc.",
        "Dynalist Inc.",
        "Adobe Inc.",
        "Adobe Systems Incorporated",
        "AgileBits Inc.",
        "Bitwarden Inc.",
        "Spotify AB",
        "Spotify USA Inc.",
        "VideoLAN",
        "win.rar GmbH",

        // Developer Tools, Runtimes & AI Tooling
        "GitHub, Inc.",
        "JetBrains s.r.o.",
        "Docker Inc",
        "Docker, Inc.",
        "Canonical Group Limited",
        "Python Software Foundation",
        "OpenJS Foundation",
        "Node.js Foundation",
        "Sublime HQ Pty Ltd",
        "Postman, Inc.",
        "Anthropic, PBC",
        "OpenAI, L.L.C.",
        "OpenAI, Inc.",
        "Anysphere, Inc.",
        "Ollama",
        "Element Labs Inc.",

        // Gaming, Anti-Cheat & Streaming
        "Valve Corp.",
        "Valve",
        "Epic Games Inc.",
        "Epic Games, Inc.",
        "Riot Games, Inc.",
        "Blizzard Entertainment, Inc.",
        "Electronic Arts, Inc.",
        "Ubisoft",
        "Ubisoft Entertainment",
        "CD PROJEKT S.A.",
        "GOG sp. z o.o.",
        "BattlEye Innovations e.K.",
        "EasyAntiCheat Oy",
        "EasyAntiCheat",
        "Hugh Bailey",
        "OBS Project",
        "FACEIT Limited"
    };

    private static readonly List<IPNetwork2> PrivateRanges = new()
    {
        // IPv4 non-public ranges
        IPNetwork2.Parse("0.0.0.0/8"),       // Unspecified
        IPNetwork2.Parse("10.0.0.0/8"),      // RFC 1918 Private
        IPNetwork2.Parse("100.64.0.0/10"),   // RFC 6598 Shared Address Space (CGNAT / mesh overlays)
        IPNetwork2.Parse("127.0.0.0/8"),     // Loopback
        IPNetwork2.Parse("169.254.0.0/16"),  // Link-local
        IPNetwork2.Parse("172.16.0.0/12"),   // RFC 1918 Private
        IPNetwork2.Parse("192.168.0.0/16"),  // RFC 1918 Private
        IPNetwork2.Parse("224.0.0.0/4"),     // Multicast
        IPNetwork2.Parse("240.0.0.0/4"),     // Reserved / Broadcast

        // IPv6 non-public ranges
        IPNetwork2.Parse("::/128"),          // Unspecified
        IPNetwork2.Parse("::1/128"),         // Loopback
        IPNetwork2.Parse("fc00::/7"),        // Unique Local Address (ULA)
        IPNetwork2.Parse("fe80::/10"),       // Link-local
        IPNetwork2.Parse("ff00::/8"),        // Multicast
    };

    public static string NormalizeProcessEntry(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            trimmed = trimmed[..^4];
        return trimmed;
    }

    public static string NormalizeDomainEntry(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.StartsWith("*.", StringComparison.Ordinal))
            trimmed = trimmed[2..];
        return trimmed.TrimStart('.');
    }

    private static void LoadDynamicWhitelists()
    {
        LoadDynamicWhitelist();
        LoadDynamicSafeDomains();
    }

    private static void LoadDynamicWhitelist()
    {
        if (!File.Exists(WhitelistPath))
        {
            _dynamicWhitelist = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            return;
        }

        var lines = ReadAllLinesWithRetry(WhitelistPath);
        if (lines == null) return;

        var next = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines)
        {
            var t = line.Trim();
            if (string.IsNullOrEmpty(t) || t.StartsWith('#')) continue;
            var normalized = NormalizeProcessEntry(t);
            if (!string.IsNullOrEmpty(normalized))
                next.Add(normalized);
        }

        _dynamicWhitelist = next;
    }

    private static void LoadDynamicSafeDomains()
    {
        if (!File.Exists(DomainWhitelistPath))
        {
            _dynamicSafeDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            return;
        }

        var lines = ReadAllLinesWithRetry(DomainWhitelistPath);
        if (lines == null) return;

        var next = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines)
        {
            var t = line.Trim();
            if (string.IsNullOrEmpty(t) || t.StartsWith('#')) continue;
            var normalized = NormalizeDomainEntry(t);
            if (!string.IsNullOrEmpty(normalized))
                next.Add(normalized);
        }

        _dynamicSafeDomains = next;
    }

    /// <summary>
    /// Reads a user-edited text file with short retries to tolerate brief write locks
    /// from editors such as Notepad.
    /// </summary>
    private static string[]? ReadAllLinesWithRetry(string path)
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                return File.ReadAllLines(path);
            }
            catch (IOException)
            {
                Thread.Sleep(50);
            }
            catch
            {
                return null;
            }
        }
        return null;
    }

    public static void AddToWhitelist(string processName)
    {
        var normalized = NormalizeProcessEntry(processName);
        if (string.IsNullOrEmpty(normalized)) return;

        if (_dynamicWhitelist.Contains(normalized)) return;

        var updated = new HashSet<string>(_dynamicWhitelist, StringComparer.OrdinalIgnoreCase) { normalized };
        _dynamicWhitelist = updated;

        try
        {
            Directory.CreateDirectory(AppSettings.DataDirectory);
            File.AppendAllLines(WhitelistPath, new[] { normalized });
        }
        catch
        {
            // Whitelist still applies for the current session even if disk write fails.
        }
    }

    public static void TrustDomain(string domain)
    {
        var normalized = NormalizeDomainEntry(domain);
        if (string.IsNullOrEmpty(normalized)) return;

        if (_dynamicSafeDomains.Contains(normalized)) return;

        var updated = new HashSet<string>(_dynamicSafeDomains, StringComparer.OrdinalIgnoreCase) { normalized };
        _dynamicSafeDomains = updated;

        try
        {
            Directory.CreateDirectory(AppSettings.DataDirectory);
            File.AppendAllLines(DomainWhitelistPath, new[] { normalized });
        }
        catch
        {
            // Domain trust still applies for the current session even if disk write fails.
        }
    }

    /// <summary>
    /// Clears per-process notification cooldowns (e.g., when the user switches notification mode).
    /// </summary>
    public void ResetNotificationCooldowns() => _notifyCooldown.Clear();

    private string GetCachedModulePath(int pid, Process process)
    {
        var now = DateTime.UtcNow;
        if (_moduleCache.TryGetValue(pid, out var cached) && cached.expiryUtc > now)
            return cached.path;

        string path = ResolveExecutablePath(pid, process);
        _moduleCache[pid] = (path, now.AddSeconds(60));
        return path;
    }

    /// <summary>
    /// Resolves a process's on-disk executable path using the least-privileged mechanism
    /// available so sandboxed subprocesses and LocalSystem services can still be verified:
    /// 1. OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) + QueryFullProcessImageName
    /// 2. WMI Win32_Service PathName lookup (readable non-elevated for Windows services)
    /// 3. Process.MainModule fallback
    /// </summary>
    public static string ResolveExecutablePath(int pid, Process? process = null)
    {
        // Tier 1: QueryFullProcessImageName requires only PROCESS_QUERY_LIMITED_INFORMATION
        // (succeeds on sandboxed Chromium/CefSharp/AppContainer processes where MainModule fails).
        IntPtr handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle != IntPtr.Zero)
        {
            try
            {
                var buffer = new StringBuilder(1024);
                int length = buffer.Capacity;
                if (QueryFullProcessImageName(handle, 0, buffer, ref length) && length > 0)
                    return buffer.ToString(0, length);
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        // Tier 2: Windows services running under SYSTEM deny OpenProcess in Limited Mode,
        // but Win32_Service.PathName is readable by standard users and identifies the exact binary.
        var servicePath = TryGetServiceExecutablePath(pid);
        if (!string.IsNullOrEmpty(servicePath))
            return servicePath;

        // Tier 3: Process.MainModule fallback.
        if (process != null)
        {
            try
            {
                return process.MainModule?.FileName ?? string.Empty;
            }
            catch
            {
                // Protected/PPL process inaccessible from current privilege level.
            }
        }

        return string.Empty;
    }

    private static string TryGetServiceExecutablePath(int pid)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                $"SELECT PathName FROM Win32_Service WHERE ProcessId = {pid}");
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    var raw = obj["PathName"]?.ToString();
                    var extracted = ExtractExecutableFromCommandLine(raw);
                    if (!string.IsNullOrEmpty(extracted))
                        return extracted;
                }
            }
        }
        catch
        {
            // WMI lookup optional; caller falls back gracefully.
        }

        return string.Empty;
    }

    /// <summary>
    /// Extracts the executable path from a Windows service command line (quoted or unquoted,
    /// with optional environment variables and arguments).
    /// </summary>
    public static string ExtractExecutableFromCommandLine(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return string.Empty;

        var expanded = Environment.ExpandEnvironmentVariables(commandLine.Trim());

        if (expanded.StartsWith('"'))
        {
            int closing = expanded.IndexOf('"', 1);
            if (closing > 1)
            {
                var quoted = expanded[1..closing].Trim();
                if (File.Exists(quoted))
                    return quoted;
            }
        }

        // Search for ".exe" boundary in unquoted paths that may contain spaces (e.g. Program Files).
        int searchIdx = 0;
        while (searchIdx < expanded.Length)
        {
            int exeIdx = expanded.IndexOf(".exe", searchIdx, StringComparison.OrdinalIgnoreCase);
            if (exeIdx < 0) break;

            int end = exeIdx + 4;
            if (end == expanded.Length || char.IsWhiteSpace(expanded[end]))
            {
                var candidate = expanded[..end].Trim().Trim('"');
                if (File.Exists(candidate))
                    return candidate;
            }

            searchIdx = end;
        }

        return File.Exists(expanded) ? expanded : string.Empty;
    }

    // --- P/Invoke: Process image path & GetExtendedTcpTable (IPv4 + IPv6) ---

    private const uint ProcessQueryLimitedInformation = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(IntPtr hProcess, int dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const uint ErrorInsufficientBuffer = 122;

    private enum TcpTableClass { TcpTableOwnerPidConnections = 4 }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcp6RowOwnerPid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucRemoteAddr;
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public uint dwOwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable, ref int dwOutBufLen, bool sort,
        int ipVersion, TcpTableClass tblClass, uint reserved);

    private static List<(int pid, string ip, int port)> GetActiveConnections()
    {
        var results = new List<(int, string, int)>();
        ReadTcpTable(AfInet, results);
        ReadTcpTable(AfInet6, results);
        return results;
    }

    private static void ReadTcpTable(int addressFamily, List<(int pid, string ip, int port)> results)
    {
        int bufferSize = 0;
        uint queryResult = GetExtendedTcpTable(
            IntPtr.Zero, ref bufferSize, false, addressFamily, TcpTableClass.TcpTableOwnerPidConnections, 0);

        if (bufferSize <= 4 || (queryResult != 0 && queryResult != ErrorInsufficientBuffer))
            return;

        // Retry up to 3 times if table grows between size probe and actual read.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
            try
            {
                uint status = GetExtendedTcpTable(
                    buffer, ref bufferSize, false, addressFamily, TcpTableClass.TcpTableOwnerPidConnections, 0);

                if (status == ErrorInsufficientBuffer)
                    continue;

                if (status != 0)
                    return;

                int numEntries = Marshal.ReadInt32(buffer);
                if (numEntries <= 0) return;

                IntPtr rowPtr = buffer + 4;
                if (addressFamily == AfInet)
                {
                    int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
                    for (int i = 0; i < numEntries; i++)
                    {
                        var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr + i * rowSize);
                        var ip = new IPAddress(BitConverter.GetBytes(row.dwRemoteAddr)).ToString();
                        int port = DecodeNetworkPort(row.dwRemotePort);
                        results.Add(((int)row.dwOwningPid, ip, port));
                    }
                }
                else
                {
                    int rowSize = Marshal.SizeOf<MibTcp6RowOwnerPid>();
                    for (int i = 0; i < numEntries; i++)
                    {
                        var row = Marshal.PtrToStructure<MibTcp6RowOwnerPid>(rowPtr + i * rowSize);
                        if (row.ucRemoteAddr == null || row.ucRemoteAddr.Length != 16) continue;
                        var ip = new IPAddress(row.ucRemoteAddr).ToString();
                        int port = DecodeNetworkPort(row.dwRemotePort);
                        results.Add(((int)row.dwOwningPid, ip, port));
                    }
                }

                return;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static int DecodeNetworkPort(uint rawPort)
    {
        ushort low = (ushort)(rawPort & 0xFFFF);
        return ((low & 0xFF) << 8) | (low >> 8);
    }

    public void Start()
    {
        if (_running) return;
        _running = true;
        _thread = new Thread(MonitorLoop) { IsBackground = true, Name = "ProcessMonitor" };
        _thread.Start();
    }

    public void Stop() => _running = false;

    private void MonitorLoop()
    {
        while (_running)
        {
            if (!_enabled)
            {
                Thread.Sleep(1000);
                continue;
            }

            try
            {
                var connections = GetActiveConnections();

                foreach (var conn in connections)
                {
                    if (!_running || !_enabled) break;
                    EvaluateConnection(conn.pid, conn.ip, conn.port);
                }

                PerformPeriodicCleanup();
            }
            catch (Exception ex)
            {
                LogAlert($"Monitor error: {ex.Message}");
            }

            Thread.Sleep(5000);
        }
    }

    private void EvaluateConnection(int pid, string remoteIp, int remotePort)
    {
        // Skip System Idle (0) and System kernel (4) pseudo-PIDs.
        if (pid <= 4) return;
        if (IsPrivateIp(remoteIp)) return;

        using var process = GetProcess(pid);
        if (process == null) return;

        string rawName;
        try
        {
            rawName = process.ProcessName.ToLowerInvariant();
        }
        catch
        {
            return;
        }

        string displayName = rawName;
        bool isLolBin = LolBins.Contains(rawName);
        string fullPath = GetCachedModulePath(pid, process);
        bool isSuspiciousPath = IsSuspiciousExecutablePath(fullPath);

        // Identify PowerShell script name for better audit visibility.
        if (rawName is "powershell" or "pwsh")
        {
            var scriptName = GetPowerShellScript(pid);
            if (!string.IsNullOrEmpty(scriptName))
                displayName = $"{rawName}: {scriptName}";
        }

        // 1. Explicit user whitelist (honors both exact displayName and base process name).
        if (_dynamicWhitelist.Contains(displayName) || _dynamicWhitelist.Contains(rawName))
            return;

        // 2. Cryptographic Authenticode signature check (WinVerifyTrust + catalog fallback).
        var sig = string.IsNullOrEmpty(fullPath)
            ? SignatureInfo.Unsigned
            : AuthenticodeVerifier.Verify(fullPath);

        bool isTrustedPublisher = sig.IsTrustedSignature && IsPublisherTrusted(sig);

        // 3. Protected Windows/PPL processes whose MainModule cannot be read (e.g., Limited Mode or PPL).
        //    Only honored when path is genuinely unreadable (never when readable in a suspicious location).
        bool isUnreadableProtectedSystem =
            string.IsNullOrEmpty(fullPath) && ProtectedSystemProcesses.Contains(rawName);

        bool isAuditOnly = false;
        if (!isSuspiciousPath)
        {
            if (isTrustedPublisher)
            {
                if (isLolBin)
                    isAuditOnly = true; // Log silently to alerts.log for forensic trail.
                else
                    return;             // Fully verified reputable software in clean path.
            }
            else if (isUnreadableProtectedSystem && !isLolBin)
            {
                return;
            }
        }

        // 4. Reverse DNS lookup (context only; also checked against user-trusted domains).
        string hostName = GetHostName(remoteIp);

        if (IsDomainTrusted(remoteIp, hostName))
            return;

        // 5. Log deduplication: same (process, IP, port) suppressed for 5 minutes.
        var now = DateTime.UtcNow;
        var logKey = $"{displayName}:{remoteIp}:{remotePort}";
        if (_logDedup.TryGetValue(logKey, out var lastLogged) && (now - lastLogged).TotalMinutes < 5)
            return;

        _logDedup[logKey] = now;

        var tags = new StringBuilder();
        if (isSuspiciousPath) tags.Append(" [SUSPICIOUS PATH]");
        if (isLolBin) tags.Append(" [LOLBIN]");
        if (!sig.IsTrustedSignature && !string.IsNullOrEmpty(sig.DisplayPublisher))
            tags.Append(" [INVALID SIGNATURE]");

        string hostSuffix = string.IsNullOrEmpty(hostName) ? string.Empty : $" ({hostName})";

        if (isAuditOnly)
        {
            LogAlert($"[AUDIT] TCP {displayName} -> {remoteIp}:{remotePort}{hostSuffix}{tags} (Signed LOLBin)");
            return;
        }

        LogAlert($"ALERT: TCP {displayName} -> {remoteIp}:{remotePort}{hostSuffix}{tags}");

        bool shouldNotify = ShouldShowNotification(displayName, now);
        OnSuspiciousConnection?.Invoke(new SuspiciousConnectionEvent(
            ProcessName: displayName,
            RemoteIp: remoteIp,
            HostName: hostName,
            RemotePort: remotePort,
            Publisher: sig.DisplayPublisher,
            IsSignatureValid: sig.IsTrustedSignature,
            IsSuspiciousPath: isSuspiciousPath,
            IsLolBin: isLolBin,
            ShouldNotify: shouldNotify));
    }

    private bool ShouldShowNotification(string processKey, DateTime nowUtc)
    {
        var mode = _notificationMode;
        if (mode == AlertNotificationMode.AuditOnly)
            return false;

        if (_notifyCooldown.TryGetValue(processKey, out var lastNotified))
        {
            if (mode == AlertNotificationMode.OncePerSession)
                return false;

            double cooldownMinutes = mode == AlertNotificationMode.Frequent ? 5.0 : 15.0;
            if ((nowUtc - lastNotified).TotalMinutes < cooldownMinutes)
                return false;
        }

        _notifyCooldown[processKey] = nowUtc;
        return true;
    }

    private static bool IsPublisherTrusted(SignatureInfo sig)
    {
        if (!sig.IsTrustedSignature) return false;
        if (!string.IsNullOrEmpty(sig.CommonName) && TrustedPublishers.Contains(sig.CommonName))
            return true;
        if (!string.IsNullOrEmpty(sig.Organization) && TrustedPublishers.Contains(sig.Organization))
            return true;
        return false;
    }

    private static bool IsSuspiciousExecutablePath(string fullPath)
    {
        if (string.IsNullOrEmpty(fullPath)) return false;

        return fullPath.Contains("\\Temp\\", StringComparison.OrdinalIgnoreCase)
            || fullPath.Contains("\\AppData\\Local\\Temp\\", StringComparison.OrdinalIgnoreCase)
            || fullPath.Contains("\\Users\\Public\\", StringComparison.OrdinalIgnoreCase)
            || fullPath.Contains(":\\Windows\\Temp\\", StringComparison.OrdinalIgnoreCase)
            || fullPath.Contains("\\ProgramData\\Temp\\", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsDomainTrusted(string remoteIp, string hostName)
    {
        var trusted = _dynamicSafeDomains;
        if (trusted.Count == 0) return false;

        if (trusted.Contains(remoteIp)) return true;
        if (string.IsNullOrEmpty(hostName)) return false;

        if (trusted.Contains(hostName)) return true;

        // Suffix matching: "example.com" in user-domains.txt also trusts "api.example.com".
        foreach (var entry in trusted)
        {
            if (hostName.EndsWith("." + entry, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private void PerformPeriodicCleanup()
    {
        var now = DateTime.UtcNow;

        if ((now - _lastDnsCleanup).TotalHours > 1)
        {
            foreach (var k in _dnsCache.Where(kvp => kvp.Value.expiryUtc < now).Select(kvp => kvp.Key).ToList())
                _dnsCache.TryRemove(k, out _);
            _lastDnsCleanup = now;
        }

        if ((now - _lastDedupCleanup).TotalHours > 1)
        {
            var cutoff = now.AddHours(-1);
            foreach (var k in _logDedup.Where(kvp => kvp.Value < cutoff).Select(kvp => kvp.Key).ToList())
                _logDedup.TryRemove(k, out _);
            _lastDedupCleanup = now;
        }

        if ((now - _lastModuleCacheCleanup).TotalMinutes > 10)
        {
            foreach (var k in _moduleCache.Where(kvp => kvp.Value.expiryUtc < now).Select(kvp => kvp.Key).ToList())
                _moduleCache.TryRemove(k, out _);
            _lastModuleCacheCleanup = now;
        }
    }

    private string GetHostName(string ip)
    {
        var now = DateTime.UtcNow;
        if (_dnsCache.TryGetValue(ip, out var cached) && cached.expiryUtc > now)
            return cached.host;

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500));
            var entry = Dns.GetHostEntryAsync(ip, cts.Token).GetAwaiter().GetResult();
            var host = entry.HostName ?? string.Empty;
            _dnsCache[ip] = (host, now.AddHours(1));
            return host;
        }
        catch
        {
            _dnsCache[ip] = (string.Empty, now.AddMinutes(10));
            return string.Empty;
        }
    }

    private static Process? GetProcess(int pid)
    {
        if (pid <= 0) return null;
        try { return Process.GetProcessById(pid); }
        catch { return null; }
    }

    private static string? GetPowerShellScript(int pid)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                $"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {pid}");
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    var output = obj["CommandLine"]?.ToString() ?? string.Empty;
                    if (output.Contains(".ps1", StringComparison.OrdinalIgnoreCase))
                    {
                        var parts = output.Split(new[] { ' ', '"', '\'' }, StringSplitOptions.RemoveEmptyEntries);
                        return parts.FirstOrDefault(p => p.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase))
                            ?? "UnknownScript";
                    }
                }
            }
        }
        catch
        {
            // WMI query may fail if process exited or lacks permissions.
        }

        return null;
    }

    public static bool IsPrivateIp(string ipStr)
    {
        if (!IPAddress.TryParse(ipStr, out var ip)) return true;

        // Unwrap IPv4-mapped IPv6 addresses (::ffff:192.168.1.1) before range checks.
        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        if (IPAddress.IsLoopback(ip)) return true;

        foreach (var range in PrivateRanges)
        {
            if (range.Contains(ip))
                return true;
        }

        return false;
    }

    private static void LogAlert(string message)
    {
        try
        {
            Directory.CreateDirectory(AppSettings.DataDirectory);
            File.AppendAllText(LogPath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {message}{Environment.NewLine}");
            Debug.WriteLine(message);
        }
        catch
        {
            // Ignore log write failures to avoid disrupting the monitor loop.
        }
    }
}

/// <summary>
/// Lightweight CIDR subnet matcher supporting both IPv4 and IPv6 prefixes.
/// </summary>
public class IPNetwork2
{
    private readonly IPAddress _network;
    private readonly int _prefix;

    private IPNetwork2(IPAddress network, int prefix)
    {
        _network = network;
        _prefix = prefix;
    }

    public static IPNetwork2 Parse(string cidr)
    {
        var parts = cidr.Split('/');
        return new IPNetwork2(IPAddress.Parse(parts[0]), int.Parse(parts[1]));
    }

    public bool Contains(IPAddress address)
    {
        try
        {
            var net = _network.GetAddressBytes();
            var addr = address.GetAddressBytes();
            if (net.Length != addr.Length) return false;

            int full = _prefix / 8;
            int rem = _prefix % 8;

            for (int i = 0; i < full; i++)
            {
                if (net[i] != addr[i]) return false;
            }

            if (rem > 0)
            {
                var mask = (byte)(0xFF << (8 - rem));
                if ((net[full] & mask) != (addr[full] & mask)) return false;
            }

            return true;
        }
        catch
        {
            return false;
        }
    }
}

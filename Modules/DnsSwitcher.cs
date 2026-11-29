using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Win32;

namespace SekuraNetweaver.Modules;

/// <summary>
/// Manages locale-independent IPv4 DNS server switching via WMI while preserving
/// each physical adapter's original DNS configuration across restarts.
/// </summary>
public class DnsSwitcher
{
    public static readonly Dictionary<string, string[]> Providers = new()
    {
        { "Original",   Array.Empty<string>() },
        { "Cloudflare", new[] { "1.1.1.1", "1.0.0.1" } },
        { "Quad9",      new[] { "9.9.9.9", "149.112.112.112" } },
        { "Google",     new[] { "8.8.8.8", "8.8.4.4" } },
    };

    private sealed class OriginalDnsEntry
    {
        public string[] Servers { get; set; } = Array.Empty<string>();
        public bool IsDhcp { get; set; }
        public string CapturedAt { get; set; } = string.Empty;
    }

    private sealed record DnsConfig(string[] Servers, bool IsDnsDhcp);

    // Original DNS settings keyed by adapter GUID (SettingID), persisted so restarts
    // never mistake a switched preset (e.g. Cloudflare) for the user's true original.
    private Dictionary<string, OriginalDnsEntry> _originalDns = new(StringComparer.OrdinalIgnoreCase);

    public string CurrentProvider { get; private set; } = "Unknown";

    private static string ConfigPath => Path.Combine(AppSettings.DataDirectory, "original-dns.json");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    // Markers used alongside NetworkInterfaceType checks to exclude VPN tunnels
    // and hypervisor/virtual switches from DNS modifications.
    private static readonly string[] VirtualAndVpnMarkers =
    {
        "vpn", "wireguard", "wintun", "tailscale", "zerotier", "headscale", "netbird",
        "nebula", "openvpn", "proton", "nord", "mullvad", "surfshark", "windscribe",
        "expressvpn", "cyberghost", "cloudflarewarp", "warp", "anyconnect", "globalprotect",
        "fortinet", "checkpoint", "juniper", "citrix", "hamachi", "radmin",
        "tap-", "l2tp", "pptp", "sstp", "ikev2", "ipsec",
        "vethernet", "hyper-v", "vmware", "virtualbox", "wsl", "npcap", "teredo", "isatap"
    };

    public DnsSwitcher()
    {
        LoadPersistedOriginalDns();
        if (_originalDns.Count == 0)
        {
            CaptureAllCurrentDnsAsOriginal();
            SavePersistedOriginalDns();
        }
        CurrentProvider = DetectCurrentProvider();
    }

    /// <summary>
    /// Re-reads the active physical adapter's DNS configuration and updates CurrentProvider.
    /// </summary>
    public string RefreshCurrentProvider()
    {
        CurrentProvider = DetectCurrentProvider();
        return CurrentProvider;
    }

    /// <summary>
    /// Switches all active physical adapters to the specified provider preset,
    /// or restores each tracked adapter's original DNS configuration.
    /// </summary>
    public bool SwitchTo(string providerName)
    {
        if (!Providers.ContainsKey(providerName)) return false;

        var adapters = GetActiveAdapters();
        if (adapters.Count == 0) return false;

        if (string.Equals(providerName, "Original", StringComparison.OrdinalIgnoreCase))
        {
            bool anyFailed = false;
            bool anyRestored = false;
            bool anyUntrackedOnPreset = false;

            foreach (var adapter in adapters)
            {
                if (_originalDns.ContainsKey(adapter.settingId))
                {
                    if (RestoreOriginalDns(adapter.settingId))
                        anyRestored = true;
                    else
                        anyFailed = true;
                }
                else
                {
                    // Adapter was never switched by SekuraNetweaver. Only flag an error
                    // if it appears to be stuck on a managed preset with no saved backup.
                    var detected = DetectProviderForAdapter(adapter.settingId);
                    if (detected != "Original")
                        anyUntrackedOnPreset = true;
                }
            }

            CurrentProvider = DetectCurrentProvider();
            return !anyFailed && !anyUntrackedOnPreset && (anyRestored || CurrentProvider == "Original");
        }

        // Snapshot each untracked physical adapter's original DNS before mutating it.
        bool allSucceeded = true;
        foreach (var adapter in adapters)
        {
            EnsurePersistedOriginal(adapter.settingId);
            if (!SetDnsServersWmi(adapter.settingId, Providers[providerName]))
                allSucceeded = false;
        }

        SavePersistedOriginalDns();
        CurrentProvider = allSucceeded ? providerName : DetectCurrentProvider();
        return allSucceeded;
    }

    private void CaptureAllCurrentDnsAsOriginal()
    {
        foreach (var adapter in GetActiveAdapters())
        {
            var config = ReadDnsConfig(adapter.settingId);
            _originalDns[adapter.settingId] = new OriginalDnsEntry
            {
                Servers = config.Servers,
                IsDhcp = config.IsDnsDhcp,
                CapturedAt = DateTime.UtcNow.ToString("o")
            };
        }
    }

    private void EnsurePersistedOriginal(string settingId)
    {
        if (_originalDns.ContainsKey(settingId)) return;

        var config = ReadDnsConfig(settingId);
        _originalDns[settingId] = new OriginalDnsEntry
        {
            Servers = config.Servers,
            IsDhcp = config.IsDnsDhcp,
            CapturedAt = DateTime.UtcNow.ToString("o")
        };
    }

    private bool RestoreOriginalDns(string settingId)
    {
        if (!_originalDns.TryGetValue(settingId, out var entry)) return false;
        return SetDnsServersWmi(settingId, entry.IsDhcp ? null : entry.Servers);
    }

    private void LoadPersistedOriginalDns()
    {
        try
        {
            if (!File.Exists(ConfigPath)) return;
            var json = File.ReadAllText(ConfigPath);
            if (string.IsNullOrWhiteSpace(json)) return;

            var loaded = JsonSerializer.Deserialize<Dictionary<string, OriginalDnsEntry>>(json, JsonOptions);
            if (loaded != null)
                _originalDns = new Dictionary<string, OriginalDnsEntry>(loaded, StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            // Ignore unreadable backup file; fresh capture will occur if dictionary remains empty.
        }
    }

    private void SavePersistedOriginalDns()
    {
        try
        {
            Directory.CreateDirectory(AppSettings.DataDirectory);
            var tempPath = ConfigPath + ".tmp";
            File.WriteAllText(tempPath, JsonSerializer.Serialize(_originalDns, JsonOptions));
            File.Move(tempPath, ConfigPath, overwrite: true);
        }
        catch
        {
            // Backup remains in memory for the current session even if disk write fails.
        }
    }

    /// <summary>
    /// Reads an adapter's IPv4 DNS servers and accurately determines whether DNS
    /// (not merely the IP address) is DHCP-assigned or statically configured.
    /// </summary>
    private static DnsConfig ReadDnsConfig(string settingId)
    {
        var nic = NetworkInterface.GetAllNetworkInterfaces()
            .FirstOrDefault(n => string.Equals(n.Id, settingId, StringComparison.OrdinalIgnoreCase));

        if (nic == null) return new DnsConfig(Array.Empty<string>(), true);

        var activeServers = nic.GetIPProperties().DnsAddresses
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
            .Select(a => a.ToString())
            .ToArray();

        // Check TCP/IP interface registry key for static NameServer override.
        // Win32_NetworkAdapterConfiguration.DHCPEnabled only reflects IPv4 IP DHCP,
        // NOT whether custom static DNS servers were configured on top of a DHCP IP.
        if (TryReadStaticDnsFromRegistry(settingId, out var staticServers))
        {
            bool isDnsDhcp = staticServers.Length == 0;
            return new DnsConfig(isDnsDhcp ? activeServers : staticServers, isDnsDhcp);
        }

        // Fallback if registry key is unavailable.
        return new DnsConfig(activeServers, IsIpDhcpEnabledWmi(settingId));
    }

    private static bool TryReadStaticDnsFromRegistry(string settingId, out string[] staticServers)
    {
        staticServers = Array.Empty<string>();
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                $@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{settingId}");
            if (key == null) return false;

            var nameServer = key.GetValue("NameServer") as string;
            if (string.IsNullOrWhiteSpace(nameServer))
            {
                staticServers = Array.Empty<string>();
                return true;
            }

            staticServers = nameServer
                .Split(new[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsIpDhcpEnabledWmi(string settingId)
    {
        if (!Guid.TryParse(settingId, out _)) return false;

        try
        {
            using var searcher = new ManagementObjectSearcher(
                $"SELECT DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE SettingID = '{settingId}'");
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    return (bool)(obj["DHCPEnabled"] ?? false);
                }
            }
        }
        catch
        {
            // Fall back safely.
        }

        return false;
    }

    /// <summary>
    /// Updates DNS servers via WMI Win32_NetworkAdapterConfiguration.
    /// Pass null or an empty array to restore DHCP-assigned DNS.
    /// Returns true only when WMI explicitly reports return code 0 (success) or 1 (success, reboot required).
    /// </summary>
    private static bool SetDnsServersWmi(string settingId, string[]? servers)
    {
        if (!Guid.TryParse(settingId, out _)) return false;

        try
        {
            using var searcher = new ManagementObjectSearcher(
                $"SELECT * FROM Win32_NetworkAdapterConfiguration WHERE SettingID = '{settingId}'");
            using var results = searcher.Get();

            bool applied = false;
            foreach (ManagementObject obj in results)
            {
                using (obj)
                {
                    var param = (servers == null || servers.Length == 0) ? null : servers;
                    var ret = obj.InvokeMethod("SetDNSServerSearchOrder", new object?[] { param });

                    uint rc = uint.MaxValue;
                    try
                    {
                        if (ret is ManagementBaseObject mbo && mbo["ReturnValue"] != null)
                            rc = Convert.ToUInt32(mbo["ReturnValue"]);
                        else if (ret != null)
                            rc = Convert.ToUInt32(ret);
                    }
                    catch
                    {
                        rc = uint.MaxValue;
                    }

                    if (rc is 0 or 1)
                        applied = true;
                }
            }

            return applied;
        }
        catch
        {
            return false;
        }
    }

    private string DetectCurrentProvider()
    {
        var primary = GetActiveAdapters().FirstOrDefault();
        if (primary == default) return "Unknown";
        return DetectProviderForAdapter(primary.settingId);
    }

    private static string DetectProviderForAdapter(string settingId)
    {
        var config = ReadDnsConfig(settingId);
        foreach (var kvp in Providers)
        {
            if (kvp.Value.Length == 0) continue;
            if (kvp.Value.Intersect(config.Servers, StringComparer.OrdinalIgnoreCase).Any())
                return kvp.Key;
        }

        return "Original";
    }

    // IANA IF_TYPE_PROP_VIRTUAL (53): used on Windows by Wintun/WireGuard/Tailscale/VPN virtual drivers.
    private const int IfTypePropVirtual = 53;

    /// <summary>
    /// Returns true when the interface is a VPN tunnel, PPP link, proprietary virtual driver (IF_TYPE 53),
    /// or hypervisor/virtual switch whose DNS settings should not be overwritten by the host DNS switcher.
    /// </summary>
    public static bool IsVirtualOrVpnAdapter(NetworkInterface nic)
    {
        if (nic.NetworkInterfaceType is NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp)
            return true;

        if ((int)nic.NetworkInterfaceType == IfTypePropVirtual)
            return true;

        var text = $"{nic.Name} {nic.Description}";
        foreach (var marker in VirtualAndVpnMarkers)
        {
            if (text.Contains(marker, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    /// <summary>
    /// Alias preserved for compatibility with existing callers/tests.
    /// </summary>
    public static bool IsVpnLikeAdapter(NetworkInterface nic) => IsVirtualOrVpnAdapter(nic);

    private static List<(string name, string settingId)> GetActiveAdapters()
    {
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up
                     && n.NetworkInterfaceType != NetworkInterfaceType.Loopback
                     && n.GetIPProperties().GatewayAddresses.Count > 0
                     && !IsVirtualOrVpnAdapter(n))
            .Select(n => (n.Name, n.Id))
            .ToList();
    }
}

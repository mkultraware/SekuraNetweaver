using System;
using System.Linq;
using System.Net.NetworkInformation;
using ManagedNativeWifi;

namespace SekuraNetweaver.Modules;

/// <summary>
/// Inspects the active wireless or wired network connection and reports
/// its security posture without being misled by virtual VPN tunnel adapters.
/// </summary>
public class WifiAuditor
{
    public string GetStatus()
    {
        try
        {
            // Check active Wi-Fi connections first via Native Wi-Fi API.
            // Wrapped independently because desktop systems without WLAN AutoConfig (WlanSvc)
            // throw Win32 exceptions here and must still fall through to Ethernet detection.
            try
            {
                foreach (var interfaceInfo in NativeWifi.EnumerateInterfaces())
                {
                    var (result, connectionInfo) = NativeWifi.GetCurrentConnection(interfaceInfo.Id);
                    if (result == ActionResult.Success && connectionInfo != null)
                    {
                        var ssid = connectionInfo.Ssid.ToString();
                        var auth = connectionInfo.AuthenticationAlgorithm;
                        var cipher = connectionInfo.CipherAlgorithm;

                        var secLabel = GetSecurityLabel(auth, cipher);
                        var indicator = IsNetworkSafe(auth, cipher) ? "Protected" : "Insecure";
                        return $"{ssid} · {secLabel} ({indicator})";
                    }
                }
            }
            catch
            {
                // WLAN service unavailable or no wireless hardware — fall back to wired/VPN NIC inspection.
            }

            // Not on Wi-Fi — prefer active physical adapters over virtual VPN tunnels.
            var primaryPhysical = GetPrimaryInterface(excludeVirtualAndVpn: true);
            if (primaryPhysical != null)
            {
                return primaryPhysical.NetworkInterfaceType switch
                {
                    NetworkInterfaceType.Ethernet
                    or NetworkInterfaceType.GigabitEthernet
                    or NetworkInterfaceType.FastEthernetT => "Ethernet · Active",
                    _ => $"{primaryPhysical.Name} · Active"
                };
            }

            // Fall back to VPN/tunnel detection if no physical gateway adapter was matched.
            var fallbackNic = GetPrimaryInterface(excludeVirtualAndVpn: false);
            if (fallbackNic != null)
            {
                return DnsSwitcher.IsVirtualOrVpnAdapter(fallbackNic)
                    ? "VPN · Active"
                    : fallbackNic.Name;
            }

            return "Not connected";
        }
        catch
        {
            return "Unavailable";
        }
    }

    /// <summary>
    /// Returns a concise human-readable encryption label from the negotiated auth and cipher.
    /// </summary>
    private static string GetSecurityLabel(AuthenticationAlgorithm auth, CipherAlgorithm cipher)
    {
        string authStr = auth.ToString().ToUpperInvariant();
        string cipherStr = cipher.ToString().ToUpperInvariant();

        if (authStr.Contains("OPEN") && (cipherStr.Contains("NONE") || cipherStr == "0"))
            return "Open";

        if (authStr.Contains("WEP") || cipherStr.Contains("WEP"))
            return "WEP";

        if (authStr.Contains("WPA3") || authStr.Contains("SAE") || authStr.Contains("OWE"))
            return "WPA3/OWE";

        if (authStr.Contains("RSNA") || authStr.Contains("WPA2"))
            return cipherStr.Contains("CCMP") || cipherStr.Contains("AES") ? "WPA2" : "WPA2 (Weak Cipher)";

        if (authStr.Contains("WPA"))
            return "WPA";

        return authStr;
    }

    /// <summary>
    /// Returns true when the wireless network uses a modern encryption standard.
    /// Open, WEP, and legacy WPA/TKIP networks are flagged as insecure.
    /// </summary>
    private static bool IsNetworkSafe(AuthenticationAlgorithm auth, CipherAlgorithm cipher)
    {
        string authStr = auth.ToString().ToUpperInvariant();
        string cipherStr = cipher.ToString().ToUpperInvariant();

        if (authStr.Contains("OPEN") && (cipherStr.Contains("NONE") || cipherStr == "0")) return false;
        if (authStr.Contains("WEP") || cipherStr.Contains("WEP")) return false;
        if (authStr.Contains("WPA") && !authStr.Contains("WPA2") && !authStr.Contains("WPA3") && !authStr.Contains("RSNA")) return false;
        if (cipherStr.Contains("TKIP")) return false;

        return true;
    }

    private static NetworkInterface? GetPrimaryInterface(bool excludeVirtualAndVpn)
    {
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up
                     && n.NetworkInterfaceType != NetworkInterfaceType.Loopback
                     && n.GetIPProperties().GatewayAddresses.Count > 0
                     && (!excludeVirtualAndVpn || !DnsSwitcher.IsVirtualOrVpnAdapter(n)))
            .OrderByDescending(n => n.Speed)
            .FirstOrDefault();
    }
}

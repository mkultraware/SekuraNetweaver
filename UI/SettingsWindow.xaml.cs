using System;
using System.Diagnostics;
using System.Drawing;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using SekuraNetweaver.Modules;
using MediaColor = System.Windows.Media.Color;

namespace SekuraNetweaver.UI;

/// <summary>
/// Hardware-accelerated DirectWrite WPF Settings window with monochrome Scandinavian
/// minimalism and instant Light / Dark switching.
/// </summary>
public partial class SettingsWindow : Window
{
    private const string GitHubUrl = "https://github.com/mkultraware/SekuraNetweaver";
    private const string TwitterUrl = "https://x.com/mkultraware";

    private readonly AppSettings _settings;
    private readonly DnsSwitcher _dns;
    private readonly WifiAuditor _wifi;
    private readonly ProcessMonitor _monitor;
    private readonly Action _onOpenProcessWhitelist;
    private readonly Action _onOpenDomainWhitelist;
    private readonly Action _onOpenLogs;
    private readonly Action _onClearLogs;
    private readonly Action _onStateChanged;

    private bool _suppressEvents;

    private static readonly (AlertNotificationMode Mode, string Label)[] NotificationOptions =
    {
        (AlertNotificationMode.Balanced,       "Balanced · 15 min"),
        (AlertNotificationMode.Frequent,       "Frequent · 5 min"),
        (AlertNotificationMode.OncePerSession, "Once per session"),
        (AlertNotificationMode.AuditOnly,      "Silent · log only")
    };

    private static readonly (string Key, string Label)[] DnsOptions =
    {
        ("Original",   "Original"),
        ("Cloudflare", "Cloudflare · 1.1.1.1"),
        ("Quad9",      "Quad9 · 9.9.9.9"),
        ("Google",     "Google · 8.8.8.8")
    };

    public SettingsWindow(
        AppSettings settings,
        DnsSwitcher dns,
        WifiAuditor wifi,
        ProcessMonitor monitor,
        Icon appIcon,
        Action onOpenProcessWhitelist,
        Action onOpenDomainWhitelist,
        Action onOpenLogs,
        Action onClearLogs,
        Action onStateChanged)
    {
        _settings = settings;
        _dns = dns;
        _wifi = wifi;
        _monitor = monitor;
        _onOpenProcessWhitelist = onOpenProcessWhitelist;
        _onOpenDomainWhitelist = onOpenDomainWhitelist;
        _onOpenLogs = onOpenLogs;
        _onClearLogs = onClearLogs;
        _onStateChanged = onStateChanged;

        InitializeComponent();
        LoadIcons(appIcon);
        PopulateStaticControls();
        ApplyTheme();
        RefreshLiveState();
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        ApplyImmersiveTitleBar(_settings.Theme == AppTheme.Dark);
    }

    /// <summary>
    /// Refreshes displayed monitoring state, active network readout, and current DNS provider.
    /// </summary>
    public void RefreshLiveState()
    {
        _suppressEvents = true;
        try
        {
            MonitorOnRadio.IsChecked = _monitor.Enabled;
            MonitorOffRadio.IsChecked = !_monitor.Enabled;

            for (int i = 0; i < NotificationOptions.Length; i++)
            {
                if (NotificationOptions[i].Mode == _monitor.NotificationMode)
                {
                    NotifyCombo.SelectedIndex = i;
                    break;
                }
            }

            string currentDns = _dns.RefreshCurrentProvider();
            DnsReadoutText.Text = $"DNS: {currentDns}";

            int dnsIndex = 0;
            for (int i = 0; i < DnsOptions.Length; i++)
            {
                if (string.Equals(DnsOptions[i].Key, currentDns, StringComparison.OrdinalIgnoreCase))
                {
                    dnsIndex = i;
                    break;
                }
            }
            DnsCombo.SelectedIndex = dnsIndex;

            string netStatus = _wifi.GetStatus();
            NetworkText.Text = netStatus;
            NetworkText.ToolTip = netStatus;

            PrivilegeText.Text = Program.IsAdministrator ? "Elevated" : "Limited mode";
            PrivilegeDot.Fill = (SolidColorBrush)Resources[Program.IsAdministrator ? "StatusOkBrush" : "StatusWarnBrush"];
        }
        finally
        {
            _suppressEvents = false;
        }
    }

    private void LoadIcons(Icon appIcon)
    {
        try
        {
            var source = Imaging.CreateBitmapSourceFromHIcon(
                appIcon.Handle,
                Int32Rect.Empty,
                BitmapSizeOptions.FromEmptyOptions());
            source.Freeze();
            Icon = source;
            AppIconImage.Source = source;
        }
        catch
        {
            // Keep clean layout if icon conversion fails.
        }
    }

    private void PopulateStaticControls()
    {
        var ver = Assembly.GetExecutingAssembly().GetName().Version;
        VersionText.Text = ver != null ? $"v{ver.Major}.{ver.Minor}.{ver.Build}" : "v1.4.4";

        _suppressEvents = true;
        try
        {
            foreach (var opt in NotificationOptions)
                NotifyCombo.Items.Add(opt.Label);

            foreach (var opt in DnsOptions)
                DnsCombo.Items.Add(opt.Label);
        }
        finally
        {
            _suppressEvents = false;
        }
    }

    private void ApplyTheme()
    {
        bool dark = _settings.Theme == AppTheme.Dark;

        SetBrush("CanvasBrush",       dark ? "#111111" : "#FAFAFA");
        SetBrush("ControlBgBrush",    dark ? "#171717" : "#FFFFFF");
        SetBrush("ControlHoverBrush", dark ? "#202020" : "#F0F0EE");
        SetBrush("BorderBrush",       dark ? "#282828" : "#E0E0DC");
        SetBrush("BorderHoverBrush",  dark ? "#464646" : "#B4B4B0");
        SetBrush("HairlineBrush",     dark ? "#222222" : "#E8E8E5");
        SetBrush("InkPrimaryBrush",   dark ? "#F2F2F0" : "#111111");
        SetBrush("InkSecondaryBrush", dark ? "#8E8E8A" : "#646462");
        SetBrush("InkMutedBrush",     dark ? "#5C5C58" : "#969692");
        SetBrush("AccentBrush",       dark ? "#F2F2F0" : "#111111");
        SetBrush("AccentInkBrush",    dark ? "#111111" : "#FAFAFA");
        SetBrush("StatusOkBrush",     dark ? "#4CA978" : "#1F6F4A");
        SetBrush("StatusWarnBrush",   dark ? "#D99B38" : "#A15C07");

        // Highlight active theme button quietly via weight + ink contrast.
        LightModeBtn.Foreground = (SolidColorBrush)Resources[!dark ? "InkPrimaryBrush" : "InkMutedBrush"];
        LightModeBtn.FontWeight = !dark ? FontWeights.SemiBold : FontWeights.Normal;
        DarkModeBtn.Foreground = (SolidColorBrush)Resources[dark ? "InkPrimaryBrush" : "InkMutedBrush"];
        DarkModeBtn.FontWeight = dark ? FontWeights.SemiBold : FontWeights.Normal;

        PrivilegeDot.Fill = (SolidColorBrush)Resources[Program.IsAdministrator ? "StatusOkBrush" : "StatusWarnBrush"];
        DnsCaptionText.Foreground = (SolidColorBrush)Resources["InkSecondaryBrush"];

        if (IsLoaded)
            ApplyImmersiveTitleBar(dark);
    }

    private void SetBrush(string key, string hex)
    {
        var color = (MediaColor)System.Windows.Media.ColorConverter.ConvertFromString(hex);
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        Resources[key] = brush;
    }

    private void OnLightModeClick(object sender, RoutedEventArgs e)
    {
        if (_settings.Theme == AppTheme.Light) return;
        _settings.Theme = AppTheme.Light;
        _settings.Save();
        ApplyTheme();
    }

    private void OnDarkModeClick(object sender, RoutedEventArgs e)
    {
        if (_settings.Theme == AppTheme.Dark) return;
        _settings.Theme = AppTheme.Dark;
        _settings.Save();
        ApplyTheme();
    }

    private void OnMonitorToggleChanged(object sender, RoutedEventArgs e)
    {
        if (_suppressEvents) return;
        bool enabled = MonitorOnRadio.IsChecked == true;
        if (_monitor.Enabled == enabled) return;

        _monitor.Enabled = enabled;
        _settings.MonitorEnabled = enabled;
        _settings.Save();
        _onStateChanged();
    }

    private void OnNotificationSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressEvents || NotifyCombo.SelectedIndex < 0) return;
        var mode = NotificationOptions[NotifyCombo.SelectedIndex].Mode;
        _monitor.NotificationMode = mode;
        _monitor.ResetNotificationCooldowns();
        _settings.NotificationMode = mode;
        _settings.Save();
    }

    private void OnDnsSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressEvents || DnsCombo.SelectedIndex < 0) return;
        var selected = DnsOptions[DnsCombo.SelectedIndex];
        bool ok = _dns.SwitchTo(selected.Key);

        if (ok)
        {
            DnsCaptionText.Text = $"Switched to {selected.Key}";
            DnsCaptionText.Foreground = (SolidColorBrush)Resources["StatusOkBrush"];
            DnsReadoutText.Text = $"DNS: {_dns.CurrentProvider}";
        }
        else
        {
            DnsCaptionText.Text = Program.IsAdministrator
                ? "Switch failed — check active physical adapter"
                : "Administrator privileges required to switch DNS";
            DnsCaptionText.Foreground = (SolidColorBrush)Resources["StatusWarnBrush"];
            RefreshLiveState();
        }

        _onStateChanged();
    }

    private void OnOpenWhitelistClick(object sender, RoutedEventArgs e) => _onOpenProcessWhitelist();
    private void OnOpenDomainsClick(object sender, RoutedEventArgs e) => _onOpenDomainWhitelist();
    private void OnOpenLogsClick(object sender, RoutedEventArgs e) => _onOpenLogs();
    private void OnClearLogsClick(object sender, RoutedEventArgs e) => _onClearLogs();
    private void OnGitHubClick(object sender, RoutedEventArgs e) => OpenUrl(GitHubUrl);
    private void OnTwitterClick(object sender, RoutedEventArgs e) => OpenUrl(TwitterUrl);

    private static void OpenUrl(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch
        {
            // Ignore browser launch errors cleanly.
        }
    }

    // --- Native Windows 10/11 Immersive Dark Title Bar ---

    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaUseImmersiveDarkModeLegacy = 19;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    private void ApplyImmersiveTitleBar(bool dark)
    {
        try
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd == IntPtr.Zero) return;

            int useDark = dark ? 1 : 0;
            if (DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref useDark, sizeof(int)) != 0)
                DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkModeLegacy, ref useDark, sizeof(int));
        }
        catch
        {
            // Non-critical on older Windows builds.
        }
    }
}

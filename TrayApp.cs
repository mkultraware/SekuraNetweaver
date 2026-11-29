using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;
using System.Windows.Forms.Integration;
using SekuraNetweaver.Modules;
using SekuraNetweaver.UI;

namespace SekuraNetweaver;

/// <summary>
/// Application context owning the system tray icon, dynamic context menu,
/// background process monitor, DNS switcher, and single-instance Settings window.
/// </summary>
public class TrayApp : ApplicationContext
{
    private readonly AppSettings _settings;
    private readonly DnsSwitcher _dns;
    private readonly WifiAuditor _wifi;
    private readonly ProcessMonitor _process;
    private readonly Icon _appIcon;
    private readonly NotifyIcon _tray;
    private readonly ContextMenuStrip _menu;
    private readonly SynchronizationContext? _syncContext;

    private SettingsWindow? _settingsWindow;
    private string? _lastSuspiciousProcess;

    public TrayApp()
    {
        _settings = AppSettings.Load();
        _dns = new DnsSwitcher();
        _wifi = new WifiAuditor();
        _process = new ProcessMonitor
        {
            Enabled = _settings.MonitorEnabled,
            NotificationMode = _settings.NotificationMode
        };

        _appIcon = LoadAppIcon();

        // Single reusable menu prevents GDI handle leaks and refreshes live state on every right-click.
        _menu = new ContextMenuStrip();
        _menu.Opening += (_, _) => PopulateMenu();
        PopulateMenu();

        // Capturing SynchronizationContext after constructing ContextMenuStrip guarantees
        // WindowsFormsSynchronizationContext is installed on this UI thread.
        _syncContext = SynchronizationContext.Current;

        _tray = new NotifyIcon
        {
            Icon = _appIcon,
            Visible = true,
            Text = "SekuraNetweaver",
            ContextMenuStrip = _menu
        };
        _tray.DoubleClick += (_, _) => ShowSettings();

        _process.OnSuspiciousConnection += OnSuspiciousConnection;
        _process.Start();
    }

    private static string? GetIconPath()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "Assets", "icon.ico"),
            Path.Combine(AppContext.BaseDirectory, "icon.ico"),
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Assets", "icon.ico"),
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    private static Icon LoadAppIcon()
    {
        var path = GetIconPath();
        if (!string.IsNullOrEmpty(path))
        {
            try { return new Icon(path); }
            catch { /* Fall back to system application icon. */ }
        }
        return (Icon)SystemIcons.Application.Clone();
    }

    private void PopulateMenu()
    {
        // Dispose removed items cleanly so repeated menu opens do not leak handles.
        while (_menu.Items.Count > 0)
        {
            var old = _menu.Items[0];
            _menu.Items.RemoveAt(0);
            old.Dispose();
        }

        // --- Live Network Status ---
        var wifiStatus = _wifi.GetStatus();
        _menu.Items.Add(new ToolStripMenuItem($"Network: {wifiStatus}") { Enabled = false });
        _menu.Items.Add(new ToolStripSeparator());

        // --- DNS ---
        var currentDns = _dns.RefreshCurrentProvider();
        var dnsMenu = new ToolStripMenuItem($"DNS ({currentDns})");
        foreach (var provider in DnsSwitcher.Providers)
        {
            var key = provider.Key;
            var item = new ToolStripMenuItem(key)
            {
                Checked = string.Equals(currentDns, key, StringComparison.OrdinalIgnoreCase)
            };
            item.Click += (_, _) => SwitchDns(key);
            dnsMenu.DropDownItems.Add(item);
        }
        _menu.Items.Add(dnsMenu);
        _menu.Items.Add(new ToolStripSeparator());

        // --- Process Monitor Toggle ---
        var monitorLabel = _process.Enabled ? "Process Monitor: On" : "Process Monitor: Off";
        var monitorToggle = new ToolStripMenuItem(monitorLabel) { Checked = _process.Enabled };
        monitorToggle.Click += (_, _) =>
        {
            _process.Enabled = !_process.Enabled;
            _settings.MonitorEnabled = _process.Enabled;
            _settings.Save();
            _settingsWindow?.RefreshLiveState();
        };
        _menu.Items.Add(monitorToggle);
        _menu.Items.Add(new ToolStripSeparator());

        // --- Quick Whitelist & Files ---
        if (!string.IsNullOrEmpty(_lastSuspiciousProcess))
        {
            var processToWhitelist = _lastSuspiciousProcess;
            var quickWhitelist = new ToolStripMenuItem($"Whitelist {processToWhitelist}");
            quickWhitelist.Click += (_, _) =>
            {
                ProcessMonitor.AddToWhitelist(processToWhitelist);
                _lastSuspiciousProcess = null;
                _tray.ShowBalloonTip(2500, "SekuraNetweaver",
                    $"Added '{processToWhitelist}' to your process whitelist.", ToolTipIcon.Info);
            };
            _menu.Items.Add(quickWhitelist);
        }

        var whitelistItem = new ToolStripMenuItem("Edit Whitelist");
        whitelistItem.Click += (_, _) => OpenProcessWhitelist();
        _menu.Items.Add(whitelistItem);

        var logsItem = new ToolStripMenuItem("Open Logs");
        logsItem.Click += (_, _) => OpenLogs();
        _menu.Items.Add(logsItem);

        var clearLogsItem = new ToolStripMenuItem("Clear Logs");
        clearLogsItem.Click += (_, _) => ClearLogs();
        _menu.Items.Add(clearLogsItem);

        _menu.Items.Add(new ToolStripSeparator());

        // --- Settings ---
        var settingsItem = new ToolStripMenuItem("Settings");
        settingsItem.Click += (_, _) => ShowSettings();
        _menu.Items.Add(settingsItem);

        // --- Quit ---
        var quitItem = new ToolStripMenuItem("Quit");
        quitItem.Click += (_, _) => ExitApp();
        _menu.Items.Add(quitItem);
    }

    private void SwitchDns(string providerName)
    {
        bool ok = _dns.SwitchTo(providerName);
        _settingsWindow?.RefreshLiveState();

        if (ok)
        {
            _tray.ShowBalloonTip(3000, "SekuraNetweaver", $"DNS switched to {providerName}.", ToolTipIcon.Info);
        }
        else
        {
            _tray.ShowBalloonTip(6000, "SekuraNetweaver",
                $"Could not switch DNS to {providerName}. Check administrator privileges and active adapters.",
                ToolTipIcon.Warning);
        }
    }

    private void OnSuspiciousConnection(SuspiciousConnectionEvent alert)
    {
        if (_syncContext != null)
            _syncContext.Post(_ => PresentSuspicious(alert), null);
        else
            PresentSuspicious(alert);
    }

    private void PresentSuspicious(SuspiciousConnectionEvent alert)
    {
        _lastSuspiciousProcess = alert.ProcessName;

        if (!alert.ShouldNotify)
            return;

        string displayHost = string.IsNullOrEmpty(alert.HostName)
            ? alert.RemoteIp
            : $"{alert.HostName} ({alert.RemoteIp})";

        string portInfo = alert.RemotePort > 0 ? $" on TCP port {alert.RemotePort}" : string.Empty;

        string publisherInfo;
        if (alert.IsSignatureValid && !string.IsNullOrEmpty(alert.Publisher))
            publisherInfo = $"\n\nPublisher: {alert.Publisher} (Verified)";
        else if (!string.IsNullOrEmpty(alert.Publisher))
            publisherInfo = $"\n\nPublisher: {alert.Publisher} (Unverified Signature)";
        else
            publisherInfo = "\n\nPublisher: Unknown (Not Signed)";

        _tray.ShowBalloonTip(
            5000,
            "Untrusted Connection",
            $"{alert.ProcessName} connected to {displayHost}{portInfo}.{publisherInfo}\n\nLogged for review. Right-click the tray icon to whitelist.",
            ToolTipIcon.Warning);
    }

    private void OpenLogs()
    {
        Directory.CreateDirectory(AppSettings.DataDirectory);
        if (!File.Exists(ProcessMonitor.LogPath))
            File.Create(ProcessMonitor.LogPath).Dispose();

        OpenInNotepad(ProcessMonitor.LogPath);
    }

    private void ClearLogs()
    {
        var result = MessageBox.Show(
            "Clear all recorded alerts from alerts.log? This cannot be undone.",
            "Clear Logs",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question);

        if (result != DialogResult.Yes) return;

        try
        {
            Directory.CreateDirectory(AppSettings.DataDirectory);
            File.WriteAllText(ProcessMonitor.LogPath, string.Empty);
            _tray.ShowBalloonTip(2000, "SekuraNetweaver", "Logs cleared.", ToolTipIcon.Info);
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not clear logs: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void OpenProcessWhitelist()
    {
        Directory.CreateDirectory(AppSettings.DataDirectory);
        if (!File.Exists(ProcessMonitor.WhitelistPath))
        {
            File.WriteAllText(
                ProcessMonitor.WhitelistPath,
                "# Process names to whitelist, one per line (with or without .exe)\r\n# Example: myapp\r\n");
        }

        OpenInNotepad(ProcessMonitor.WhitelistPath);
    }

    private void OpenDomainWhitelist()
    {
        Directory.CreateDirectory(AppSettings.DataDirectory);
        if (!File.Exists(ProcessMonitor.DomainWhitelistPath))
        {
            File.WriteAllText(
                ProcessMonitor.DomainWhitelistPath,
                "# Trusted domains or IPs, one per line (subdomains match automatically)\r\n# Example: example.com\r\n");
        }

        OpenInNotepad(ProcessMonitor.DomainWhitelistPath);
    }

    private static void OpenInNotepad(string filePath)
    {
        try
        {
            Process.Start(new ProcessStartInfo("notepad.exe", $"\"{filePath}\"") { UseShellExecute = true });
        }
        catch
        {
            // Ignore editor launch failures.
        }
    }

    private void ShowSettings()
    {
        if (_settingsWindow != null)
        {
            _settingsWindow.RefreshLiveState();
            if (_settingsWindow.WindowState == System.Windows.WindowState.Minimized)
                _settingsWindow.WindowState = System.Windows.WindowState.Normal;
            _settingsWindow.Activate();
            return;
        }

        _settingsWindow = new SettingsWindow(
            settings: _settings,
            dns: _dns,
            wifi: _wifi,
            monitor: _process,
            appIcon: _appIcon,
            onOpenProcessWhitelist: OpenProcessWhitelist,
            onOpenDomainWhitelist: OpenDomainWhitelist,
            onOpenLogs: OpenLogs,
            onClearLogs: ClearLogs,
            onStateChanged: () => { /* Tray menu refreshes dynamically on Opening. */ });

        // Enable full keyboard routing for a modeless WPF Window hosted inside WinForms.
        ElementHost.EnableModelessKeyboardInterop(_settingsWindow);
        _settingsWindow.Closed += (_, _) => _settingsWindow = null;
        _settingsWindow.Show();
    }

    private void ExitApp()
    {
        _process.Stop();

        if (_settingsWindow != null)
        {
            _settingsWindow.Close();
            _settingsWindow = null;
        }

        _tray.Visible = false;
        _tray.Dispose();
        _menu.Dispose();
        _appIcon.Dispose();

        ExitThread();
    }
}

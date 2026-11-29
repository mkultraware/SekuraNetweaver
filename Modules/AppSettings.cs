using System;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace SekuraNetweaver.Modules;

/// <summary>
/// Controls how frequently tray balloon notifications are raised for a single
/// untrusted process. All unique connections continue to be logged regardless
/// of the selected notification mode.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AlertNotificationMode
{
    /// <summary>Notify at most once every 5 minutes per process.</summary>
    Frequent,

    /// <summary>Notify at most once every 15 minutes per process (default).</summary>
    Balanced,

    /// <summary>Notify once per process for the lifetime of the current session.</summary>
    OncePerSession,

    /// <summary>Never show alert balloons; record all events to alerts.log only.</summary>
    AuditOnly
}

/// <summary>
/// Visual theme preference for the Settings window.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AppTheme
{
    Light,
    Dark
}

/// <summary>
/// Persistent user preferences stored under %LocalAppData%\SekuraNetweaver\settings.json.
/// </summary>
public sealed class AppSettings
{
    private static readonly object SyncLock = new();

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    /// <summary>
    /// Directory containing all persistent SekuraNetweaver user data.
    /// </summary>
    public static string DataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SekuraNetweaver");

    /// <summary>
    /// Path to the serialized user settings file.
    /// </summary>
    public static string SettingsPath => Path.Combine(DataDirectory, "settings.json");

    /// <summary>Whether the background connection monitor is enabled.</summary>
    public bool MonitorEnabled { get; set; } = true;

    /// <summary>Per-process notification throttling mode.</summary>
    public AlertNotificationMode NotificationMode { get; set; } = AlertNotificationMode.Balanced;

    /// <summary>Selected UI color theme (Light or Dark).</summary>
    public AppTheme Theme { get; set; } = DetectWindowsTheme();

    /// <summary>
    /// Loads settings from disk, falling back to sensible defaults if the file
    /// does not yet exist or cannot be parsed.
    /// </summary>
    public static AppSettings Load()
    {
        lock (SyncLock)
        {
            try
            {
                if (File.Exists(SettingsPath))
                {
                    var json = File.ReadAllText(SettingsPath);
                    if (!string.IsNullOrWhiteSpace(json))
                    {
                        var loaded = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions);
                        if (loaded != null)
                            return loaded;
                    }
                }
            }
            catch
            {
                // Corrupt or unreadable settings file — fall back to defaults cleanly.
            }

            var defaults = new AppSettings();
            defaults.Save();
            return defaults;
        }
    }

    /// <summary>
    /// Atomically persists the current settings to disk.
    /// </summary>
    public void Save()
    {
        lock (SyncLock)
        {
            try
            {
                Directory.CreateDirectory(DataDirectory);
                var json = JsonSerializer.Serialize(this, JsonOptions);
                var tempPath = SettingsPath + ".tmp";
                File.WriteAllText(tempPath, json);
                File.Move(tempPath, SettingsPath, overwrite: true);
            }
            catch
            {
                // Settings remain active in memory even if disk write is restricted.
            }
        }
    }

    /// <summary>
    /// Reads the current Windows app theme preference as the first-run default.
    /// </summary>
    private static AppTheme DetectWindowsTheme()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            if (key?.GetValue("AppsUseLightTheme") is int value)
                return value == 0 ? AppTheme.Dark : AppTheme.Light;
        }
        catch
        {
            // Default to Light if registry cannot be read.
        }

        return AppTheme.Light;
    }
}

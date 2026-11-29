using System;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;

namespace SekuraNetweaver;

internal static class Program
{
    private const string AppMutexName = "c0a8f8d0-1234-4567-89ab-cdef01234567";

    /// <summary>
    /// True when the process is running with elevated Administrator privileges.
    /// </summary>
    public static bool IsAdministrator { get; private set; }

    [STAThread]
    private static void Main()
    {
        using var mutex = new Mutex(initiallyOwned: true, AppMutexName, out bool createdNew);
        if (!createdNew)
            return;

        IsAdministrator = CheckIsAdministrator();

        // ApplicationConfiguration.Initialize() configures visual styles,
        // compatible text rendering, and High-DPI awareness for .NET 8 WinForms.
        ApplicationConfiguration.Initialize();

        if (!IsAdministrator)
        {
            MessageBox.Show(
                "SekuraNetweaver can monitor many processes without Administrator privileges, " +
                "but DNS switching and elevated process inspection will not be available.\n\n" +
                "The app will continue in Limited Mode.",
                "SekuraNetweaver — Limited Mode",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        }

        Application.Run(new TrayApp());
        GC.KeepAlive(mutex);
    }

    private static bool CheckIsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }
}

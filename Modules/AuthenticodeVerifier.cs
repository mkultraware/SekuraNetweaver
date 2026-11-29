using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace SekuraNetweaver.Modules;

/// <summary>
/// Result of cryptographic Authenticode verification for an executable file.
/// </summary>
/// <param name="IsTrustedSignature">
/// True only when Windows WinVerifyTrust validates both the signature integrity
/// and a trusted certificate chain (embedded or Windows catalog signature).
/// </param>
/// <param name="CommonName">Clean signer Common Name (CN), if present.</param>
/// <param name="Organization">Clean signer Organization (O), if present.</param>
/// <param name="IsCatalogSigned">True when verified through a Windows security catalog.</param>
public sealed record SignatureInfo(
    bool IsTrustedSignature,
    string CommonName,
    string Organization,
    bool IsCatalogSigned)
{
    public static readonly SignatureInfo Unsigned = new(false, string.Empty, string.Empty, false);

    /// <summary>
    /// Best display name for notifications and logs.
    /// </summary>
    public string DisplayPublisher =>
        !string.IsNullOrEmpty(CommonName) ? CommonName : Organization;
}

/// <summary>
/// Performs real cryptographic Authenticode signature verification using WinVerifyTrust
/// (embedded PE signatures and Windows catalog signatures) with file-stamp caching.
/// </summary>
public static class AuthenticodeVerifier
{
    private sealed record CacheEntry(long LastWriteTicks, long FileLength, SignatureInfo Info, DateTime ExpiryUtc);

    private static readonly ConcurrentDictionary<string, CacheEntry> Cache = new(StringComparer.OrdinalIgnoreCase);

    private static readonly Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdChoiceFile = 1;
    private const uint WtdChoiceCatalog = 2;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdRevocationCheckNone = 0x00000010;
    private const uint WtdCacheOnlyUrlRetrieval = 0x00001000;
    private const int TrustENoSignature = unchecked((int)0x800B0100);

    /// <summary>
    /// Verifies the Authenticode signature of the file at <paramref name="filePath"/>
    /// and extracts its signer identity. Results are cached per file timestamp and size.
    /// </summary>
    public static SignatureInfo Verify(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return SignatureInfo.Unsigned;

        long ticks;
        long length;
        try
        {
            var fi = new FileInfo(filePath);
            ticks = fi.LastWriteTimeUtc.Ticks;
            length = fi.Length;
        }
        catch
        {
            return SignatureInfo.Unsigned;
        }

        var now = DateTime.UtcNow;
        if (Cache.TryGetValue(filePath, out var cached)
            && cached.LastWriteTicks == ticks
            && cached.FileLength == length
            && cached.ExpiryUtc > now)
        {
            return cached.Info;
        }

        var info = VerifyUncached(filePath);

        // Cap cache size to prevent unbounded memory growth on long-running sessions.
        if (Cache.Count > 1024)
            PruneCache(now);

        Cache[filePath] = new CacheEntry(ticks, length, info, now.AddMinutes(30));
        return info;
    }

    private static void PruneCache(DateTime now)
    {
        foreach (var kvp in Cache)
        {
            if (kvp.Value.ExpiryUtc <= now)
                Cache.TryRemove(kvp.Key, out _);
        }

        // If still oversized after removing expired entries, clear cleanly.
        if (Cache.Count > 1024)
            Cache.Clear();
    }

    private static SignatureInfo VerifyUncached(string filePath)
    {
        int embeddedStatus = VerifyEmbeddedSignature(filePath);
        if (embeddedStatus == 0)
        {
            var (cn, org) = ExtractSignerIdentity(filePath);
            return new SignatureInfo(true, cn, org, IsCatalogSigned: false);
        }

        // Windows core binaries are often catalog-signed rather than embedded-signed.
        if (embeddedStatus == TrustENoSignature)
        {
            if (TryVerifyCatalogSignature(filePath, out var catalogPath))
            {
                var (cn, org) = ExtractSignerIdentity(catalogPath);
                return new SignatureInfo(true, cn, org, IsCatalogSigned: true);
            }

            return SignatureInfo.Unsigned;
        }

        // Embedded signature exists but failed cryptographic/trust validation.
        // Extract identity for logging context, while marking IsTrustedSignature = false.
        var (untrustedCn, untrustedOrg) = ExtractSignerIdentity(filePath);
        return new SignatureInfo(false, untrustedCn, untrustedOrg, IsCatalogSigned: false);
    }

    private static int VerifyEmbeddedSignature(string filePath)
    {
        var fileInfo = new WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
            pcwszFilePath = filePath,
            hFile = IntPtr.Zero,
            pgKnownSubject = IntPtr.Zero
        };

        IntPtr fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, fDeleteOld: false);

            var trustData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WtdUiNone,
                fdwRevocationChecks = WtdRevokeNone,
                dwUnionChoice = WtdChoiceFile,
                pChoice = fileInfoPtr,
                dwStateAction = WtdStateActionVerify,
                dwProvFlags = WtdRevocationCheckNone | WtdCacheOnlyUrlRetrieval
            };

            Guid action = ActionGenericVerifyV2;
            int status = WinVerifyTrust(IntPtr.Zero, ref action, ref trustData);

            // Always release WVT state data allocated during VERIFY.
            trustData.dwStateAction = WtdStateActionClose;
            WinVerifyTrust(IntPtr.Zero, ref action, ref trustData);

            return status;
        }
        finally
        {
            Marshal.DestroyStructure<WINTRUST_FILE_INFO>(fileInfoPtr);
            Marshal.FreeHGlobal(fileInfoPtr);
        }
    }

    private static bool TryVerifyCatalogSignature(string filePath, out string catalogPath)
    {
        catalogPath = string.Empty;

        // Try SHA-256 catalogs first (Windows 10/11 standard), then SHA-1 for older binaries.
        if (TryVerifyCatalogWithAlgorithm(filePath, "SHA256", out catalogPath))
            return true;

        return TryVerifyCatalogWithAlgorithm(filePath, "SHA1", out catalogPath);
    }

    private static bool TryVerifyCatalogWithAlgorithm(string filePath, string hashAlgorithm, out string catalogPath)
    {
        catalogPath = string.Empty;
        IntPtr hCatAdmin = IntPtr.Zero;
        IntPtr hCatInfo = IntPtr.Zero;

        try
        {
            if (!CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, hashAlgorithm, IntPtr.Zero, 0))
                return false;

            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            SafeFileHandle fileHandle = fs.SafeFileHandle;

            uint hashSize = 0;
            CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fileHandle, ref hashSize, null, 0);
            if (hashSize == 0)
                return false;

            byte[] hash = new byte[hashSize];
            if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, fileHandle, ref hashSize, hash, 0))
                return false;

            IntPtr prevCat = IntPtr.Zero;
            hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, hashSize, 0, ref prevCat);
            if (hCatInfo == IntPtr.Zero)
                return false;

            var catInfo = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
            if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) || string.IsNullOrWhiteSpace(catInfo.wszCatalogFile))
                return false;

            string memberTag = Convert.ToHexString(hash);
            if (VerifyCatalogEntry(catInfo.wszCatalogFile, memberTag, filePath, fileHandle.DangerousGetHandle(), hash, hCatAdmin) == 0)
            {
                catalogPath = catInfo.wszCatalogFile;
                return true;
            }

            return false;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (hCatInfo != IntPtr.Zero && hCatAdmin != IntPtr.Zero)
                CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);

            if (hCatAdmin != IntPtr.Zero)
                CryptCATAdminReleaseContext(hCatAdmin, 0);
        }
    }

    private static int VerifyCatalogEntry(
        string catalogFilePath,
        string memberTag,
        string memberFilePath,
        IntPtr hMemberFile,
        byte[] hash,
        IntPtr hCatAdmin)
    {
        IntPtr hashPtr = Marshal.AllocHGlobal(hash.Length);
        IntPtr catInfoPtr = IntPtr.Zero;
        try
        {
            Marshal.Copy(hash, 0, hashPtr, hash.Length);

            var wci = new WINTRUST_CATALOG_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                dwCatalogVersion = 0,
                pcwszCatalogFilePath = catalogFilePath,
                pcwszMemberTag = memberTag,
                pcwszMemberFilePath = memberFilePath,
                hMemberFile = hMemberFile,
                pbCalculatedFileHash = hashPtr,
                cbCalculatedFileHash = (uint)hash.Length,
                pcCatalogContext = IntPtr.Zero,
                hCatAdmin = hCatAdmin
            };

            catInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
            Marshal.StructureToPtr(wci, catInfoPtr, fDeleteOld: false);

            var trustData = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WtdUiNone,
                fdwRevocationChecks = WtdRevokeNone,
                dwUnionChoice = WtdChoiceCatalog,
                pChoice = catInfoPtr,
                dwStateAction = WtdStateActionVerify,
                dwProvFlags = WtdRevocationCheckNone | WtdCacheOnlyUrlRetrieval
            };

            Guid action = ActionGenericVerifyV2;
            int status = WinVerifyTrust(IntPtr.Zero, ref action, ref trustData);

            trustData.dwStateAction = WtdStateActionClose;
            WinVerifyTrust(IntPtr.Zero, ref action, ref trustData);

            return status;
        }
        finally
        {
            if (catInfoPtr != IntPtr.Zero)
            {
                Marshal.DestroyStructure<WINTRUST_CATALOG_INFO>(catInfoPtr);
                Marshal.FreeHGlobal(catInfoPtr);
            }
            Marshal.FreeHGlobal(hashPtr);
        }
    }

    /// <summary>
    /// Extracts signer Common Name (CN) and Organization (O) safely without splitting
    /// on commas, preserving names like "Electronic Arts, Inc." and "Advanced Micro Devices, Inc.".
    /// </summary>
    private static (string cn, string org) ExtractSignerIdentity(string signedFilePath)
    {
        try
        {
            using var baseCert = X509Certificate.CreateFromSignedFile(signedFilePath);
            using var cert = new X509Certificate2(baseCert);

            string cn = (cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false) ?? string.Empty).Trim();
            string org = string.Empty;

            // Format(multiLine: true) puts one X.500 RDN per line, avoiding comma-in-quotes bugs.
            var formatted = cert.SubjectName.Format(multiLine: true);
            foreach (var rawLine in formatted.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var line = rawLine.Trim();
                if (string.IsNullOrEmpty(cn) && line.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
                    cn = line[3..].Trim().Trim('"');
                else if (string.IsNullOrEmpty(org) && line.StartsWith("O=", StringComparison.OrdinalIgnoreCase))
                    org = line[2..].Trim().Trim('"');
            }

            return (cn, org);
        }
        catch
        {
            return (string.Empty, string.Empty);
        }
    }

    // --- WinVerifyTrust & Catalog P/Invoke definitions ---

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszMemberTag;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pChoice;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int WinVerifyTrust(
        IntPtr hwnd,
        ref Guid pgActionID,
        ref WINTRUST_DATA pWVTData);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(
        out IntPtr phCatAdmin,
        IntPtr pgSubsystem,
        [MarshalAs(UnmanagedType.LPWStr)] string? pwszHashAlgorithm,
        IntPtr pStrongHashPolicy,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr hCatAdmin,
        SafeFileHandle hFile,
        ref uint pcbHash,
        byte[]? pbHash,
        uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin,
        byte[] pbHash,
        uint cbHash,
        uint dwFlags,
        ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(
        IntPtr hCatAdmin,
        IntPtr hCatInfo,
        uint dwFlags);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(
        IntPtr hCatInfo,
        ref CATALOG_INFO psCatInfo,
        uint dwFlags);
}

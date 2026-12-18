using System;
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HostGuard.Core.Native
{
    /// <summary>
    /// Verifies Authenticode signatures, both embedded and catalog-based (most Windows binaries are catalog signed).
    /// </summary>
    public static class Authenticode
    {
        private static readonly ConcurrentDictionary<string, (DateTime mtime, bool signed, string signer)> Cache = new(StringComparer.OrdinalIgnoreCase);

        public static (bool Signed, string Signer) Check(string? path)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return (false, "");
            DateTime mtime;
            try { mtime = File.GetLastWriteTimeUtc(path); } catch { return (false, ""); }
            if (Cache.TryGetValue(path, out var c) && c.mtime == mtime) return (c.signed, c.signer);

            bool signed = false; string signer = "";
            try
            {
                if (VerifyEmbedded(path))
                {
                    signed = true;
                    signer = GetSigner(path);
                }
                else
                {
                    var cat = VerifyCatalog(path);
                    if (cat != null) { signed = true; signer = GetSigner(cat); }
                }
            }
            catch { /* treat as unsigned */ }

            Cache[path] = (mtime, signed, signer);
            return (signed, signer);
        }

        private static string GetSigner(string path)
        {
            try
            {
#pragma warning disable SYSLIB0057
                var cert = X509Certificate.CreateFromSignedFile(path);
                using var cert2 = new X509Certificate2(cert);
#pragma warning restore SYSLIB0057
                var simple = cert2.GetNameInfo(X509NameType.SimpleName, false);
                if (!string.IsNullOrWhiteSpace(simple)) return simple;
                var subject = cert.Subject;
                foreach (var part in subject.Split(','))
                {
                    var p = part.Trim();
                    if (p.StartsWith("CN=", StringComparison.OrdinalIgnoreCase)) return p.Substring(3).Trim('"');
                }
                return subject;
            }
            catch { return "(signed)"; }
        }

        // ---------------- WinVerifyTrust ----------------

        private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_CHOICE_CATALOG = 2;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_CATALOG_INFO
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            public IntPtr pcwszCatalogFilePath;
            public IntPtr pcwszMemberTag;
            public IntPtr pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pInfo;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CATALOG_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string wszCatalogFile;
        }

        [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, [In, Out] byte[]? pbHash, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

        [DllImport("wintrust.dll", SetLastError = true)]
        private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

        private static bool VerifyEmbedded(string path)
        {
            IntPtr pPath = Marshal.StringToHGlobalUni(path);
            IntPtr pFile = IntPtr.Zero, pData = IntPtr.Zero;
            try
            {
                var fi = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = pPath };
                pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
                Marshal.StructureToPtr(fi, pFile, false);
                var data = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                    dwUIChoice = WTD_UI_NONE,
                    fdwRevocationChecks = WTD_REVOKE_NONE,
                    dwUnionChoice = WTD_CHOICE_FILE,
                    pInfo = pFile,
                    dwStateAction = WTD_STATEACTION_VERIFY,
                    dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL
                };
                var g = GenericVerifyV2;
                int result = WinVerifyTrust(IntPtr.Zero, ref g, ref data);
                data.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(IntPtr.Zero, ref g, ref data);
                return result == 0;
            }
            finally
            {
                Marshal.FreeHGlobal(pPath);
                if (pFile != IntPtr.Zero) Marshal.FreeHGlobal(pFile);
            }
        }

        /// <summary>Returns the catalog file path if the file is validly catalog-signed, else null.</summary>
        private static string? VerifyCatalog(string path)
        {
            if (!CryptCATAdminAcquireContext2(out var hCatAdmin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0)) return null;
            IntPtr hCatInfo = IntPtr.Zero;
            try
            {
                byte[] hash;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    var h = fs.SafeFileHandle.DangerousGetHandle();
                    uint size = 0;
                    CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, h, ref size, null, 0);
                    if (size == 0) return null;
                    hash = new byte[size];
                    if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, h, ref size, hash, 0)) return null;
                }

                hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, (uint)hash.Length, 0, IntPtr.Zero);
                if (hCatInfo == IntPtr.Zero) return null;

                var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                if (!CryptCATCatalogInfoFromContext(hCatInfo, ref ci, 0)) return null;

                var tag = new StringBuilder(hash.Length * 2);
                foreach (var b in hash) tag.Append(b.ToString("X2"));

                IntPtr pCat = Marshal.StringToHGlobalUni(ci.wszCatalogFile);
                IntPtr pTag = Marshal.StringToHGlobalUni(tag.ToString());
                IntPtr pMember = Marshal.StringToHGlobalUni(path);
                IntPtr pHash = Marshal.AllocHGlobal(hash.Length);
                IntPtr pInfo = IntPtr.Zero;
                try
                {
                    Marshal.Copy(hash, 0, pHash, hash.Length);
                    var cinfo = new WINTRUST_CATALOG_INFO
                    {
                        cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                        pcwszCatalogFilePath = pCat,
                        pcwszMemberTag = pTag,
                        pcwszMemberFilePath = pMember,
                        pbCalculatedFileHash = pHash,
                        cbCalculatedFileHash = (uint)hash.Length,
                        hCatAdmin = hCatAdmin
                    };
                    pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
                    Marshal.StructureToPtr(cinfo, pInfo, false);
                    var data = new WINTRUST_DATA
                    {
                        cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                        dwUIChoice = WTD_UI_NONE,
                        fdwRevocationChecks = WTD_REVOKE_NONE,
                        dwUnionChoice = WTD_CHOICE_CATALOG,
                        pInfo = pInfo,
                        dwStateAction = WTD_STATEACTION_VERIFY,
                        dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL
                    };
                    var g = GenericVerifyV2;
                    int result = WinVerifyTrust(IntPtr.Zero, ref g, ref data);
                    data.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust(IntPtr.Zero, ref g, ref data);
                    return result == 0 ? ci.wszCatalogFile : null;
                }
                finally
                {
                    Marshal.FreeHGlobal(pCat); Marshal.FreeHGlobal(pTag); Marshal.FreeHGlobal(pMember); Marshal.FreeHGlobal(pHash);
                    if (pInfo != IntPtr.Zero) Marshal.FreeHGlobal(pInfo);
                }
            }
            catch { return null; }
            finally
            {
                if (hCatInfo != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                CryptCATAdminReleaseContext(hCatAdmin, 0);
            }
        }
    }
}

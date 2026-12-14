using System;
using System.Runtime.InteropServices;
// ReSharper disable InconsistentNaming

namespace SS14.Launcher.Models.Attestation.Windows;

/// <summary>
/// Just enough ncrypt.dll to get by.
/// </summary>
internal static partial class NCrypt
{
    public const string MS_PLATFORM_CRYPTO_PROVIDER = "Microsoft Platform Crypto Provider";

    public const string NCRYPT_RSA_ALGORITHM = "RSA";

    // Provider properties.
    public const string NCRYPT_PCP_PLATFORM_TYPE_PROPERTY = "PCP_PLATFORM_TYPE";
    public const string NCRYPT_PCP_EKPUB_PROPERTY = "PCP_EKPUB";
    public const string NCRYPT_PCP_RSA_EKPUB_PROPERTY = "PCP_RSA_EKPUB";
    public const string NCRYPT_PCP_EKCERT_PROPERTY = "PCP_EKCERT";
    public const string NCRYPT_PCP_EKNVCERT_PROPERTY = "PCP_EKNVCERT";
    public const string NCRYPT_PCP_RSA_EKNVCERT_PROPERTY = "PCP_RSA_EKNVCERT";

    // Key properties.
    public const string NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY = "PCP_KEY_USAGE_POLICY";
    public const string NCRYPT_PCP_TPM12_IDBINDING_PROPERTY = "PCP_TPM12_IDBINDING";
    public const string NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY = "PCP_TPM12_IDACTIVATION";

    public const uint NCRYPT_PCP_IDENTITY_KEY = 0x00000008;

    public const uint NCRYPT_OVERWRITE_KEY_FLAG = 0x00000080;
    public const uint NCRYPT_SILENT_FLAG = 0x00000040;

    // Status codes.
    public const int ERROR_SUCCESS = 0;
    public const int NTE_BAD_FLAGS = unchecked((int)0x80090009);
    public const int NTE_BAD_KEYSET = unchecked((int)0x80090016);
    public const int NTE_PERM = unchecked((int)0x80090010);
    public const int NTE_NOT_FOUND = unchecked((int)0x80090011);
    public const int NTE_NOT_SUPPORTED = unchecked((int)0x80090029);
    public const int NTE_BUFFER_TOO_SMALL = unchecked((int)0x80090028);
    public const int NTE_DEVICE_NOT_READY = unchecked((int)0x80090030);
    public const int E_ACCESSDENIED = unchecked((int)0x80070005);
    public const int TPM_E_PCP_DEVICE_NOT_READY = unchecked((int)0x80290401);

    [LibraryImport("ncrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int NCryptOpenStorageProvider(out IntPtr phProvider, string pszProviderName, uint dwFlags);

    [LibraryImport("ncrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int NCryptOpenKey(
        IntPtr hProvider,
        out IntPtr phKey,
        string pszKeyName,
        uint dwLegacyKeySpec,
        uint dwFlags);

    [LibraryImport("ncrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int NCryptCreatePersistedKey(
        IntPtr hProvider,
        out IntPtr phKey,
        string pszAlgId,
        string? pszKeyName,
        uint dwLegacyKeySpec,
        uint dwFlags);

    [LibraryImport("ncrypt.dll")]
    public static partial int NCryptFinalizeKey(IntPtr hKey, uint dwFlags);

    [LibraryImport("ncrypt.dll")]
    public static partial int NCryptDeleteKey(IntPtr hKey, uint dwFlags);

    [LibraryImport("ncrypt.dll")]
    public static partial int NCryptFreeObject(IntPtr hObject);

    [LibraryImport("ncrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static unsafe partial int NCryptGetProperty(
        IntPtr hObject,
        string pszProperty,
        byte* pbOutput,
        int cbOutput,
        out int pcbResult,
        uint dwFlags);

    [LibraryImport("ncrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static unsafe partial int NCryptSetProperty(
        IntPtr hObject,
        string pszProperty,
        byte* pbInput,
        int cbInput,
        uint dwFlags);

    // NCryptCreateClaim.
    public const uint NCRYPT_CLAIM_PLATFORM = 0x00010000;
    public const uint NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK = 80;
    public const uint NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE = 81;
    public const uint NCRYPTBUFFER_VERSION = 0;
    // Bytes {'A','L','P','T'}, read as a little-endian ULONG.
    public const uint NCRYPT_TPM_PLATFORM_ATTESTATION_STATEMENT_MAGIC = 0x54504C41;

    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct NCryptBuffer
    {
        public uint cbBuffer;
        public uint BufferType;
        public void* pvBuffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct NCryptBufferDesc
    {
        public uint ulVersion;
        public uint cBuffers;
        public NCryptBuffer* pBuffers;
    }

    [LibraryImport("ncrypt.dll")]
    public static unsafe partial int NCryptCreateClaim(
        IntPtr hSubjectKey,
        IntPtr hAuthorityKey,
        uint dwClaimType,
        NCryptBufferDesc* pParameterList,
        byte* pbClaimBlob,
        int cbClaimBlob,
        out int pcbResult,
        uint dwFlags);

    [LibraryImport("crypt32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

    public static string DescribeStatus(int status)
    {
        var name = status switch
        {
            NTE_BAD_FLAGS => "NTE_BAD_FLAGS",
            NTE_BAD_KEYSET => "NTE_BAD_KEYSET",
            NTE_PERM => "NTE_PERM",
            NTE_NOT_FOUND => "NTE_NOT_FOUND",
            NTE_NOT_SUPPORTED => "NTE_NOT_SUPPORTED",
            NTE_BUFFER_TOO_SMALL => "NTE_BUFFER_TOO_SMALL",
            NTE_DEVICE_NOT_READY => "NTE_DEVICE_NOT_READY",
            E_ACCESSDENIED => "E_ACCESSDENIED",
            TPM_E_PCP_DEVICE_NOT_READY => "TPM_E_PCP_DEVICE_NOT_READY",
            _ => null
        };

        // 0x8028xxxx has a raw TPM 2.0 response code in it.
        if (name == null && (status & 0xFFFF0000) == 0x80280000)
        {
            var rc = status & 0xFFFF;
            // Format one codes stuff a parameter number in bits 6 to 11. Strip it or nothing matches.
            var baseRc = (rc & 0x80) != 0 ? rc & 0xBF : rc;
            var rcName = baseRc switch
            {
                0x084 => "TPM_RC_VALUE",
                0x08E => "TPM_RC_AUTH_FAIL",
                0x095 => "TPM_RC_SIZE",
                0x09A => "TPM_RC_SCHEME",
                0x09D => "TPM_RC_POLICY_FAIL",
                0x09F => "TPM_RC_INTEGRITY",
                0x0A2 => "TPM_RC_BAD_AUTH",
                0x101 => "TPM_RC_FAILURE",
                0x124 => "TPM_RC_POLICY",
                0x149 => "TPM_RC_AUTH_UNAVAILABLE",
                _ => "unknown"
            };
            name = $"TPM rc 0x{rc:X3} {rcName}";
        }

        return name != null ? $"0x{status:X8} ({name})" : $"0x{status:X8}";
    }
}

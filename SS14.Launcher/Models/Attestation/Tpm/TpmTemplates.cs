using System;

namespace SS14.Launcher.Models.Attestation.Tpm;

/// <summary>
/// TPMT_PUBLIC templates for the keys we make. The EK and SRK ones come from TCG documents and must match them
/// byte for byte, the EK one especially, or we get a different key than the one in the EK certificate.
/// </summary>
internal static class TpmTemplates
{
    // ReSharper disable InconsistentNaming
    private const ushort TPM_ALG_AES = 0x0006;
    private const ushort TPM_ALG_RSASSA = 0x0014;
    private const ushort TPM_ALG_ECC = 0x0023;
    private const ushort TPM_ALG_CFB = 0x0043;
    private const ushort TPM_ECC_NIST_P256 = 0x0003;

    private const uint FixedTPM = 0x00000002;
    private const uint FixedParent = 0x00000010;
    private const uint SensitiveDataOrigin = 0x00000020;
    private const uint UserWithAuth = 0x00000040;
    private const uint AdminWithPolicy = 0x00000080;
    private const uint NoDA = 0x00000400;
    private const uint Restricted = 0x00010000;
    private const uint Decrypt = 0x00020000;
    private const uint Sign = 0x00040000;
    // ReSharper restore InconsistentNaming

    /// <summary>
    /// PolicySecret(TPM_RH_ENDORSEMENT), the EK's policy in template L-1.
    /// </summary>
    private static readonly byte[] EkPolicy = Convert.FromHexString(
        "837197674484B3F81A90CC8D46A5D724FD52D76E06520B64F2A1DA1B331469AA");

    /// <summary>
    /// TCG EK Credential Profile, template L-1. RSA 2048, AES-128-CFB.
    /// </summary>
    /// <param name="nonce">From NV 0x01C00003 if the manufacturer put one there, it goes at the start of unique.</param>
    public static byte[] RsaEk(byte[]? nonce = null)
    {
        var unique = new byte[256];
        nonce?.AsSpan(0, Math.Min(nonce.Length, unique.Length)).CopyTo(unique);

        return new TpmWriter()
            .U16(Tpm2.TPM_ALG_RSA)
            .U16(Tpm2.TPM_ALG_SHA256)
            .U32(FixedTPM | FixedParent | SensitiveDataOrigin | AdminWithPolicy | Restricted | Decrypt)
            .Sized(EkPolicy)
            .U16(TPM_ALG_AES).U16(128).U16(TPM_ALG_CFB)
            .U16(Tpm2.TPM_ALG_NULL) // scheme
            .U16(2048)
            .U32(0) // exponent, 0 means 65537
            .Sized(unique)
            .ToArray();
    }

    /// <summary>
    /// TCG Provisioning Guidance ECC P-256 SRK. ECC because it's quick to make, and we make it every time.
    /// </summary>
    public static byte[] EccSrk()
    {
        return new TpmWriter()
            .U16(TPM_ALG_ECC)
            .U16(Tpm2.TPM_ALG_SHA256)
            .U32(FixedTPM | FixedParent | SensitiveDataOrigin | UserWithAuth | NoDA | Restricted | Decrypt)
            .Sized([]) // authPolicy
            .U16(TPM_ALG_AES).U16(128).U16(TPM_ALG_CFB)
            .U16(Tpm2.TPM_ALG_NULL) // scheme
            .U16(TPM_ECC_NIST_P256)
            .U16(Tpm2.TPM_ALG_NULL) // kdf
            .Sized(new byte[32]) // unique.x
            .Sized(new byte[32]) // unique.y
            .ToArray();
    }

    /// <summary>
    /// Our AIK. Restricted signing, RSASSA SHA-256, no decrypt. Same as tpm2_createak, and what the server wants.
    /// No adminWithPolicy, so ActivateCredential takes the empty password for it.
    /// </summary>
    public static byte[] RsaAik()
    {
        return new TpmWriter()
            .U16(Tpm2.TPM_ALG_RSA)
            .U16(Tpm2.TPM_ALG_SHA256)
            .U32(FixedTPM | FixedParent | SensitiveDataOrigin | UserWithAuth | NoDA | Restricted | Sign)
            .Sized([]) // authPolicy
            .U16(Tpm2.TPM_ALG_NULL) // symmetric
            .U16(TPM_ALG_RSASSA).U16(Tpm2.TPM_ALG_SHA256)
            .U16(2048)
            .U32(0)
            .Sized([]) // unique
            .ToArray();
    }

    /// <summary>
    /// TPML_PCR_SELECTION for PCR 0 in the SHA-256 bank. Same PCR the Windows quote covers, not that anyone checks.
    /// </summary>
    public static byte[] Pcr0Sha256()
    {
        return new TpmWriter()
            .U32(1)
            .U16(Tpm2.TPM_ALG_SHA256)
            .U8(3)
            .Bytes([0x01, 0x00, 0x00])
            .ToArray();
    }
}

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace SS14.Launcher.Models.Attestation.Tpm;

/// <summary>
/// The bits of TPM 2.0 the launcher has to read itself. Actually checking anything is the server's job.
/// </summary>
public static class Tpm2
{
    // ReSharper disable InconsistentNaming
    public const ushort TPM_ALG_RSA = 0x0001;
    public const ushort TPM_ALG_SHA1 = 0x0004;
    public const ushort TPM_ALG_SHA256 = 0x000B;
    public const ushort TPM_ALG_NULL = 0x0010;
    // ReSharper restore InconsistentNaming

    public sealed record RsaPublic(byte[] Raw, ushort NameAlg, RSAParameters Key)
    {
        /// <summary>
        /// <c>nameAlg || H_nameAlg(TPMT_PUBLIC)</c>
        /// </summary>
        public byte[] Name()
        {
            var digest = NameAlg switch
            {
                TPM_ALG_SHA256 => SHA256.HashData(Raw),
                TPM_ALG_SHA1 => SHA1.HashData(Raw),
                _ => throw new NotSupportedException($"Unsupported hash algorithm 0x{NameAlg:X4}")
            };

            var name = new byte[2 + digest.Length];
            BinaryPrimitives.WriteUInt16BigEndian(name, NameAlg);
            digest.CopyTo(name, 2);
            return name;
        }
    }

    /// <summary>
    /// The AIK's public key, which PCP puts first in the ID binding.
    /// /// </summary>
    public static RsaPublic ParseIdBindingAik(byte[] blob)
    {
        return ParseRsaPublic(new TpmReader(blob).ReadSized());
    }

    /// <summary>
    /// RSA only, and without the size in front.
    /// </summary>
    public static RsaPublic ParseRsaPublic(byte[] tpmtPublic)
    {
        var reader = new TpmReader(tpmtPublic);
        var type = reader.ReadU16();
        if (type != TPM_ALG_RSA)
            throw new FormatException($"Expected an RSA key, got algorithm 0x{type:X4}");

        var nameAlg = reader.ReadU16();
        reader.ReadU32(); // objectAttributes
        reader.ReadSized(); // authPolicy

        var symAlg = reader.ReadU16();
        if (symAlg != TPM_ALG_NULL)
        {
            reader.ReadU16(); // keyBits
            reader.ReadU16(); // mode
        }

        if (reader.ReadU16() != TPM_ALG_NULL) // scheme
            reader.ReadU16(); // scheme hash

        reader.ReadU16(); // keyBits
        var exponent = reader.ReadU32();
        var modulus = reader.ReadSized();

        var exponentBytes = exponent == 0 ? [0x01, 0x00, 0x01] : TrimLeadingZeros(exponent);
        return new RsaPublic(tpmtPublic, nameAlg, new RSAParameters { Modulus = modulus, Exponent = exponentBytes });
    }

    /// <summary>
    /// PCP gives us a <c>BCRYPT_RSAKEY_BLOB</c>, Linux a <c>TPM2B_PUBLIC</c>.
    /// </summary>
    public static RSAParameters ParseEkPub(byte[] blob, out string format)
    {
        // ReSharper disable once InconsistentNaming
        const uint BCRYPT_RSAPUBLIC_MAGIC = 0x31415352; // "RSA1"

        if (blob.Length >= 24 && BinaryPrimitives.ReadUInt32LittleEndian(blob) == BCRYPT_RSAPUBLIC_MAGIC)
        {
            format = "BCRYPT_RSAKEY_BLOB";
            var cbExp = (int)BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(8));
            var cbMod = (int)BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(12));
            if (24L + cbExp + cbMod > blob.Length)
                throw new FormatException("BCRYPT_RSAKEY_BLOB sizes exceed blob length");

            return new RSAParameters
            {
                Exponent = blob.AsSpan(24, cbExp).ToArray(),
                Modulus = blob.AsSpan(24 + cbExp, cbMod).ToArray(),
            };
        }

        format = "TPM2B_PUBLIC";
        return ParseRsaPublic(new TpmReader(blob).ReadSized()).Key;
    }

    private static byte[] TrimLeadingZeros(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);

        var i = 0;
        while (i < bytes.Length - 1 && bytes[i] == 0)
        {
            i++;
        }

        return bytes[i..];
    }

    /// <summary>
    /// Format one codes stuff a parameter, handle or session number in bits 6 to 11. This strips it.
    /// </summary>
    public static uint BaseResponseCode(uint rc)
    {
        return (rc & 0x80) != 0 ? rc & 0xBF : rc;
    }

    /// <summary>
    /// Something a human can google, like <c>TPM rc 0x9A2 TPM_RC_BAD_AUTH</c>.
    /// </summary>
    public static string DescribeResponseCode(uint rc)
    {
        var name = BaseResponseCode(rc) switch
        {
            0x084 => "TPM_RC_VALUE",
            0x08B => "TPM_RC_HANDLE",
            0x08E => "TPM_RC_AUTH_FAIL",
            0x095 => "TPM_RC_SIZE",
            0x09A => "TPM_RC_SCHEME",
            0x09D => "TPM_RC_POLICY_FAIL",
            0x09F => "TPM_RC_INTEGRITY",
            0x0A2 => "TPM_RC_BAD_AUTH",
            0x101 => "TPM_RC_FAILURE",
            0x124 => "TPM_RC_POLICY",
            0x143 => "TPM_RC_COMMAND_CODE",
            0x149 => "TPM_RC_AUTH_UNAVAILABLE",
            0x908 => "TPM_RC_YIELDED",
            0x90A => "TPM_RC_TESTING",
            0x921 => "TPM_RC_LOCKOUT",
            0x922 => "TPM_RC_RETRY",
            _ => "unknown"
        };

        return $"TPM rc 0x{rc:X3} {name}";
    }
}

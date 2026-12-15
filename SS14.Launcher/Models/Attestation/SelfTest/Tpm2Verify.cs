using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
// ReSharper disable InconsistentNaming

namespace SS14.Launcher.Models.Attestation.SelfTest;

/// <summary>
/// Server side TPM attestation, now in a launcher near you!
/// </summary>
public static class Tpm2Verify
{
    public const ushort TPM_ALG_RSA = 0x0001;
    public const ushort TPM_ALG_SHA1 = 0x0004;
    public const ushort TPM_ALG_SHA256 = 0x000B;
    public const ushort TPM_ALG_NULL = 0x0010;
    public const ushort TPM_ALG_RSASSA = 0x0014;
    public const ushort TPM_ALG_RSAPSS = 0x0016;

    public const uint TPM_GENERATED_VALUE = 0xFF544347;
    public const ushort TPM_ST_ATTEST_QUOTE = 0x8018;
    public const ushort TPM_ST_ATTEST_CREATION = 0x801A;

    public const uint PlatformStatementMagic = 0x54504C41; // 'TPLA', little-endian

    [Flags]
    public enum ObjectAttributes : uint
    {
        FixedTPM = 0x00000002,
        StClear = 0x00000004,
        FixedParent = 0x00000010,
        SensitiveDataOrigin = 0x00000020,
        UserWithAuth = 0x00000040,
        AdminWithPolicy = 0x00000080,
        NoDA = 0x00000400,
        EncryptedDuplication = 0x00000800,
        Restricted = 0x00010000,
        Decrypt = 0x00020000,
        Sign = 0x00040000,
    }

    public const ObjectAttributes RequiredAikAttributes =
        ObjectAttributes.FixedTPM
        | ObjectAttributes.FixedParent
        | ObjectAttributes.SensitiveDataOrigin
        | ObjectAttributes.Restricted
        | ObjectAttributes.Sign;

    public sealed record RsaPublic(
        byte[] Raw,
        ushort NameAlg,
        ObjectAttributes Attributes,
        ushort KeyBits,
        RSAParameters Key)
    {
        /// <summary>
        /// <c>nameAlg || H_nameAlg(TPMT_PUBLIC)</c>
        /// </summary>
        public byte[] Name()
        {
            var digest = Hash(NameAlg, Raw);
            var name = new byte[2 + digest.Length];
            BinaryPrimitives.WriteUInt16BigEndian(name, NameAlg);
            digest.CopyTo(name, 2);
            return name;
        }
    }

    /// <summary>
    /// <c>TPM2B_PUBLIC || TPM2B_CREATION_DATA || TPM2B_ATTEST || TPMT_SIGNATURE</c>
    /// </summary>
    public sealed record IdBinding(RsaPublic AikPublic, byte[] CreationData, byte[] Attest, Signature Signature);

    public sealed record CreationAttest(uint Magic, ushort Type, byte[] ObjectName, byte[] CreationHash);

    public sealed record QuoteAttest(uint Magic, ushort Type, byte[] ExtraData);

    public sealed record Signature(ushort Alg, ushort Hash, byte[] Bytes);

    /// <summary>
    /// <c>NCRYPT_TPM_PLATFORM_ATTESTATION_STATEMENT</c>
    /// </summary>
    public sealed record PlatformStatement(uint Magic, Signature Signature, byte[] Quote);

    public static PlatformStatement ParsePlatformStatement(byte[] blob)
    {
        const int headerSize = 24;
        if (blob.Length < headerSize)
            throw new FormatException($"Platform statement too short ({blob.Length} bytes)");

        var span = blob.AsSpan();
        var magic = BinaryPrimitives.ReadUInt32LittleEndian(span);
        var cbSignature = BinaryPrimitives.ReadUInt32LittleEndian(span[12..]);
        var cbQuote = BinaryPrimitives.ReadUInt32LittleEndian(span[16..]);
        var cbPcrs = BinaryPrimitives.ReadUInt32LittleEndian(span[20..]);

        if ((ulong)headerSize + cbSignature + cbQuote + cbPcrs > (ulong)blob.Length)
            throw new FormatException("Platform statement sizes exceed blob length");

        var sigBytes = span.Slice(headerSize, (int)cbSignature).ToArray();
        var quote = span.Slice(headerSize + (int)cbSignature, (int)cbQuote).ToArray();

        var sigReader = new Reader(sigBytes);
        var signature = new Signature(sigReader.ReadU16(), sigReader.ReadU16(), sigReader.ReadSized());

        return new PlatformStatement(magic, signature, quote);
    }

    /// <summary>
    /// <c>TPMT_SIGNATURE</c>, RSA flavours only.
    /// </summary>
    public static Signature ParseSignature(byte[] blob)
    {
        var reader = new Reader(blob);
        var signature = new Signature(reader.ReadU16(), reader.ReadU16(), reader.ReadSized());
        if (reader.Remaining != 0)
            throw new FormatException("Trailing bytes after TPMT_SIGNATURE");

        return signature;
    }

    public static QuoteAttest ParseQuoteAttest(byte[] attest)
    {
        var reader = new Reader(attest);
        var magic = reader.ReadU32();
        var type = reader.ReadU16();
        reader.ReadSized(); // qualifiedSigner
        var extra = reader.ReadSized();
        return new QuoteAttest(magic, type, extra);
    }

    public static IdBinding ParseIdBinding(byte[] blob)
    {
        var reader = new Reader(blob);
        var aikPublic = ParseRsaPublic(reader.ReadSized());
        var creationData = reader.ReadSized();
        var attest = reader.ReadSized();
        var sigAlg = reader.ReadU16();
        var sigHash = reader.ReadU16();
        var sig = reader.ReadSized();
        return new IdBinding(aikPublic, creationData, attest, new Signature(sigAlg, sigHash, sig));
    }

    public static CreationAttest ParseCreationAttest(byte[] attest)
    {
        var reader = new Reader(attest);
        var magic = reader.ReadU32();
        var type = reader.ReadU16();
        reader.ReadSized(); // qualifiedSigner
        reader.ReadSized(); // extraData
        reader.Skip(17); // TPMS_CLOCK_INFO
        reader.Skip(8); // firmwareVersion
        var objectName = reader.ReadSized();
        var creationHash = reader.ReadSized();
        return new CreationAttest(magic, type, objectName, creationHash);
    }

    public static RsaPublic ParseRsaPublic(byte[] tpmtPublic)
    {
        var reader = new Reader(tpmtPublic);
        var type = reader.ReadU16();
        if (type != TPM_ALG_RSA)
            throw new FormatException($"Expected an RSA key, got algorithm 0x{type:X4}");

        var nameAlg = reader.ReadU16();
        var attributes = (ObjectAttributes)reader.ReadU32();
        reader.ReadSized(); // authPolicy

        var symAlg = reader.ReadU16();
        if (symAlg != TPM_ALG_NULL)
        {
            reader.ReadU16(); // keyBits
            reader.ReadU16(); // mode
        }

        var schemeAlg = reader.ReadU16();
        if (schemeAlg != TPM_ALG_NULL)
            reader.ReadU16(); // scheme hash

        var keyBits = reader.ReadU16();
        var exponent = reader.ReadU32();
        var modulus = reader.ReadSized();

        if (reader.Remaining != 0)
            throw new FormatException($"{reader.Remaining} trailing bytes after TPMT_PUBLIC");

        var exponentBytes = exponent == 0 ? [0x01, 0x00, 0x01] : TrimLeadingZeros(BigEndian(exponent));

        return new RsaPublic(
            tpmtPublic,
            nameAlg,
            attributes,
            keyBits,
            new RSAParameters { Modulus = TrimLeadingZeros(modulus), Exponent = exponentBytes });
    }

    /// <summary>
    /// Accepts a <c>BCRYPT_RSAKEY_BLOB</c> (from PCP) or a <c>TPM2B_PUBLIC</c>.
    /// </summary>
    public static RSAParameters ParseEkPub(byte[] blob)
    {
        const uint BCRYPT_RSAPUBLIC_MAGIC = 0x31415352; // "RSA1"

        if (blob.Length >= 24 && BinaryPrimitives.ReadUInt32LittleEndian(blob) == BCRYPT_RSAPUBLIC_MAGIC)
        {
            var cbExp = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(8));
            var cbMod = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(12));
            var cbPrime1 = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(16));
            var cbPrime2 = BinaryPrimitives.ReadUInt32LittleEndian(blob.AsSpan(20));
            if (cbPrime1 != 0 || cbPrime2 != 0 || 24UL + cbExp + cbMod != (ulong)blob.Length)
                throw new FormatException("Malformed BCRYPT_RSAKEY_BLOB");

            return new RSAParameters
            {
                Exponent = TrimLeadingZeros(blob.AsSpan(24, (int)cbExp).ToArray()),
                Modulus = TrimLeadingZeros(blob.AsSpan(24 + (int)cbExp, (int)cbMod).ToArray()),
            };
        }

        var reader = new Reader(blob);
        var key = ParseRsaPublic(reader.ReadSized()).Key;
        if (reader.Remaining != 0)
            throw new FormatException("Trailing bytes after TPM2B_PUBLIC");

        return key;
    }

    // MakeCredential and its helpers are ported from Microsoft's TSS.MSR (TSS.NET), MIT licensed,
    // Copyright (c) Microsoft Corporation. Narrowed to SHA-256 and AES-128-CFB, the default RSA EK template.
    // https://github.com/microsoft/TSS.MSR/tree/52cb9f432318e8e95cdfeaf98b824ece89370744/TSS.NET/TSS.Net

    private static readonly byte[] ActivateEncodingParms = "IDENTITY\0"u8.ToArray();

    /// <summary>
    /// Returns <c>TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET</c>, as <c>PCP_TPM12_IDACTIVATION</c> expects.
    /// </summary>
    // TpmPublic.CreateActivationCredentials, TpmKey.cs#L318-L385
    public static byte[] MakeCredential(RSAParameters ekPub, byte[] aikName, byte[] secret)
    {
        const int symKeyBits = 128;

        var seed = RandomNumberGenerator.GetBytes(SHA256.HashSizeInBytes);
        var encSecret = OaepEncrypt(ekPub, seed, ActivateEncodingParms);

        var cvTpm2B = Tpm2B(secret);

        var symKey = KdfA(seed, "STORAGE", aikName, [], symKeyBits);
        var encIdentity = CfbEncrypt(symKey, cvTpm2B);

        var hmacKey = KdfA(seed, "INTEGRITY", [], [], SHA256.HashSizeInBits);
        var outerHmac = HMACSHA256.HashData(hmacKey, Concatenate(encIdentity, aikName));

        // IdObject(outerHmac, encIdentity), then encryptedSecret.
        return Concatenate(Tpm2B(Concatenate(Tpm2B(outerHmac), encIdentity)), Tpm2B(encSecret));
    }

    // KDF.KDFa, CryptoLib.cs#L633-L652. Whole bytes only, so ShiftRight is a truncation.
    public static byte[] KdfA(byte[] hmacKey, string label, byte[] contextU, byte[] contextV, int numBitsRequired)
    {
        if (numBitsRequired % 8 != 0)
            throw new ArgumentException("Only whole bytes are supported", nameof(numBitsRequired));

        const int bitsPerLoop = SHA256.HashSizeInBits;
        var numLoops = (numBitsRequired + bitsPerLoop - 1) / bitsPerLoop;
        var kdfStream = new byte[numLoops * bitsPerLoop / 8];
        for (var j = 0; j < numLoops; j++)
        {
            var toHmac = Concatenate(
                BigEndian((uint)(j + 1)),
                Encoding.UTF8.GetBytes(label), [0],
                contextU,
                contextV,
                BigEndian((uint)numBitsRequired));
            var fragment = HMACSHA256.HashData(hmacKey, toHmac);
            Array.Copy(fragment, 0, kdfStream, j * bitsPerLoop / 8, fragment.Length);
        }

        return kdfStream[..(numBitsRequired / 8)];
    }

    // SymCipher.Encrypt + EncryptCFB, CryptoSymm.cs#L205-L277, with the default zero IV (CryptoSymm.cs#L121).
    private static byte[] CfbEncrypt(byte[] key, byte[] data)
    {
        const int blockSize = 16;
        var unpadded = data.Length % blockSize;
        var paddingNeeded = unpadded == 0 ? 0 : blockSize - unpadded;
        var paddedData = new byte[data.Length + paddingNeeded];
        data.CopyTo(paddedData, 0);

        using var aes = Aes.Create();
        aes.Key = key;
        var iv = new byte[blockSize];
        for (var i = 0; i < paddedData.Length; i += iv.Length)
        {
            iv = aes.EncryptEcb(iv, PaddingMode.None);
            for (var j = 0; j < iv.Length; ++j)
                paddedData[i + j] = iv[j] ^= paddedData[i + j];
        }

        return unpadded == 0 ? paddedData : paddedData[..data.Length];
    }

    // RawRsa.OaepEncrypt, CryptoAsym.cs#L782-L793, with CryptoEncoders.OaepEncode, CryptoLib.cs#L259-L316.
    // Public key only, so BigInteger is fine.
    private static byte[] OaepEncrypt(RSAParameters key, byte[] message, byte[] encodingParameters)
    {
        var encLen = key.Modulus!.Length;
        var encodedMessageLength = encLen - 1;
        const int hashLength = SHA256.HashSizeInBytes;

        if (message.Length > encodedMessageLength - 2 * hashLength - 1)
            throw new ArgumentException("OaepEncode: Input message too long");

        var psLen = encodedMessageLength - message.Length - 2 * hashLength - 1;
        var pHash = SHA256.HashData(encodingParameters);
        var db = Concatenate(pHash, new byte[psLen], [1], message);

        var seed = RandomNumberGenerator.GetBytes(hashLength);
        var maskedDb = Xor(db, Mgf(seed, encodedMessageLength - hashLength));
        var maskedSeed = Xor(seed, Mgf(maskedDb, hashLength));
        var encoded = Concatenate(maskedSeed, maskedDb);

        var n = new BigInteger(key.Modulus, isUnsigned: true, isBigEndian: true);
        var e = new BigInteger(key.Exponent, isUnsigned: true, isBigEndian: true);
        var m = new BigInteger(encoded, isUnsigned: true, isBigEndian: true);
        var cipher = BigInteger.ModPow(m, e, n).ToByteArray(isUnsigned: true, isBigEndian: true);

        var result = new byte[encLen];
        cipher.CopyTo(result, encLen - cipher.Length);
        return result;
    }

    // CryptoLib.MGF, CryptoLib.cs#L220-L239
    private static byte[] Mgf(byte[] z, int length)
    {
        var t = new byte[length];
        var pos = 0;
        for (var j = 0u; pos < length; j++)
        {
            var tmp = SHA256.HashData(Concatenate(z, BigEndian(j)));
            foreach (var b in tmp)
            {
                t[pos++] = b;
                if (pos >= length)
                    break;
            }
        }

        return t;
    }

    private static byte[] Xor(byte[] a, byte[] b)
    {
        var res = new byte[a.Length];
        for (var j = 0; j < a.Length; j++)
        {
            res[j] = (byte)(a[j] ^ b[j]);
        }

        return res;
    }

    private static byte[] Tpm2B(byte[] data)
    {
        var res = new byte[2 + data.Length];
        BinaryPrimitives.WriteUInt16BigEndian(res, (ushort)data.Length);
        data.CopyTo(res, 2);
        return res;
    }

    private static byte[] Concatenate(params byte[][] parts)
    {
        var res = new byte[parts.Sum(p => p.Length)];
        var pos = 0;
        foreach (var part in parts)
        {
            part.CopyTo(res, pos);
            pos += part.Length;
        }

        return res;
    }

    /// <summary>
    /// RSASSA or RSAPSS with SHA-1 or SHA-256. PCP AIKs use RSASSA/SHA-1.
    /// </summary>
    public static bool VerifySignature(RSAParameters key, byte[] data, Signature signature)
    {
        RSASignaturePadding padding;
        switch (signature.Alg)
        {
            case TPM_ALG_RSASSA:
                padding = RSASignaturePadding.Pkcs1;
                break;
            case TPM_ALG_RSAPSS:
                padding = RSASignaturePadding.Pss;
                break;
            default:
                return false;
        }

        if (signature.Hash is not (TPM_ALG_SHA1 or TPM_ALG_SHA256))
            return false;

        try
        {
            using var rsa = RSA.Create(key);
            return rsa.VerifyData(data, signature.Bytes, HashName(signature.Hash), padding);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public static byte[] Hash(ushort alg, byte[] data)
    {
        return alg switch
        {
            TPM_ALG_SHA256 => SHA256.HashData(data),
            TPM_ALG_SHA1 => SHA1.HashData(data),
            _ => throw new NotSupportedException($"Unsupported hash algorithm 0x{alg:X4}")
        };
    }

    public static HashAlgorithmName HashName(ushort alg)
    {
        return alg switch
        {
            TPM_ALG_SHA256 => HashAlgorithmName.SHA256,
            TPM_ALG_SHA1 => HashAlgorithmName.SHA1,
            _ => throw new NotSupportedException($"Unsupported hash algorithm 0x{alg:X4}")
        };
    }

    private static byte[] BigEndian(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return bytes;
    }

    private static byte[] TrimLeadingZeros(byte[] bytes)
    {
        var i = 0;
        while (i < bytes.Length - 1 && bytes[i] == 0)
        {
            i++;
        }

        return bytes[i..];
    }

    private sealed class Reader(byte[] data)
    {
        private int _pos;

        public int Remaining => data.Length - _pos;

        public ushort ReadU16()
        {
            Ensure(2);
            var value = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(_pos));
            _pos += 2;
            return value;
        }

        public uint ReadU32()
        {
            Ensure(4);
            var value = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(_pos));
            _pos += 4;
            return value;
        }

        public byte[] ReadSized()
        {
            var size = ReadU16();
            Ensure(size);
            var value = data.AsSpan(_pos, size).ToArray();
            _pos += size;
            return value;
        }

        public void Skip(int count)
        {
            Ensure(count);
            _pos += count;
        }

        private void Ensure(int count)
        {
            if (_pos + count > data.Length)
                throw new FormatException($"Unexpected end of TPM structure at offset {_pos}");
        }
    }
}

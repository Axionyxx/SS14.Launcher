using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SS14.Launcher.Models.Attestation.Tpm;

namespace SS14.Launcher.Models.Attestation.Windows;

public sealed class PcpException(string step, int status)
    : Exception($"PCP step '{step}' failed: {NCrypt.DescribeStatus(status)}")
{
    public string Step { get; } = step;
    public int Status { get; } = status;

    public bool IsAccessDenied => Status is NCrypt.NTE_PERM or NCrypt.E_ACCESSDENIED;
    public bool IsNotFound => Status is NCrypt.NTE_BAD_KEYSET or NCrypt.NTE_NOT_FOUND;
}

/// <summary>
/// Wrapper around the Microsoft Platform Crypto Provider, which is how normal users get to talk to the TPM.
/// </summary>
public sealed class PcpTpm : IDisposable
{
    private IntPtr _provider;

    private PcpTpm(IntPtr provider)
    {
        _provider = provider;
    }

    public static PcpTpm Open()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The Platform Crypto Provider only exists on Windows.");

        Check("open-provider", NCrypt.NCryptOpenStorageProvider(out var provider, NCrypt.MS_PLATFORM_CRYPTO_PROVIDER, 0));
        return new PcpTpm(provider);
    }

    /// <summary>
    /// Something like <c>TPM-Version:2.0 -Level:0-Revision:1.38-VendorID:'INTC'-Firmware:...</c>.
    /// </summary>
    public string GetPlatformType()
    {
        var bytes = GetProperty(_provider, NCrypt.NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, "read-platform-type");
        return Encoding.Unicode.GetString(bytes).TrimEnd('\0');
    }

    /// <summary>
    /// As a <c>BCRYPT_RSAKEY_BLOB</c>.
    /// </summary>
    public byte[] GetEkPub()
    {
        var bytes = TryGetProperty(_provider, NCrypt.NCRYPT_PCP_RSA_EKPUB_PROPERTY, out var status);
        if (bytes != null)
            return bytes;

        bytes = TryGetProperty(_provider, NCrypt.NCRYPT_PCP_EKPUB_PROPERTY, out status);
        if (bytes != null)
            return bytes;

        throw new PcpException("read-ekpub", status);
    }

    /// <summary>
    /// Every EK certificate Windows knows about. Missing ones just get logged, plenty of firmware TPMs have none.
    /// </summary>
    public List<EkCertificate> GetEkCertificates(Action<string> log)
    {
        var certs = new List<EkCertificate>();

        var props = new[]
        {
            NCrypt.NCRYPT_PCP_RSA_EKNVCERT_PROPERTY,
            NCrypt.NCRYPT_PCP_EKNVCERT_PROPERTY,
            NCrypt.NCRYPT_PCP_EKCERT_PROPERTY,
        };

        foreach (var prop in props)
        {
            var bytes = TryGetProperty(_provider, prop, out var status);
            if (bytes == null)
            {
                log($"  {prop}: not available ({NCrypt.DescribeStatus(status)})");
                continue;
            }

            // The docs say DER. Windows 11 gives us an HCERTSTORE handle instead :3
            // Handle both in case some version actually does what the docs say.
            if (bytes.Length == IntPtr.Size)
            {
                var handle = MemoryMarshal.Read<IntPtr>(bytes);
                try
                {
                    // X509Store duplicates the handle, so we still close ours below.
                    using var store = new X509Store(handle);
                    log($"  {prop}: store with {store.Certificates.Count} certificate(s)");
                    foreach (var cert in store.Certificates)
                    {
                        AddUnique(certs, new EkCertificate(prop, cert));
                    }
                }
                catch (Exception e)
                {
                    log($"  {prop}: failed to read certificate store: {e.Message}");
                }
                finally
                {
                    NCrypt.CertCloseStore(handle, 0);
                }

                continue;
            }

            try
            {
                var cert = X509CertificateLoader.LoadCertificate(bytes);
                log($"  {prop}: DER certificate ({bytes.Length} bytes)");
                AddUnique(certs, new EkCertificate(prop, cert));
            }
            catch (Exception e)
            {
                log($"  {prop}: {bytes.Length} bytes but failed to parse as X.509: {e.Message}");
            }
        }

        // Per chip intermediates. The server can't get these anywhere else.
        using (var tbs = TbsTransport.TryOpen(log))
        {
            foreach (var cert in tbs == null ? [] : TpmEkChain.Read(tbs, log))
            {
                AddUnique(certs, new EkCertificate("NV EK chain", cert));
            }
        }

        return certs;

        static void AddUnique(List<EkCertificate> list, EkCertificate cert)
        {
            foreach (var existing in list)
            {
                if (existing.Certificate.RawDataMemory.Span.SequenceEqual(cert.Certificate.RawDataMemory.Span))
                    return;
            }

            list.Add(cert);
        }
    }

    public PcpKey? TryOpenKey(string name)
    {
        var status = NCrypt.NCryptOpenKey(_provider, out var key, name, 0, NCrypt.NCRYPT_SILENT_FLAG);
        if (status is NCrypt.NTE_BAD_KEYSET or NCrypt.NTE_NOT_FOUND)
            return null;

        Check("open-aik", status);
        return new PcpKey(key);
    }

    /// <summary>
    /// Makes a new AIK for the current user. Overwrites any old key with the same name.
    /// </summary>
    public unsafe PcpKey CreateAik(string name)
    {
        Check("create-aik", NCrypt.NCryptCreatePersistedKey(
            _provider,
            out var key,
            NCrypt.NCRYPT_RSA_ALGORITHM,
            name,
            0,
            NCrypt.NCRYPT_OVERWRITE_KEY_FLAG));

        var pcpKey = new PcpKey(key);
        try
        {
            // RSA 2048 is the default anyway, PCPTool doesn't bother setting it either.
            uint policy = NCrypt.NCRYPT_PCP_IDENTITY_KEY;
            Check("set-aik-usage-policy", NCrypt.NCryptSetProperty(
                key, NCrypt.NCRYPT_PCP_KEY_USAGE_POLICY_PROPERTY, (byte*)&policy, sizeof(uint), 0));

            Check("finalize-aik", NCrypt.NCryptFinalizeKey(key, NCrypt.NCRYPT_SILENT_FLAG));
        }
        catch
        {
            pcpKey.Dispose();
            throw;
        }

        return pcpKey;
    }

    /// <summary>
    /// Returns false if there was nothing to delete.
    /// </summary>
    public bool DeleteKey(string name)
    {
        var key = TryOpenKey(name);
        if (key == null)
            return false;

        key.Delete();
        return true;
    }

    public void Dispose()
    {
        if (_provider != IntPtr.Zero)
        {
            NCrypt.NCryptFreeObject(_provider);
            _provider = IntPtr.Zero;
        }
    }

    internal static void Check(string step, int status)
    {
        if (status != NCrypt.ERROR_SUCCESS)
            throw new PcpException(step, status);
    }

    internal static byte[] GetProperty(IntPtr handle, string property, string step)
    {
        return TryGetProperty(handle, property, out var status) ?? throw new PcpException(step, status);
    }

    private static unsafe byte[]? TryGetProperty(IntPtr handle, string property, out int status)
    {
        status = NCrypt.NCryptGetProperty(handle, property, null, 0, out var size, 0);
        if (status != NCrypt.ERROR_SUCCESS)
            return null;

        var buffer = new byte[size];
        fixed (byte* ptr = buffer)
        {
            status = NCrypt.NCryptGetProperty(handle, property, ptr, buffer.Length, out size, 0);
        }

        if (status != NCrypt.ERROR_SUCCESS)
            return null;

        return size == buffer.Length ? buffer : buffer.AsSpan(0, size).ToArray();
    }
}

public sealed class PcpKey : IDisposable
{
    private IntPtr _key;

    internal PcpKey(IntPtr key)
    {
        _key = key;
    }

    /// <summary>
    /// On TPM 2.0 this is <c>TPM2B_PUBLIC || TPM2B_CREATION_DATA || TPM2B_ATTEST || TPMT_SIGNATURE</c>.
    /// </summary>
    public byte[] GetIdBinding()
    {
        return PcpTpm.GetProperty(_key, NCrypt.NCRYPT_PCP_TPM12_IDBINDING_PROPERTY, "read-idbinding");
    }

    /// <summary>
    /// TPM2_ActivateCredential. Hand it the server's blob, get the secret back. Needs admin on Intel PTT.
    /// </summary>
    public unsafe byte[] Activate(byte[] activationBlob)
    {
        fixed (byte* ptr = activationBlob)
        {
            PcpTpm.Check("activate-set", NCrypt.NCryptSetProperty(
                _key, NCrypt.NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY, ptr, activationBlob.Length, 0));
        }

        return PcpTpm.GetProperty(_key, NCrypt.NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY, "activate-get");
    }

    /// <summary>
    /// Has the TPM sign a quote over <paramref name="nonce"/> with this key. Only works if it's an AIK.
    /// </summary>
    public unsafe byte[] CreatePlatformClaim(byte[] nonce, uint pcrMask)
    {
        var buffers = stackalloc NCrypt.NCryptBuffer[2];
        fixed (byte* pNonce = nonce)
        {
            buffers[0] = new NCrypt.NCryptBuffer
            {
                BufferType = NCrypt.NCRYPTBUFFER_TPM_PLATFORM_CLAIM_PCR_MASK,
                cbBuffer = sizeof(uint),
                pvBuffer = &pcrMask,
            };
            buffers[1] = new NCrypt.NCryptBuffer
            {
                BufferType = NCrypt.NCRYPTBUFFER_TPM_PLATFORM_CLAIM_NONCE,
                cbBuffer = (uint)nonce.Length,
                pvBuffer = pNonce,
            };

            var desc = new NCrypt.NCryptBufferDesc
            {
                ulVersion = NCrypt.NCRYPTBUFFER_VERSION,
                cBuffers = 2,
                pBuffers = buffers,
            };

            PcpTpm.Check("create-claim-size", NCrypt.NCryptCreateClaim(
                IntPtr.Zero, _key, NCrypt.NCRYPT_CLAIM_PLATFORM, &desc, null, 0, out var size, 0));

            var claim = new byte[size];
            fixed (byte* pClaim = claim)
            {
                PcpTpm.Check("create-claim", NCrypt.NCryptCreateClaim(
                    IntPtr.Zero, _key, NCrypt.NCRYPT_CLAIM_PLATFORM, &desc, pClaim, claim.Length, out size, 0));
            }

            return size == claim.Length ? claim : claim.AsSpan(0, size).ToArray();
        }
    }

    /// <summary>
    /// Frees the handle too.
    /// </summary>
    public void Delete()
    {
        // Every other call takes NCRYPT_SILENT_FLAG just fine. This one gives NTE_BAD_FLAGS. WHY.
        PcpTpm.Check("delete-aik", NCrypt.NCryptDeleteKey(_key, 0));
        _key = IntPtr.Zero;
    }

    public void Dispose()
    {
        if (_key != IntPtr.Zero)
        {
            NCrypt.NCryptFreeObject(_key);
            _key = IntPtr.Zero;
        }
    }
}

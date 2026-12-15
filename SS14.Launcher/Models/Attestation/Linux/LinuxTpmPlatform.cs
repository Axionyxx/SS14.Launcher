using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using SS14.Launcher.Errors;
using SS14.Launcher.Models.Attestation.Tpm;
using static SS14.Launcher.Models.Attestation.Tpm.Tpm2Commands;

namespace SS14.Launcher.Models.Attestation.Linux;

/// <summary>
/// Raw TPM 2.0 commands on /dev/tpmrm0. No root needed, but the user has to be allowed to open the device,
/// which usually means being in the tss group.
/// </summary>
/// <remarks>
/// We never change anything persistent on the TPM. The EK and SRK are recreated from their templates when needed
/// (same template and seed always gives the same key) and flushed when we're done.
/// </remarks>
[SupportedOSPlatform("linux")]
public sealed class LinuxTpmPlatform : ITpmPlatform
{
    private const uint EkCertIndex = 0x01C00002;
    private const uint EkNonceIndex = 0x01C00003;
    private const uint EkTemplateIndex = 0x01C00004;
    private const uint PersistentEkHandle = 0x81010001;

    private readonly Action<string> _log;
    private readonly Func<ITpmTransport> _openTransport;
    private readonly LinuxAikStore _store;
    private readonly string _ekCertCachePath;

    private ITpmTransport? _tpm;
    private Ek? _ek;
    private uint? _srk;

    private sealed record Ek(uint Handle, byte[] Public, bool Transient);

    public LinuxTpmPlatform(Action<string> log) : this(log, LinuxTpmDevice.Open, LinuxAikStore.DefaultPath)
    {
    }

    /// <summary>For poking at this with some other transport, like TBS on Windows.</summary>
    internal LinuxTpmPlatform(Action<string> log, Func<ITpmTransport> openTransport, string aikPath)
    {
        _log = log;
        _openTransport = openTransport;
        _store = new LinuxAikStore(aikPath);
        _ekCertCachePath = Path.Combine(Path.GetDirectoryName(aikPath)!, "ek-cert.der");
    }

    private ITpmTransport Tpm => _tpm ?? throw new InvalidOperationException("Not opened yet");

    public string PlatformId => "linux-tpm";

    public void Open()
    {
        _tpm = _openTransport();
    }

    public bool IsTpm20()
    {
        // tpmrm only exists for 2.0 TPMs, so if we got this far it is one.
        return true;
    }

    public AttestationRunResult? CheckCanEnroll()
    {
        return null;
    }

    public byte[] ReadEkPub()
    {
        var ek = GetEk();
        return new TpmWriter().Sized(ek.Public).ToArray();
    }

    public List<EkCertificate> ReadEkCertificates()
    {
        var certs = new List<EkCertificate>();

        if (TpmEkChain.ReadNv(Tpm, EkCertIndex, _log) is { } data)
        {
            var found = new List<X509Certificate2>();
            TpmEkChain.ParseCertificates(StripCertHeader(data), found);
            _log($"  NV 0x{EkCertIndex:X8} holds {found.Count} certificate(s)");
            foreach (var cert in found)
            {
                certs.Add(new EkCertificate("NV EK certificate", cert));
            }
        }

        if (certs.Count == 0 && GetManufacturer(Tpm) == AmdEkCertificateService.ManufacturerAmd)
        {
            if (AmdEkCertificateService.Get(GetEk().Public, _ekCertCachePath, _log) is { } amd)
            {
                _log($"  Got it: {amd.Subject}");
                certs.Add(new EkCertificate("AMD download", amd));
            }
        }

        foreach (var cert in TpmEkChain.Read(Tpm, _log))
        {
            certs.Add(new EkCertificate("NV EK chain", cert));
        }

        return certs;
    }

    public IAik? OpenAik()
    {
        var stored = _store.Read(_log);
        if (stored == null)
            return null;

        try
        {
            var handle = Load(Tpm, GetSrk(), stored.Private, stored.Public);
            return new Aik(Tpm, handle, stored.IdBinding);
        }
        catch (TpmException e) when (!e.IsBadAuth)
        {
            // Most likely the TPM got cleared, which changes the SRK. Enrolling again overwrites the file.
            _log($"  Stored AIK doesn't load anymore: {e.Message}");
            return null;
        }
    }

    public IAik CreateAik()
    {
        return CreateAik(save: true);
    }

    /// <summary>Never saved, so it only lives in the TPM until Dispose flushes it.</summary>
    public IAik CreateTemporaryAik()
    {
        return CreateAik(save: false);
    }

    private IAik CreateAik(bool save)
    {
        var srk = GetSrk();
        var created = Create(Tpm, srk, TpmTemplates.RsaAik());
        var handle = Load(Tpm, srk, created.Private, created.Public);

        try
        {
            var (attest, signature) = CertifyCreation(Tpm, handle, handle, created.CreationHash, created.CreationTicket);

            // Same layout as PCP's idBinding, so the server checks both the same way.
            var binding = new TpmWriter()
                .Sized(created.Public)
                .Sized(created.CreationData)
                .Sized(attest)
                .Bytes(signature)
                .ToArray();

            if (save)
            {
                _store.Write(new StoredAik(created.Private, created.Public, binding));
                _log($"  Saved to {_store.Path}");
            }

            return new Aik(Tpm, handle, binding);
        }
        catch
        {
            Flush(Tpm, handle);
            throw;
        }
    }

    public bool DeleteAik()
    {
        return _store.Delete();
    }

    public Task<ICredentialActivator> PrepareActivationAsync(IAik aik)
    {
        return Task.FromResult<ICredentialActivator>(new Activator(Tpm, ((Aik)aik).Handle, GetEk().Handle));
    }

    public AttestationRunResult? Classify(Exception e)
    {
        switch (e)
        {
            case FileNotFoundException or DirectoryNotFoundException:
                return AttestationRunResult.Unsupported(AttestationUnsupportedReason.NoTpm,
                    $"No {LinuxTpmDevice.DevicePath}, so no TPM 2.0 (or it's off in the BIOS).");
            case UnauthorizedAccessException:
                return AttestationRunResult.Unsupported(AttestationUnsupportedReason.NoTpmAccess,
                    $"Not allowed to open {LinuxTpmDevice.DevicePath}. Is the user in the tss group?",
                    ErrorCodes.AttTpmAccessDenied);
            case TpmException { IsBadAuth: true } tpm:
                return AttestationRunResult.Unsupported(AttestationUnsupportedReason.TpmLocked,
                    $"The TPM has a password set: {tpm.Message}");
            case EkCertificateDownloadException:
                return new AttestationRunResult(AttestationOutcome.Failed, e.Message, ErrorCodes.AttEkCertDownload);
            case TpmException or TpmTransportException or IOException:
                return new AttestationRunResult(AttestationOutcome.Failed, e.Message, ErrorCodes.AttTpm);
            default:
                return null;
        }
    }

    public void Dispose()
    {
        if (_tpm == null)
            return;

        if (_srk is { } srk)
            Flush(_tpm, srk);

        if (_ek is { Transient: true } ek)
            Flush(_tpm, ek.Handle);

        _tpm.Dispose();
        _tpm = null;
    }

    private uint GetSrk()
    {
        _srk ??= CreatePrimary(Tpm, TPM_RH_OWNER, TpmTemplates.EccSrk()).Handle;
        return _srk.Value;
    }

    /// <summary>
    /// The EK the certificate is for. Uses the persistent one if someone (tpm2-tools, the firmware) put it at the
    /// usual handle, otherwise makes it again from the template. Can take a few seconds on slow TPMs.
    /// </summary>
    private Ek GetEk()
    {
        if (_ek != null)
            return _ek;

        var template = ReadNvQuiet(EkTemplateIndex);
        if (template != null)
            _log("  The manufacturer has a custom EK template in NV, using that");

        template ??= TpmTemplates.RsaEk(ReadNvQuiet(EkNonceIndex));

        if (ReadPublic(Tpm, PersistentEkHandle) is { } persistent && SameKeyType(persistent, template))
        {
            _log($"  Using the persistent EK at 0x{PersistentEkHandle:X8}");
            return _ek = new Ek(PersistentEkHandle, persistent, Transient: false);
        }

        try
        {
            var (handle, pub) = CreatePrimary(Tpm, TPM_RH_ENDORSEMENT, template);
            _log("  Made the EK from its template");
            return _ek = new Ek(handle, pub, Transient: true);
        }
        catch (TpmException e) when (!e.IsBadAuth)
        {
            throw new EkUnavailableException(e.Message, e);
        }
    }

    private byte[]? ReadNvQuiet(uint index)
    {
        // Missing is the normal case for these, no need to spam the log about it.
        return TpmEkChain.ReadNv(Tpm, index, _ => { });
    }

    /// <summary>
    /// Everything up to the unique field matches, so it's an EK made from this template and not some other key
    /// someone parked there.
    /// </summary>
    private static bool SameKeyType(byte[] pub, byte[] template)
    {
        // RSA templates end with unique, which is the modulus once the key exists.
        int fixedLength;
        try
        {
            fixedLength = template.Length - 2 - Tpm2.ParseRsaPublic(template).Key.Modulus!.Length;
        }
        catch (FormatException)
        {
            return false;
        }

        return pub.Length >= fixedLength && pub.AsSpan(0, fixedLength).SequenceEqual(template.AsSpan(0, fixedLength));
    }

    /// <summary>
    /// Some TPMs put a small TCG header in front of the DER: 0x10 0x01 0x00 and a u16 length.
    /// </summary>
    private static byte[] StripCertHeader(byte[] data)
    {
        return data.Length > 5 && data[0] == 0x10 && data[1] == 0x01 && data[2] == 0x00 ? data[5..] : data;
    }

    private sealed class Aik(ITpmTransport tpm, uint handle, byte[] idBinding) : IAik
    {
        public uint Handle { get; } = handle;

        public byte[] GetIdBinding()
        {
            return idBinding;
        }

        public QuoteEvidence CreateQuote(byte[] nonce)
        {
            var (attest, signature) = Quote(tpm, Handle, nonce, TpmTemplates.Pcr0Sha256());
            return QuoteEvidence.Raw(attest, signature);
        }

        public void Dispose()
        {
            Flush(tpm, Handle);
        }
    }

    /// <summary>
    /// The EK only answers to a policy session that has done PolicySecret on the endorsement hierarchy.
    /// </summary>
    private sealed class Activator(ITpmTransport tpm, uint aik, uint ek) : ICredentialActivator
    {
        public string StepName => "activate-credential";

        public Task<byte[]> ActivateAsync(byte[] credentialBlob)
        {
            return Task.Run(() =>
            {
                var session = StartPolicySession(tpm);
                try
                {
                    PolicySecret(tpm, TPM_RH_ENDORSEMENT, session);
                    return ActivateCredential(tpm, aik, ek, session, credentialBlob);
                }
                finally
                {
                    // Usually already gone, sessions without continueSession die after one use.
                    Flush(tpm, session);
                }
            });
        }

        public ValueTask DisposeAsync()
        {
            return ValueTask.CompletedTask;
        }
    }
}

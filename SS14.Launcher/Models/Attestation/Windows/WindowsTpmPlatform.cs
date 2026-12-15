using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Threading.Tasks;
using SS14.Launcher.Errors;
using SS14.Launcher.Models.Attestation.Tpm;

namespace SS14.Launcher.Models.Attestation.Windows;

/// <summary>
/// PCP for almost everything, plus the elevated helper for activation.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsTpmPlatform : ITpmPlatform
{
    public const string AikName = "SS14-DeviceAttestation-AIK";
    private const string TemporaryAikName = "SS14-DeviceAttestation-SelfTest";

    private readonly Action<string> _log;
    private PcpTpm? _pcp;

    public WindowsTpmPlatform(Action<string> log)
    {
        _log = log;
        _log($"Process elevated: {IsElevated()}");
    }

    private PcpTpm Pcp => _pcp ?? throw new InvalidOperationException("Not opened yet");

    public string PlatformId => "windows-pcp";

    public void Open()
    {
        _pcp = PcpTpm.Open();
    }

    public bool IsTpm20()
    {
        var platform = Pcp.GetPlatformType();
        _log($"  {platform}");
        return platform.Contains("TPM-Version:2.0", StringComparison.Ordinal);
    }

    public AttestationRunResult? CheckCanEnroll()
    {
        if (IsElevated() || File.Exists(ElevatedTpmSession.GetHelperPath()))
            return null;

        return AttestationRunResult.Unsupported(AttestationUnsupportedReason.HelperMissing,
            $"Elevated helper not found at {ElevatedTpmSession.GetHelperPath()}.");
    }

    public byte[] ReadEkPub()
    {
        try
        {
            return Pcp.GetEkPub();
        }
        catch (PcpException e) when (!e.IsAccessDenied)
        {
            throw new EkUnavailableException(e.Message, e);
        }
    }

    public List<EkCertificate> ReadEkCertificates()
    {
        return Pcp.GetEkCertificates(_log);
    }

    public IAik? OpenAik()
    {
        return Pcp.TryOpenKey(AikName) is { } key ? new Aik(key, AikName) : null;
    }

    public IAik CreateAik()
    {
        return new Aik(Pcp.CreateAik(AikName), AikName);
    }

    public IAik CreateTemporaryAik()
    {
        return new Aik(Pcp.CreateAik(TemporaryAikName), TemporaryAikName, temporary: true);
    }

    public bool DeleteAik()
    {
        return Pcp.DeleteKey(AikName);
    }

    public async Task<ICredentialActivator> PrepareActivationAsync(IAik aik)
    {
        if (IsElevated())
            return new InProcessActivator(((Aik)aik).Key);

        // Intel PTT refuses to activate without admin. Why??? Fuck you Intel...
        _log("[start-elevated-helper]");
        return new HelperActivator(await ElevatedTpmSession.StartAsync(((Aik)aik).Name, _log));
    }

    public AttestationRunResult? Classify(Exception e)
    {
        switch (e)
        {
            case ElevationException { UserDeclined: true }:
                return new AttestationRunResult(AttestationOutcome.Declined, e.Message, ErrorCodes.AttElevationDeclined);
            case ElevationException:
                return new AttestationRunResult(AttestationOutcome.AccessDenied, $"Elevated helper: {e.Message}",
                    ErrorCodes.AttElevationFailed);
            case PcpException { IsAccessDenied: true } pcp:
                return new AttestationRunResult(AttestationOutcome.AccessDenied,
                    $"Access denied at step '{pcp.Step}': {pcp.Message}", ErrorCodes.AttTpmAccessDenied);
            // No TPM, or it's off in the BIOS.
            case PcpException { Step: "open-provider" or "read-platform-type" } pcp:
                return AttestationRunResult.Unsupported(AttestationUnsupportedReason.NoTpm,
                    $"TPM not available: {pcp.Message}");
            case PcpException pcp:
                return new AttestationRunResult(AttestationOutcome.Failed, pcp.Message, ErrorCodes.AttTpm);
            default:
                return null;
        }
    }

    public void Dispose()
    {
        _pcp?.Dispose();
        _pcp = null;
    }

    private static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private sealed class Aik(PcpKey key, string name, bool temporary = false) : IAik
    {
        public PcpKey Key { get; } = key;

        /// <summary>The helper opens it again by name on its side.</summary>
        public string Name { get; } = name;

        public byte[] GetIdBinding()
        {
            return Key.GetIdBinding();
        }

        public QuoteEvidence CreateQuote(byte[] nonce)
        {
            return QuoteEvidence.PlatformClaim(Key.CreatePlatformClaim(nonce, pcrMask: 0x1));
        }

        public void Dispose()
        {
            if (temporary)
            {
                try
                {
                    Key.Delete();
                }
                catch (PcpException)
                {
                    // Not the end of the world, the next self-test overwrites it.
                }
            }

            Key.Dispose();
        }
    }

    /// <summary>Already admin, so no helper needed. Mostly happens when debugging from an elevated IDE.</summary>
    private sealed class InProcessActivator(PcpKey key) : ICredentialActivator
    {
        public string StepName => "activate-credential";

        public Task<byte[]> ActivateAsync(byte[] credentialBlob)
        {
            return Task.Run(() => key.Activate(credentialBlob));
        }

        public ValueTask DisposeAsync()
        {
            return ValueTask.CompletedTask;
        }
    }

    private sealed class HelperActivator(ElevatedTpmSession session) : ICredentialActivator
    {
        public string StepName => "activate-credential-elevated";

        public Task<byte[]> ActivateAsync(byte[] credentialBlob)
        {
            return session.ActivateAsync(credentialBlob);
        }

        public ValueTask DisposeAsync()
        {
            return session.DisposeAsync();
        }
    }
}

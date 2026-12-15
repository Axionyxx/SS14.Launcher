using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using SS14.Launcher.Models.Attestation.Linux;
using SS14.Launcher.Models.Attestation.Tpm;
using SS14.Launcher.Models.Attestation.Windows;

namespace SS14.Launcher.Models.Attestation;

/// <summary>
/// Everything the runner needs from the TPM, without caring which OS it's on.
/// </summary>
/// <remarks>
/// All the sync methods block, sometimes for seconds. The runner puts them on the thread pool.
/// </remarks>
public interface ITpmPlatform : IDisposable
{
    /// <summary>Tells the server what format our blobs are in.</summary>
    string PlatformId { get; }

    void Open();

    /// <summary>False for TPM 1.2, which we don't bother with.</summary>
    bool IsTpm20();

    /// <summary>
    /// Anything that would stop enrolling that we can spot without touching the TPM. Null if it looks fine.
    /// </summary>
    AttestationRunResult? CheckCanEnroll();

    /// <summary>The EK public key, in whatever format the server should get.</summary>
    /// <exception cref="EkUnavailableException"/>
    byte[] ReadEkPub();

    List<EkCertificate> ReadEkCertificates();

    IAik? OpenAik();
    IAik CreateAik();
    bool DeleteAik();

    /// <summary>
    /// A throwaway AIK for the self-test
    /// </summary>
    IAik CreateTemporaryAik();

    /// <summary>
    /// Gets ready to activate. This is where any admin prompt happens, so it can take as long as the user wants.
    /// </summary>
    Task<ICredentialActivator> PrepareActivationAsync(IAik aik);

    /// <summary>
    /// Turns this platform's own exceptions into a result. Null if it's not one of ours.
    /// </summary>
    AttestationRunResult? Classify(Exception e);
}

public interface IAik : IDisposable
{
    /// <summary>The AIK's public area plus proof the TPM made it, the layout PCP calls an idBinding.</summary>
    byte[] GetIdBinding();

    /// <summary>A quote over PCR 0 with the server's nonce in it.</summary>
    QuoteEvidence CreateQuote(byte[] nonce);
}

/// <summary>
/// Windows wraps the quote in a PCP platform claim, everyone else sends the TPM's own structures.
/// </summary>
public sealed record QuoteEvidence(byte[]? Claim = null, byte[]? Quote = null, byte[]? Signature = null)
{
    public static QuoteEvidence PlatformClaim(byte[] claim) => new(Claim: claim);

    /// <param name="quote">TPMS_ATTEST</param>
    /// <param name="signature">TPMT_SIGNATURE</param>
    public static QuoteEvidence Raw(byte[] quote, byte[] signature) => new(Quote: quote, Signature: signature);

    public int Length => (Claim?.Length ?? 0) + (Quote?.Length ?? 0) + (Signature?.Length ?? 0);
}

public interface ICredentialActivator : IAsyncDisposable
{
    /// <summary>For the logs.</summary>
    string StepName { get; }

    Task<byte[]> ActivateAsync(byte[] credentialBlob);
}

/// <summary>
/// The TPM has no EK we can use, as opposed to us not being allowed to look.
/// </summary>
public sealed class EkUnavailableException(string message, Exception? inner = null) : Exception(message, inner);

public static class TpmPlatform
{
    public static bool IsSupported => OperatingSystem.IsWindows() || OperatingSystem.IsLinux();

    /// <returns>Null if this OS isn't supported.</returns>
    public static ITpmPlatform? Create(Action<string> log)
    {
        if (OperatingSystem.IsWindows())
            return new WindowsTpmPlatform(log);

        if (OperatingSystem.IsLinux())
            return new LinuxTpmPlatform(log);

        return null;
    }
}

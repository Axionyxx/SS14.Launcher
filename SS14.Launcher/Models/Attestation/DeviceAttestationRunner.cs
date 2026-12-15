using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using SS14.Launcher.Api;
using SS14.Launcher.Errors;
using SS14.Launcher.Models.Attestation.Tpm;

namespace SS14.Launcher.Models.Attestation;

public enum AttestationOutcome
{
    Attested,
    Enrolled,

    NotEnrolled,

    /// <summary>They said no to UAC.</summary>
    Declined,

    Unsupported,
    AccessDenied,

    /// <summary>The server said no.</summary>
    Rejected,
    TimedOut,
    Failed,

    /// <summary>Dev tab buttons that don't do a full run.</summary>
    Done,
}

public enum AttestationUnsupportedReason
{
    UnsupportedOs,

    /// <summary>No TPM, an ancient 1.2 one, or it's switched off in the BIOS.</summary>
    NoTpm,

    /// <summary>Linux: there's a TPM, but we can't open /dev/tpmrm0. Usually not in the tss group.</summary>
    NoTpmAccess,

    /// <summary>Someone set a password on the TPM's hierarchies. We won't guess it.</summary>
    TpmLocked,

    /// <summary>Nothing to vouch for the EK, so the server would turn it away anyway.</summary>
    NoEkCertificate,

    /// <summary>The server has never heard of whoever made this TPM.</summary>
    EkUntrusted,

    /// <summary>No helper exe, so no admin, so no enrolling.</summary>
    HelperMissing,

    ServerDisabled,
}

/// <param name="Code">Always set when something went wrong.</param>
/// <param name="Reason">Only set for <see cref="AttestationOutcome.Unsupported"/>.</param>
public sealed record AttestationRunResult(
    AttestationOutcome Outcome,
    string Summary,
    ErrorCode? Code = null,
    DateTimeOffset? ExpiresAt = null,
    AttestationUnsupportedReason? Reason = null)
{
    public static AttestationRunResult Unsupported(AttestationUnsupportedReason reason, string summary,
        ErrorCode? code = null)
    {
        return new AttestationRunResult(AttestationOutcome.Unsupported, summary, code, Reason: reason);
    }
}

/// <summary>
/// One go at attesting the session that <c>token</c> belongs to.
/// </summary>
/// <remarks>
/// <see cref="EnrollAsync"/> happens once per key. It proves the AIK and the EK live on the same TPM.
/// After that it's just <see cref="AttestAsync"/>, which signs a nonce from the server.
/// Anything OS specific lives behind <see cref="ITpmPlatform"/>.
/// </remarks>
public sealed partial class DeviceAttestationRunner
{
    private static readonly TimeSpan StepTimeout = TimeSpan.FromSeconds(10);

    // Making an RSA key inside some TPMs is really slow. Linux may have to do that just to read the EK.
    private static readonly TimeSpan KeyGenStepTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan TotalTimeout = TimeSpan.FromSeconds(30);

    // Long, an admin prompt can just sit there.
    private static readonly TimeSpan EnrollTimeout = TimeSpan.FromMinutes(5);

    // Challenges die after 60 seconds on the server, so grab a fresh one if getting ready took a while.
    private static readonly TimeSpan ChallengeReuseLimit = TimeSpan.FromSeconds(45);

    private readonly Action<string> _log;
    private readonly AttestApi _api;
    private readonly string? _token;

    /// <param name="token">Can be null, but then only the local dev stuff works.</param>
    public DeviceAttestationRunner(Action<string> log, AttestApi api, string? token)
    {
        _log = log;
        _api = api;
        _token = token;
    }

    /// <summary>
    /// Proves the AIK lives on this TPM. Keeps the old AIK if there is one, so a failed attempt can't break a
    /// key that was working fine.
    /// </summary>
    /// <remarks>
    /// Anything that could make this fail gets checked before any admin prompt, so nobody types in a password for
    /// nothing. In theory...
    /// </remarks>
    public Task<AttestationRunResult> EnrollAsync()
    {
        return Run("Enroll", EnrollTimeout, async (tpm, token, cancel) =>
        {
            if (tpm.CheckCanEnroll() is { } cantEnroll)
                return cantEnroll;

            var (ek, unsupported) = await ReadEnrollableEk(tpm, cancel);
            if (unsupported != null)
                return unsupported;

            var ekBlob = ek!.Blob;
            var certs = ek.Certificates.Select(c => c.Certificate.RawData).ToList();

            var aik = await Step("open-aik", tpm.OpenAik, cancel);
            _log(aik != null ? "  Reusing existing AIK" : "  No existing AIK, creating one");
            aik ??= await Step("create-aik", tpm.CreateAik, cancel, KeyGenStepTimeout);

            using (aik)
            {
                var idBinding = await Step("read-idbinding", aik.GetIdBinding, cancel);

                // Server checks the EK here, so do this before bothering anyone with an admin prompt.
                var challengeAge = Stopwatch.StartNew();
                var start = await ServerStep("server-enroll-start",
                    () => _api.EnrollStartAsync(token, tpm.PlatformId, ekBlob, certs, idBinding, cancel));

                await using var activator = await tpm.PrepareActivationAsync(aik);

                if (challengeAge.Elapsed > ChallengeReuseLimit)
                {
                    start = await ServerStep("server-enroll-restart",
                        () => _api.EnrollStartAsync(token, tpm.PlatformId, ekBlob, certs, idBinding, cancel));
                }

                var secret = await AsyncStep(activator.StepName, () => activator.ActivateAsync(start.CredentialBlob), cancel);

                var expires = await ServerStep("server-enroll-finish",
                    () => _api.EnrollFinishAsync(token, start.AttemptId, secret, cancel));

                return new AttestationRunResult(AttestationOutcome.Enrolled, "Enrolled and attested.", ExpiresAt: expires);
            }
        });
    }

    /// <summary>
    /// Signs the server's nonce with the AIK, no admin needed.
    /// </summary>
    public Task<AttestationRunResult> AttestAsync()
    {
        return Run("Attest", TotalTimeout, async (tpm, token, cancel) =>
        {
            using var aik = await Step("open-aik", tpm.OpenAik, cancel);
            if (aik == null)
                return await NotEnrolled(tpm, "No AIK on this machine.", cancel);

            var aikName = Tpm2.ParseIdBindingAik(await Step("read-idbinding", aik.GetIdBinding, cancel)).Name();
            _log($"  AIK name: {Convert.ToHexString(aikName)}");

            var start = await ServerStep("server-attest-start", () => _api.AttestStartAsync(token, aikName, cancel));
            if (start == null)
                return await NotEnrolled(tpm, "The server doesn't know this AIK.", cancel);

            var quote = await Step("create-quote", () => aik.CreateQuote(start.Nonce), cancel);
            _log($"  {quote.Length} bytes of quote");

            var expires = await ServerStep("server-attest-finish",
                () => _api.AttestFinishAsync(token, start.AttemptId, quote, cancel));

            return new AttestationRunResult(AttestationOutcome.Attested, "Attested.", ExpiresAt: expires);
        });
    }

    /// <summary>
    /// Just prints the EK and its certificates. Doesn't touch the AIK or the server.
    /// </summary>
    public Task<AttestationRunResult> ReadEkAsync()
    {
        return Run("Read EK", TotalTimeout, needsServer: false, async (tpm, _, cancel) =>
        {
            var ekPub = await Step("read-ekpub", tpm.ReadEkPub, cancel, KeyGenStepTimeout);
            var key = Tpm2.ParseEkPub(ekPub, out var format);
            _log($"  {format}, RSA {key.Modulus!.Length * 8} bit");

            var certs = await Step("read-ekcerts", tpm.ReadEkCertificates, cancel);
            foreach (var cert in certs)
            {
                _log($"  [{cert.Source}] {cert.Certificate.Subject} <- {cert.Certificate.Issuer}");
            }

            return new AttestationRunResult(AttestationOutcome.Done, $"{certs.Count} EK certificate(s).");
        });
    }

    /// <summary>
    /// We need to enroll. Saying so brings up the popup, so make sure enrolling can actually work first.
    /// </summary>
    private async Task<AttestationRunResult> NotEnrolled(ITpmPlatform tpm, string summary, CancellationToken cancel)
    {
        if (tpm.CheckCanEnroll() is { } cantEnroll)
            return cantEnroll;

        var (_, unsupported) = await ReadEnrollableEk(tpm, cancel);
        return unsupported ?? new AttestationRunResult(AttestationOutcome.NotEnrolled, summary);
    }

    private sealed record EnrollableEk(byte[] Blob, List<EkCertificate> Certificates);

    /// <summary>
    /// Reads the EK and makes sure there's a certificate for it, otherwise the server won't believe us.
    /// </summary>
    private async Task<(EnrollableEk? Ek, AttestationRunResult? Unsupported)> ReadEnrollableEk(
        ITpmPlatform tpm,
        CancellationToken cancel)
    {
        byte[] blob;
        RSAParameters ekPub;
        try
        {
            blob = await Step("read-ekpub", tpm.ReadEkPub, cancel, KeyGenStepTimeout);
            ekPub = Tpm2.ParseEkPub(blob, out var format);
            _log($"  {format}, RSA {ekPub.Modulus!.Length * 8} bit");
        }
        catch (Exception e) when (e is EkUnavailableException or FormatException
                                      or NotSupportedException or ArgumentException)
        {
            return (null, AttestationRunResult.Unsupported(AttestationUnsupportedReason.NoEkCertificate,
                $"No usable RSA EK: {e.Message}"));
        }

        var certs = await Step("read-ekcerts", tpm.ReadEkCertificates, cancel);
        _log($"  {certs.Count} certificate(s) total");

        if (!HasEkCertificate(ekPub, certs))
        {
            return (null, AttestationRunResult.Unsupported(AttestationUnsupportedReason.NoEkCertificate,
                "No EK certificate for this TPM."));
        }

        return (new EnrollableEk(blob, certs), null);
    }

    /// <summary>
    /// Some vendors use RSAES-OAEP keys, which .NET can't read :(
    /// If we hit one, let the server figure it out (and probably fail too because its also .NET :P)
    /// </summary>
    private static bool HasEkCertificate(RSAParameters ekPub, List<EkCertificate> certs)
    {
        foreach (var cert in certs)
        {
            try
            {
                using var rsa = cert.Certificate.GetRSAPublicKey();
                if (rsa == null)
                    continue;

                if (rsa.ExportParameters(false).Modulus.AsSpan().SequenceEqual(ekPub.Modulus))
                    return true;
            }
            catch (CryptographicException)
            {
                return true;
            }
        }

        return false;
    }

    public Task<AttestationRunResult> DeleteAikAsync()
    {
        return Run("Delete AIK", TotalTimeout, needsServer: false, async (tpm, _, cancel) =>
        {
            var deleted = await Step("delete-aik", tpm.DeleteAik, cancel);
            return new AttestationRunResult(AttestationOutcome.Done, deleted ? "AIK deleted." : "No AIK to delete.");
        });
    }

    private Task<AttestationRunResult> Run(
        string title,
        TimeSpan timeout,
        Func<ITpmPlatform, string, CancellationToken, Task<AttestationRunResult>> body)
    {
        return Run(title, timeout, needsServer: true, body);
    }

    private async Task<AttestationRunResult> Run(
        string title,
        TimeSpan timeout,
        bool needsServer,
        Func<ITpmPlatform, string, CancellationToken, Task<AttestationRunResult>> body)
    {
        var total = Stopwatch.StartNew();
        using var cts = new CancellationTokenSource(timeout);

        _log($"=== {title}, {DateTime.Now:yyyy-MM-dd HH:mm:ss} ===");

        using var tpm = TpmPlatform.Create(_log);

        AttestationRunResult result;
        if (tpm == null)
        {
            result = AttestationRunResult.Unsupported(AttestationUnsupportedReason.UnsupportedOs, "Unsupported OS, cannot continue.");
        }
        else if (needsServer && _token == null)
        {
            result = new AttestationRunResult(AttestationOutcome.Failed, "Not logged in.", ErrorCodes.AttUnexpected);
        }
        else
        {
            try
            {
                await Step("open-provider", () => { tpm.Open(); return true; }, cts.Token);

                result = await Step("read-platform-type", tpm.IsTpm20, cts.Token)
                    ? await body(tpm, _token ?? "", cts.Token)
                    : AttestationRunResult.Unsupported(AttestationUnsupportedReason.NoTpm, "Not a TPM 2.0, skipping.");
            }
            catch (Exception e)
            {
                result = Classify(tpm, e, timeout);
            }
        }

        _log($"=== {result.Outcome} after {total.ElapsedMilliseconds} ms{(result.Code is { } c ? $" ({c})" : "")}: {result.Summary}");
        return result;
    }

    private AttestationRunResult Classify(ITpmPlatform tpm, Exception e, TimeSpan timeout)
    {
        if (tpm.Classify(e) is { } platformResult)
            return platformResult;

        switch (e)
        {
            case AttestApiException { IsDisabled: true }:
                return AttestationRunResult.Unsupported(AttestationUnsupportedReason.ServerDisabled,
                    "Disabled on the server.");
            case AttestApiException { ServerError: "ek_untrusted" } api:
                return AttestationRunResult.Unsupported(AttestationUnsupportedReason.EkUntrusted, api.Message, api.Code);
            case AttestApiException { ServerError: not null } api:
                return new AttestationRunResult(AttestationOutcome.Rejected, api.Message, api.Code);
            case AttestApiException api:
                return new AttestationRunResult(AttestationOutcome.Failed, api.Message, api.Code);
            case OperationCanceledException:
                return new AttestationRunResult(AttestationOutcome.TimedOut,
                    $"Timed out (total budget {timeout.TotalSeconds} s).", ErrorCodes.AttTimeout);
            case TimeoutException:
                return new AttestationRunResult(AttestationOutcome.TimedOut, e.Message, ErrorCodes.AttTimeout);
            default:
                _log(e.ToString());
                return new AttestationRunResult(AttestationOutcome.Failed, $"Failed: {e.Message}",
                    ErrorClassifier.Classify(e, ErrorCodes.AttUnexpected));
        }
    }

    /// <summary>
    /// Runs a blocking TPM call on the thread pool with a timeout and logs how long it took.
    /// </summary>
    /// <remarks>
    /// There's no cancelling a TPM call. On timeout we just stop waiting and it carries on in the background.
    /// </remarks>
    private async Task<T> Step<T>(string name, Func<T> func, CancellationToken cancel, TimeSpan? timeout = null)
    {
        _log($"[{name}]");
        var sw = Stopwatch.StartNew();
        var limit = timeout ?? StepTimeout;
        try
        {
            var result = await Task.Run(func, cancel).WaitAsync(limit, cancel);
            _log($"  ok, {sw.ElapsedMilliseconds} ms");
            return result;
        }
        catch (TimeoutException)
        {
            throw new TimeoutException($"Step '{name}' took longer than {limit.TotalSeconds} s");
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log($"  FAILED after {sw.ElapsedMilliseconds} ms: {e.Message}");
            throw;
        }
    }

    /// <summary>
    /// Same as <see cref="Step{T}"/>, for TPM work that's already async.
    /// </summary>
    private async Task<T> AsyncStep<T>(string name, Func<Task<T>> func, CancellationToken cancel)
    {
        _log($"[{name}]");
        var sw = Stopwatch.StartNew();
        try
        {
            var result = await func().WaitAsync(StepTimeout, cancel);
            _log($"  ok, {sw.ElapsedMilliseconds} ms");
            return result;
        }
        catch (TimeoutException)
        {
            throw new TimeoutException($"Step '{name}' took longer than {StepTimeout.TotalSeconds} s");
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log($"  FAILED after {sw.ElapsedMilliseconds} ms: {e.Message}");
            throw;
        }
    }

    /// <summary>
    /// Same thing for server calls, minus the per step timeout.
    /// </summary>
    private async Task<T> ServerStep<T>(string name, Func<Task<T>> func)
    {
        _log($"[{name}]");
        var sw = Stopwatch.StartNew();
        try
        {
            var result = await func();
            _log($"  ok, {sw.ElapsedMilliseconds} ms");
            return result;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log($"  FAILED after {sw.ElapsedMilliseconds} ms: {e.Message}");
            throw;
        }
    }
}

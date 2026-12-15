using System;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using SS14.Launcher.Errors;
using SS14.Launcher.Models.Attestation.SelfTest;

namespace SS14.Launcher.Models.Attestation;

public sealed partial class DeviceAttestationRunner
{
    /// <summary>
    /// The whole enroll and attest round trip, with the server's checks done locally instead.
    /// Doesn't care whether the server has attestation turned on.
    /// </summary>
    public Task<AttestationRunResult> SelfTestAsync()
    {
        return Run("Self-test", EnrollTimeout, needsServer: false, async (tpm, _, cancel) =>
        {
            var ekBlob = await Step("read-ekpub", tpm.ReadEkPub, cancel, KeyGenStepTimeout);
            var ek = Tpm2Verify.ParseEkPub(ekBlob);
            var bits = ek.Modulus!.Length * 8;
            _log($"  RSA {bits}, id {Convert.ToHexStringLower(SHA256.HashData(ek.Modulus))[..12]}");

            if (bits < Verifier.MinRsaBits)
                return SelfTestFailed($"the EK is only RSA {bits}");

            var certs = await Step("read-ekcerts", tpm.ReadEkCertificates, cancel);
            foreach (var cert in certs)
            {
                _log($"  [{cert.Source}] {cert.Certificate.Subject} <- {cert.Certificate.Issuer}");
            }

            _log("[check-ek-trust]");
            var x509 = certs.Select(c => c.Certificate).ToList();
            if (EkTrust.CheckLeaf(ek, x509, out var leaves) is { } leafProblem)
                return SelfTestFailed($"the server would reject the EK: {leafProblem}");

            _log($"  {leaves[0].Subject} is for this EK, and it's an EK certificate");

            if (EkTrust.LoadBundle() is not { } trust)
            {
                _log("  Chain not checked, this build has no trust bundle (-p:AttestationTrustBundle=<TrustedTpm folder>)");
            }
            else
            {
                _log($"  Trust bundle: {trust.RootCount} roots, {trust.IntermediateCount} intermediates");
                if (trust.CheckChain(leaves, x509, out var chain) is { } chainProblem)
                    return SelfTestFailed($"the server would reject the EK: {chainProblem}");

                _log($"  Chains up: {string.Join(" <- ", chain)}. The server would accept it.");
            }

            using (var aik = await Step("create-temp-aik", tpm.CreateTemporaryAik, cancel, KeyGenStepTimeout))
            {
                var binding = await Step("read-idbinding", aik.GetIdBinding, cancel);

                _log("[check-aik]");
                if (Verifier.CheckAik(binding, out var aikPub) is { } aikProblem)
                    return SelfTestFailed($"the server would reject the AIK: {aikProblem}");

                var aikName = aikPub!.Name();
                _log($"  RSA {aikPub.Key.Modulus!.Length * 8}, restricted signing key, creation proof checks out");
                _log($"  Name: {Convert.ToHexString(aikName)}");

                // What enroll/start would send us, made up locally.
                var secret = RandomNumberGenerator.GetBytes(32);
                var credential = Tpm2Verify.MakeCredential(ek, aikName, secret);
                _log($"  Made a {credential.Length} byte credential for the TPM to unwrap");

                await using (var activator = await tpm.PrepareActivationAsync(aik))
                {
                    var got = await AsyncStep(activator.StepName, () => activator.ActivateAsync(credential), cancel);
                    if (!CryptographicOperations.FixedTimeEquals(got, secret))
                        return SelfTestFailed("the TPM gave back the wrong secret");
                }

                _log("  AIK and EK ownership confirmed");

                var nonce = RandomNumberGenerator.GetBytes(32);
                var evidence = await Step("create-quote", () => aik.CreateQuote(nonce), cancel);

                _log("[check-quote]");
                if (Verifier.Unwrap(evidence, out var attest, out var signature) is { } unwrapProblem)
                    return SelfTestFailed($"can't read the quote: {unwrapProblem}");

                if (Verifier.CheckQuote(aikPub, nonce, attest, signature) is { } quoteProblem)
                    return SelfTestFailed($"the server would reject the quote: {quoteProblem}");

                var scheme = signature.Alg == Tpm2Verify.TPM_ALG_RSAPSS ? "RSA-PSS" : "RSASSA";
                var hash = signature.Hash switch
                {
                    Tpm2Verify.TPM_ALG_SHA256 => "SHA-256",
                    Tpm2Verify.TPM_ALG_SHA1 => "SHA-1",
                    _ => $"hash 0x{signature.Hash:X4}",
                };
                _log($"  {(evidence.Claim != null ? "Platform claim" : "Quote")} verifies, {scheme} {hash}");

                // Checks the checker. If any of these pass, weird shit is going on...
                _log("[tamper]");
                if (TamperProblem(aikPub, nonce, attest, signature) is { } tamperProblem)
                    return SelfTestFailed(tamperProblem);

                _log("  Wrong nonce, changed quote and changed signature all get rejected");
            }

            _log("  Temporary AIK deleted");

            return new AttestationRunResult(AttestationOutcome.Done, "Self-test passed.");
        });
    }

    private static string? TamperProblem(
        Tpm2Verify.RsaPublic aik,
        byte[] nonce,
        byte[] attest,
        Tpm2Verify.Signature signature)
    {
        if (Verifier.CheckQuote(aik, RandomNumberGenerator.GetBytes(nonce.Length), attest, signature) == null)
            return "a quote with someone else's nonce verified";

        var changed = attest.ToArray();
        changed[^1] ^= 1;
        if (Verifier.CheckQuote(aik, nonce, changed, signature) == null)
            return "a changed quote verified";

        var sig = signature.Bytes.ToArray();
        sig[sig.Length / 2] ^= 1;
        if (Verifier.CheckQuote(aik, nonce, attest, signature with { Bytes = sig }) == null)
            return "a changed signature verified";

        return null;
    }

    private AttestationRunResult SelfTestFailed(string why)
    {
        _log($"  FAILED: {why}");
        return new AttestationRunResult(AttestationOutcome.Failed, $"Self-test failed: {why}", ErrorCodes.AttUnexpected);
    }
}

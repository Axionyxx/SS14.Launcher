using System;
using System.Security.Cryptography;

namespace SS14.Launcher.Models.Attestation.SelfTest;

/// <summary>
/// Things auth would check.
/// </summary>
public static class Verifier
{
    public const int MinRsaBits = 2048;

    /// <summary>
    /// The AIK is a restricted signing key made by this TPM, and the creation proof holds up.
    /// </summary>
    public static string? CheckAik(byte[] idBinding, out Tpm2Verify.RsaPublic? aik)
    {
        aik = null;

        Tpm2Verify.IdBinding binding;
        try
        {
            binding = Tpm2Verify.ParseIdBinding(idBinding);
        }
        catch (Exception e) when (e is FormatException or NotSupportedException)
        {
            return $"can't parse the binding: {e.Message}";
        }

        var key = binding.AikPublic;

        var missing = Tpm2Verify.RequiredAikAttributes & ~key.Attributes;
        if (missing != 0)
            return $"missing attributes: {missing}";

        if ((key.Attributes & Tpm2Verify.ObjectAttributes.Decrypt) != 0)
            return "has the decrypt attribute";

        if (key.NameAlg != Tpm2Verify.TPM_ALG_SHA256)
            return $"name algorithm 0x{key.NameAlg:X4}";

        if (key.Key.Modulus!.Length * 8 < MinRsaBits)
            return "key too small";

        Tpm2Verify.CreationAttest attest;
        try
        {
            attest = Tpm2Verify.ParseCreationAttest(binding.Attest);
        }
        catch (FormatException e)
        {
            return $"can't parse the creation attestation: {e.Message}";
        }

        if (attest.Magic != Tpm2Verify.TPM_GENERATED_VALUE || attest.Type != Tpm2Verify.TPM_ST_ATTEST_CREATION)
            return "creation attestation has the wrong type";

        if (!attest.ObjectName.AsSpan().SequenceEqual(key.Name()))
            return "creation attestation names another key";

        if (!attest.CreationHash.AsSpan().SequenceEqual(Tpm2Verify.Hash(key.NameAlg, binding.CreationData)))
            return "creation hash mismatch";

        if (!Tpm2Verify.VerifySignature(key.Key, binding.Attest, binding.Signature))
            return "creation attestation signature doesn't verify";

        aik = key;
        return null;
    }

    public static string? CheckQuote(Tpm2Verify.RsaPublic aik, byte[] nonce, QuoteEvidence evidence)
    {
        return Unwrap(evidence, out var attest, out var signature) ?? CheckQuote(aik, nonce, attest, signature);
    }

    /// <summary>Gets the TPMS_ATTEST and its signature out of whatever the OS gave us.</summary>
    public static string? Unwrap(QuoteEvidence evidence, out byte[] attest, out Tpm2Verify.Signature signature)
    {
        attest = [];
        signature = new Tpm2Verify.Signature(0, 0, []);
        try
        {
            if (evidence.Claim is { } claim)
            {
                var statement = Tpm2Verify.ParsePlatformStatement(claim);
                if (statement.Magic != Tpm2Verify.PlatformStatementMagic)
                    return $"platform claim has the wrong magic 0x{statement.Magic:X8}";

                attest = statement.Quote;
                signature = statement.Signature;
            }
            else
            {
                attest = evidence.Quote ?? throw new FormatException("no quote");
                signature = Tpm2Verify.ParseSignature(evidence.Signature ?? throw new FormatException("no signature"));
            }
        }
        catch (FormatException e)
        {
            return $"can't parse it: {e.Message}";
        }

        return null;
    }

    public static string? CheckQuote(
        Tpm2Verify.RsaPublic aik,
        byte[] nonce,
        byte[] attest,
        Tpm2Verify.Signature signature)
    {
        Tpm2Verify.QuoteAttest quote;
        try
        {
            quote = Tpm2Verify.ParseQuoteAttest(attest);
        }
        catch (FormatException e)
        {
            return $"can't parse the TPMS_ATTEST: {e.Message}";
        }

        if (quote.Magic != Tpm2Verify.TPM_GENERATED_VALUE || quote.Type != Tpm2Verify.TPM_ST_ATTEST_QUOTE)
            return "not a TPM generated quote";

        if (!CryptographicOperations.FixedTimeEquals(quote.ExtraData, nonce))
            return "the nonce in it isn't ours";

        if (!Tpm2Verify.VerifySignature(aik.Key, attest, signature))
            return $"signature doesn't verify (alg 0x{signature.Alg:X4}, hash 0x{signature.Hash:X4})";

        return null;
    }
}

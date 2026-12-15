using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SS14.Launcher.Models.Attestation.SelfTest;

/// <summary>
/// EK Trust Checks. Sorry, you're on your own for this one if you want to set it up.
/// </summary>
public sealed class EkTrust
{
    private const string EkCertificateEku = "2.23.133.8.1"; // tcg-kp-EKCertificate
    private const string ResourceName = "SS14.Launcher.TrustedTpm.zip";

    private readonly X509Certificate2Collection _roots = new();
    private readonly X509Certificate2Collection _intermediates = new();

    private EkTrust()
    {
    }

    public int RootCount => _roots.Count;
    public int IntermediateCount => _intermediates.Count;

    public static EkTrust? LoadBundle()
    {
        using var stream = typeof(EkTrust).Assembly.GetManifestResourceStream(ResourceName);
        if (stream == null)
            return null;

        var trust = new EkTrust();
        var extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".cer", ".crt", ".der", ".pem" };

        using var zip = new ZipArchive(stream, ZipArchiveMode.Read);
        foreach (var entry in zip.Entries)
        {
            if (!extensions.Contains(Path.GetExtension(entry.Name)))
                continue;

            using var entryStream = entry.Open();
            using var buffer = new MemoryStream();
            entryStream.CopyTo(buffer);

            X509Certificate2 cert;
            try
            {
                cert = X509CertificateLoader.LoadCertificate(buffer.ToArray());
            }
            catch (CryptographicException)
            {
                continue;
            }

            if (IsSelfSigned(cert))
                trust._roots.Add(cert);
            else
                trust._intermediates.Add(cert);
        }

        return trust;
    }

    public static string? CheckLeaf(RSAParameters ekPub, IReadOnlyList<X509Certificate2> certs,
        out List<X509Certificate2> leaves)
    {
        leaves = certs.Where(c => CertifiesKey(c, ekPub)).ToList();
        if (leaves.Count == 0)
            return certs.Count == 0 ? "no EK certificate" : "no EK certificate matches the EK";

        leaves = leaves.Where(HasEkUsage).ToList();
        return leaves.Count == 0 ? "EK certificate lacks the EK certificate usage" : null;
    }

    public string? CheckChain(List<X509Certificate2> leaves, IReadOnlyList<X509Certificate2> certs,
        out string[] chainSubjects)
    {
        chainSubjects = [];
        var reason = "no EK certificate chains to a trusted root";

        foreach (var leaf in leaves)
        {
            using var chain = new X509Chain();
            var policy = chain.ChainPolicy;
            policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            policy.CustomTrustStore.AddRange(_roots);
            policy.ExtraStore.AddRange(_intermediates);
            foreach (var cert in certs)
            {
                if (!ReferenceEquals(cert, leaf))
                    policy.ExtraStore.Add(cert);
            }

            policy.DisableCertificateDownloads = true;
            policy.RevocationMode = X509RevocationMode.NoCheck;
            policy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid
                                       | X509VerificationFlags.IgnoreCtlNotTimeValid;

            if (chain.Build(leaf))
            {
                chainSubjects = chain.ChainElements.Skip(1)
                    .Select(e => e.Certificate.GetNameInfo(X509NameType.SimpleName, false))
                    .ToArray();
                return null;
            }

            reason = "chain: " + string.Join(", ", chain.ChainStatus.Select(s => s.Status));
        }

        return reason;
    }

    private static bool CertifiesKey(X509Certificate2 cert, RSAParameters ekPub)
    {
        try
        {
            using var key = cert.GetRSAPublicKey();
            if (key == null)
                return false;

            var p = key.ExportParameters(false);
            return p.Modulus.AsSpan().SequenceEqual(ekPub.Modulus)
                   && p.Exponent.AsSpan().SequenceEqual(ekPub.Exponent);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool HasEkUsage(X509Certificate2 cert)
    {
        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        if (eku == null)
            return true;

        foreach (var oid in eku.EnhancedKeyUsages)
        {
            if (oid.Value == EkCertificateEku)
                return true;
        }

        return false;
    }

    private static bool IsSelfSigned(X509Certificate2 cert)
    {
        if (!cert.SubjectName.RawData.AsSpan().SequenceEqual(cert.IssuerName.RawData))
            return false;

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(cert);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;
        return chain.Build(cert);
    }
}

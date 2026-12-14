using System.Security.Cryptography.X509Certificates;

namespace SS14.Launcher.Models.Attestation.Tpm;

/// <param name="Source">Where we found it, only for the logs.</param>
public sealed record EkCertificate(string Source, X509Certificate2 Certificate);

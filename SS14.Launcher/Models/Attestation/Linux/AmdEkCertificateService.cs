using System;
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using SS14.Launcher.Models.Attestation.Tpm;

namespace SS14.Launcher.Models.Attestation.Linux;

/// <summary>
/// AMD firmware TPMs don't keep their EK certificate on the chip, AMD hosts it instead. Windows downloads it for us,
/// on Linux we have to do it ourselves. Same request Windows (and tpm2_getekcertificate) makes.
/// </summary>
/// <remarks>
/// The certificate never changes for a given EK, so it's cached next to the AIK and we only ask AMD once.
/// </remarks>
internal static class AmdEkCertificateService
{
    public const uint ManufacturerAmd = 0x414D4400; // "AMD\0"

    private const string BaseUrl = "https://ftpm.amd.com/pki/aia/";

    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(8) };

    /// <param name="ekPublic">The EK's TPMT_PUBLIC.</param>
    /// <returns>Null if AMD has no certificate for this EK.</returns>
    /// <exception cref="EkCertificateDownloadException">Couldn't get an answer out of AMD. Try again later.</exception>
    public static X509Certificate2? Get(byte[] ekPublic, string cachePath, Action<string> log)
    {
        var ek = Tpm2.ParseRsaPublic(ekPublic).Key;

        if (LoadCached(cachePath, ek, log) is { } cached)
            return cached;

        var cert = Download(ek, log);
        if (cert == null)
            return null;

        if (!Certifies(cert, ek))
        {
            // Not cached, so we'll find out again next time if AMD sorts themselves out
            log("  AMD's certificate is for some other key");
            cert.Dispose();
            return null;
        }

        Save(cachePath, cert, log);
        return cert;
    }

    private static X509Certificate2? LoadCached(string path, RSAParameters ek, Action<string> log)
    {
        // A missing file comes back as a CryptographicException on Linux, thanks OpenSSL!!
        if (!File.Exists(path))
            return null;

        X509Certificate2 cert;
        try
        {
            cert = X509CertificateLoader.LoadCertificateFromFile(path);
        }
        catch (CryptographicException e)
        {
            log($"  {path}: corrupt, downloading it again ({e.Message})");
            return null;
        }

        // Someone reset the TPM, or copied the launcher's data folder to another machine
        if (!Certifies(cert, ek))
        {
            log($"  {path}: for some other EK, downloading it again");
            cert.Dispose();
            return null;
        }

        log($"  Using the cached AMD certificate from {path}");
        return cert;
    }

    private static void Save(string path, X509Certificate2 cert, Action<string> log)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var temp = path + ".tmp";
            File.WriteAllBytes(temp, cert.RawData);
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Annoying, not fatal. We'll just ask AMD again next time.
            log($"  Couldn't cache it in {path}: {e.Message}");
        }
    }

    private static X509Certificate2? Download(RSAParameters ek, Action<string> log)
    {
        var url = BaseUrl + Convert.ToHexStringLower(KeyHash(ek));
        log($"  Asking AMD for the EK certificate: {url}");

        byte[] body;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            using var response = Http.Send(request);
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                log("  AMD doesn't have one");
                return null;
            }

            if (!response.IsSuccessStatusCode)
                throw new EkCertificateDownloadException($"AMD says {(int)response.StatusCode}");

            using var stream = response.Content.ReadAsStream();
            using var buffer = new MemoryStream();
            stream.CopyTo(buffer);
            body = buffer.ToArray();
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or IOException)
        {
            throw new EkCertificateDownloadException($"Couldn't reach AMD: {e.Message}", e);
        }

        try
        {
            // Should be DER, but take PEM in case they ever change their mind.
            return body.Length > 0 && body[0] == 0x30
                ? X509CertificateLoader.LoadCertificate(body)
                : X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(body));
        }
        catch (CryptographicException e)
        {
            throw new EkCertificateDownloadException($"AMD sent {body.Length} bytes that aren't a certificate", e);
        }
    }

    private static bool Certifies(X509Certificate2 cert, RSAParameters ek)
    {
        using var key = cert.GetRSAPublicKey();
        return key != null && key.ExportParameters(false).Modulus.AsSpan().SequenceEqual(ek.Modulus);
    }

    /// <summary>
    /// First 16 bytes of <c>SHA-256(00 00 22 22 || exponent as u32 || modulus)</c>.
    /// </summary>
    internal static byte[] KeyHash(RSAParameters key)
    {
        Span<byte> exponent = stackalloc byte[4];
        key.Exponent.AsSpan().CopyTo(exponent[(4 - key.Exponent!.Length)..]);

        var data = new TpmWriter()
            .Bytes([0x00, 0x00, 0x22, 0x22])
            .U32(BinaryPrimitives.ReadUInt32BigEndian(exponent))
            .Bytes(key.Modulus)
            .ToArray();

        return SHA256.HashData(data)[..16];
    }
}

/// <summary>
/// AMD didn't answer properly. Not the same as them having no certificate, this one is worth retrying.
/// </summary>
public sealed class EkCertificateDownloadException(string message, Exception? inner = null) : Exception(message, inner);

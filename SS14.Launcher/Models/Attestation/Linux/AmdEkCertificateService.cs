using System;
using System.Buffers.Binary;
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
internal static class AmdEkCertificateService
{
    public const uint ManufacturerAmd = 0x414D4400; // "AMD\0"

    private const string BaseUrl = "https://ftpm.amd.com/pki/aia/";

    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(8) };

    /// <param name="ekPublic">The EK's TPMT_PUBLIC.</param>
    /// <returns>Null if AMD doesn't have one or we couldn't reach them. The reason gets logged.</returns>
    public static X509Certificate2? TryDownload(byte[] ekPublic, Action<string> log)
    {
        var url = BaseUrl + Convert.ToHexStringLower(KeyHash(ekPublic));
        log($"  Asking AMD for the EK certificate: {url}");

        byte[] body;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            using var response = Http.Send(request);
            if (!response.IsSuccessStatusCode)
            {
                log($"  AMD says {(int)response.StatusCode}");
                return null;
            }

            using var stream = response.Content.ReadAsStream();
            using var buffer = new System.IO.MemoryStream();
            stream.CopyTo(buffer);
            body = buffer.ToArray();
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or System.IO.IOException)
        {
            log($"  Couldn't reach AMD: {e.Message}");
            return null;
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
            log($"  AMD sent {body.Length} bytes that aren't a certificate: {e.Message}");
            return null;
        }
    }

    /// <summary>
    /// First 16 bytes of <c>SHA-256(00 00 22 22 || exponent as u32 || modulus)</c>.
    /// </summary>
    private static byte[] KeyHash(byte[] ekPublic)
    {
        var key = Tpm2.ParseRsaPublic(ekPublic).Key;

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

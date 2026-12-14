using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SS14.Launcher.Models.Attestation.Windows;

/// <summary>
/// How the launcher and the elevated helper talk over the pipe. Both projects use this file.
/// </summary>
/// <remarks>
/// The launcher makes the pipe and starts the helper with <c>--pipe name --key aik --user sid</c>.
/// The helper connects, answers exactly one request and leaves. Everything is little-endian.
/// <para>
/// Request is <c>u32 version, u32 length, blob</c>.<br/>
/// Response is <c>i32 status, u32 length, payload</c>. The payload is the secret if it worked, an error message if
/// not. Negative statuses are TPM errors straight from PCP.
/// </para>
/// </remarks>
public static class AttestationHelperProtocol
{
    public const uint Version = 1;

    // Real blobs are around 330 bytes, so this is plenty.
    public const int MaxPayload = 16 * 1024;

    public const int StatusOk = 0;

    /// <summary>Someone typed an admin password at the UAC prompt, so we're running as them and not the user.</summary>
    public const int StatusWrongUser = 1;

    public const int StatusKeyNotFound = 2;

    public const int StatusBadRequest = 3;
    public const int StatusInternalError = 4;

    public const string ArgPipe = "--pipe";
    public const string ArgKey = "--key";
    public const string ArgUser = "--user";

    public static async Task WriteRequestAsync(Stream stream, byte[] activationBlob, CancellationToken cancel)
    {
        var header = new byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(header, Version);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(4), (uint)activationBlob.Length);
        await stream.WriteAsync(header, cancel);
        await stream.WriteAsync(activationBlob, cancel);
        await stream.FlushAsync(cancel);
    }

    public static async Task<byte[]> ReadRequestAsync(Stream stream, CancellationToken cancel)
    {
        var header = new byte[8];
        await stream.ReadExactlyAsync(header, cancel);

        var version = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (version != Version)
            throw new InvalidDataException($"Unsupported protocol version {version}");

        var length = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(4));
        if (length > MaxPayload)
            throw new InvalidDataException($"Request too large ({length} bytes)");

        var blob = new byte[length];
        await stream.ReadExactlyAsync(blob, cancel);
        return blob;
    }

    public static async Task WriteResponseAsync(Stream stream, int status, byte[] payload, CancellationToken cancel)
    {
        var header = new byte[8];
        BinaryPrimitives.WriteInt32LittleEndian(header, status);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(4), (uint)payload.Length);
        await stream.WriteAsync(header, cancel);
        await stream.WriteAsync(payload, cancel);
        await stream.FlushAsync(cancel);
    }

    public static Task WriteErrorAsync(Stream stream, int status, string message, CancellationToken cancel)
    {
        return WriteResponseAsync(stream, status, Encoding.UTF8.GetBytes(message), cancel);
    }

    public static async Task<(int Status, byte[] Payload)> ReadResponseAsync(Stream stream, CancellationToken cancel)
    {
        var header = new byte[8];
        await stream.ReadExactlyAsync(header, cancel);

        var status = BinaryPrimitives.ReadInt32LittleEndian(header);
        var length = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(4));
        if (length > MaxPayload)
            throw new InvalidDataException($"Response too large ({length} bytes)");

        var payload = new byte[length];
        await stream.ReadExactlyAsync(payload, cancel);
        return (status, payload);
    }
}

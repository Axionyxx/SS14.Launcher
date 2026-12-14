using System;
using System.IO;
using System.Runtime.Versioning;
using SS14.Launcher.Models.Attestation.Tpm;

namespace SS14.Launcher.Models.Attestation.Linux;

/// <summary>
/// The kernel's TPM resource manager. Write a command, read the response, that's the whole API.
/// </summary>
/// <remarks>
/// Never /dev/tpm0. That one is one client at a time, so we'd lock out everything else that wants the TPM.
/// </remarks>
[SupportedOSPlatform("linux")]
internal sealed class LinuxTpmDevice : ITpmTransport
{
    public const string DevicePath = "/dev/tpmrm0";

    // The kernel won't give us more than this in one go anyway.
    private const int MaxResponseSize = 4096;

    private readonly FileStream _file;

    private LinuxTpmDevice(FileStream file)
    {
        _file = file;
    }

    /// <exception cref="FileNotFoundException">No TPM 2.0, or it's off.</exception>
    /// <exception cref="UnauthorizedAccessException">Not in the tss group.</exception>
    public static LinuxTpmDevice Open()
    {
        if (!File.Exists(DevicePath))
            throw new FileNotFoundException($"{DevicePath} doesn't exist", DevicePath);

        // bufferSize 0 so every Write and Read is exactly one syscall, which is what the device wants.
        return new LinuxTpmDevice(new FileStream(DevicePath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite,
            bufferSize: 0));
    }

    public byte[] Submit(byte[] command)
    {
        try
        {
            _file.Write(command);

            var buf = new byte[MaxResponseSize];
            var read = _file.Read(buf);
            if (read < 10)
                throw new TpmTransportException($"Response too short ({read} bytes)", 0);

            return buf[..read];
        }
        catch (IOException e)
        {
            throw new TpmTransportException($"{DevicePath}: {e.Message}", (uint)e.HResult);
        }
    }

    public void Dispose()
    {
        _file.Dispose();
    }
}

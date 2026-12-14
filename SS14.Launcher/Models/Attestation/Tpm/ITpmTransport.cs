using System;

namespace SS14.Launcher.Models.Attestation.Tpm;

/// <summary>
/// Somewhere to send raw TPM 2.0 commands. TBS on Windows, /dev/tpmrm0 on Linux.
/// </summary>
public interface ITpmTransport : IDisposable
{
    /// <summary>
    /// Sends one command and returns the whole response, header included.
    /// A TPM error code is still a response. Only throws if the command never got there.
    /// </summary>
    /// <exception cref="TpmTransportException"/>
    byte[] Submit(byte[] command);
}

public sealed class TpmTransportException(string message, uint code) : Exception(message)
{
    /// <summary>Whatever the OS gave us, TBS_RESULT or errno.</summary>
    public uint Code { get; } = code;
}

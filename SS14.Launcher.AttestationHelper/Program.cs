using System;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using SS14.Launcher.Models.Attestation.Windows;
using static SS14.Launcher.Models.Attestation.Windows.AttestationHelperProtocol;

namespace SS14.Launcher.AttestationHelper;

/// <summary>
/// The admin helper. Does one TPM2_ActivateCredential for the launcher and leaves.
///
/// This should not do anything in terms of files, interact with the network or anything else
/// that might be abusable, as this helper is intended to be ran with elevated permissions.
/// </summary>
internal static class Program
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(60);

    private static async Task<int> Main(string[] args)
    {
        string? pipeName = null, keyName = null, expectedUser = null;
        for (var i = 0; i + 1 < args.Length; i += 2)
        {
            switch (args[i])
            {
                case ArgPipe: pipeName = args[i + 1]; break;
                case ArgKey: keyName = args[i + 1]; break;
                case ArgUser: expectedUser = args[i + 1]; break;
            }
        }

        if (pipeName == null || keyName == null || expectedUser == null)
            return StatusBadRequest;

        await using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var connectCts = new CancellationTokenSource(ConnectTimeout);
            await pipe.ConnectAsync(connectCts.Token);
        }
        catch (Exception)
        {
            return StatusInternalError;
        }

        using var cts = new CancellationTokenSource(RequestTimeout);
        try
        {
            return await Serve(pipe, keyName, expectedUser, cts.Token);
        }
        catch (Exception e)
        {
            // Try to tell the launcher, if it's still around.
            try
            {
                await WriteErrorAsync(pipe, StatusInternalError, e.Message, cts.Token);
            }
            catch
            {
                // Ignored.
            }

            return StatusInternalError;
        }
    }

    private static async Task<int> Serve(Stream pipe, string keyName, string expectedUser, CancellationToken cancel)
    {
        byte[] blob;
        try
        {
            blob = await ReadRequestAsync(pipe, cancel);
        }
        catch (InvalidDataException e)
        {
            await WriteErrorAsync(pipe, StatusBadRequest, e.Message, cancel);
            return StatusBadRequest;
        }

        // The AIK is in the user's key store. If someone typed in an admin password at the UAC prompt we're
        // running as that admin instead, and we'd be looking in the wrong place.
        // We could find a way around this, but its a nonstandard setup so no point right now.
        using (var identity = WindowsIdentity.GetCurrent())
        {
            var user = identity.User?.Value;
            if (!string.Equals(user, expectedUser, StringComparison.OrdinalIgnoreCase))
            {
                await WriteErrorAsync(pipe, StatusWrongUser,
                    $"Elevated as a different Windows user ({user}) than the launcher ({expectedUser})", cancel);
                return StatusWrongUser;
            }
        }

        try
        {
            using var tpm = PcpTpm.Open();
            using var aik = tpm.TryOpenKey(keyName);
            if (aik == null)
            {
                await WriteErrorAsync(pipe, StatusKeyNotFound, $"Key '{keyName}' not found", cancel);
                return StatusKeyNotFound;
            }

            var secret = aik.Activate(blob);
            await WriteResponseAsync(pipe, StatusOk, secret, cancel);
            return StatusOk;
        }
        catch (PcpException e)
        {
            await WriteErrorAsync(pipe, e.Status, e.Message, cancel);
            return StatusInternalError;
        }
    }
}

using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SS14.Launcher.Models.Attestation.Windows;

/// <summary>
/// The helper wouldn't start or stopped talking to us.
/// </summary>
public sealed class ElevationException(string message, bool userDeclined = false, Exception? inner = null)
    : Exception(message, inner)
{
    public bool UserDeclined { get; } = userDeclined;
}

/// <summary>
/// Starts the admin helper through UAC and has it do the one thing it's for, TPM2_ActivateCredential.
/// </summary>
public sealed class ElevatedTpmSession : IAsyncDisposable
{
    public const string HelperExeName = "SS14.Launcher.AttestationHelper.exe";

    // ReSharper disable once InconsistentNaming
    private const int ERROR_CANCELLED = 1223;

    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ResponseTimeout = TimeSpan.FromSeconds(30);

    private readonly NamedPipeServerStream _pipe;
    private readonly Process _process;

    private ElevatedTpmSession(NamedPipeServerStream pipe, Process process)
    {
        _pipe = pipe;
        _process = process;
    }

    /// <summary>
    /// Shows the UAC prompt and waits for the helper to connect.
    /// </summary>
    public static async Task<ElevatedTpmSession> StartAsync(string keyName, Action<string> log)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        var helperPath = GetHelperPath();
        if (!File.Exists(helperPath))
            throw new ElevationException($"Helper not found at {helperPath}");

        // Random name plus FirstPipeInstance, so nobody can grab the pipe before us.
        var pipeName = $"ss14-attestation-{Convert.ToHexString(RandomNumberGenerator.GetBytes(16))}";
        var pipe = new NamedPipeServerStream(
            pipeName,
            PipeDirection.InOut,
            maxNumberOfServerInstances: 1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance);

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var userSid = identity.User!.Value;

            var startInfo = new ProcessStartInfo
            {
                FileName = helperPath,
                // Shell execute is what gets us the UAC prompt. None of these have spaces, so no quoting needed.
                UseShellExecute = true,
                Verb = "runas",
                Arguments = $"{AttestationHelperProtocol.ArgPipe} {pipeName} " +
                            $"{AttestationHelperProtocol.ArgKey} {keyName} " +
                            $"{AttestationHelperProtocol.ArgUser} {userSid}",
            };

            log($"  starting {helperPath} (UAC prompt)");

            // This blocks until they answer UAC, keep it off the UI thread unless you want bad things
            Process process;
            try
            {
                process = await Task.Run(() => Process.Start(startInfo))
                          ?? throw new ElevationException("Process.Start returned null");
            }
            catch (Win32Exception e) when (e.NativeErrorCode == ERROR_CANCELLED)
            {
                throw new ElevationException("The administrator prompt was declined.", userDeclined: true, e);
            }
            catch (Win32Exception e)
            {
                throw new ElevationException($"Could not start the helper: {e.Message}", inner: e);
            }

            // Wait for it to connect, unless it dies first.
            using var cts = new CancellationTokenSource(ConnectTimeout);
            var connect = pipe.WaitForConnectionAsync(cts.Token);
            var exited = process.WaitForExitAsync(cts.Token);
            if (await Task.WhenAny(connect, exited) != connect)
            {
                await cts.CancelAsync();
                var code = process.HasExited ? process.ExitCode.ToString() : "timed out";
                process.Dispose();
                throw new ElevationException($"The helper didn't connect (exit code: {code}).");
            }

            await connect;
            log("  helper connected");
            return new ElevatedTpmSession(pipe, process);
        }
        catch
        {
            await pipe.DisposeAsync();
            throw;
        }
    }

    /// <summary>
    /// Gets the secret out of <paramref name="activationBlob"/>. Only once, the helper leaves after that.
    /// </summary>
    public async Task<byte[]> ActivateAsync(byte[] activationBlob)
    {
        using var cts = new CancellationTokenSource(ResponseTimeout);
        await AttestationHelperProtocol.WriteRequestAsync(_pipe, activationBlob, cts.Token);
        var (status, payload) = await AttestationHelperProtocol.ReadResponseAsync(_pipe, cts.Token);

        if (status == AttestationHelperProtocol.StatusOk)
            return payload;

        var message = Encoding.UTF8.GetString(payload);
        if (status < 0)
        {
            // TPM error on the helper's side. Pretend it happened here.
            throw new PcpException("helper-activate", status);
        }

        var reason = status switch
        {
            AttestationHelperProtocol.StatusWrongUser => "elevated as a different Windows user",
            AttestationHelperProtocol.StatusKeyNotFound => "AIK not found",
            AttestationHelperProtocol.StatusBadRequest => "bad request",
            _ => "internal error",
        };

        throw new ElevationException($"Helper failed ({reason}): {message}");
    }

    public async ValueTask DisposeAsync()
    {
        await _pipe.DisposeAsync();

        try
        {
            // Should exit right after answering. Don't hang around if it doesn't.
            await _process.WaitForExitAsync(new CancellationTokenSource(TimeSpan.FromSeconds(5)).Token);
        }
        catch (OperationCanceledException)
        {
            // Ignored.
        }

        _process.Dispose();
    }

    /// <summary>
    /// Next to the launcher in releases. In dev builds we just reach into the helper project's bin folder.
    /// </summary>
    public static string GetHelperPath()
    {
#if FULL_RELEASE
        return Path.Combine(LauncherPaths.DirLauncherInstall, HelperExeName);
#else
#if RELEASE
        const string buildConfiguration = "Release";
#else
        const string buildConfiguration = "Debug";
#endif
        return Path.GetFullPath(Path.Combine(
            LauncherPaths.DirLauncherInstall,
            "..", "..", "..", "..",
            "SS14.Launcher.AttestationHelper", "bin", buildConfiguration, "net10.0-windows", HelperExeName));
#endif
    }
}

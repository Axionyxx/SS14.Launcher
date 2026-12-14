using System;
using System.IO;
using System.Runtime.Versioning;
using SS14.Launcher.Models.Attestation.Tpm;

namespace SS14.Launcher.Models.Attestation.Linux;

/// <param name="Private">TPM2B_PRIVATE without the size. Encrypted by the SRK, useless off this TPM.</param>
/// <param name="Public">TPMT_PUBLIC.</param>
/// <param name="IdBinding">Made once at creation, since CertifyCreation needs things only Create gives us.</param>
internal sealed record StoredAik(byte[] Private, byte[] Public, byte[] IdBinding);

/// <summary>
/// Windows keeps the AIK in its key store. Linux has no such thing, so it's a file in the launcher's data folder.
/// </summary>
[SupportedOSPlatform("linux")]
internal sealed class LinuxAikStore(string path)
{
    private const byte Version = 1;

    public static string DefaultPath => System.IO.Path.Combine(LauncherPaths.DirUserData, "attestation", "aik.bin");

    public string Path => path;

    /// <returns>Null if there's no AIK, or the file is junk.</returns>
    public StoredAik? Read(Action<string> log)
    {
        byte[] data;
        try
        {
            data = File.ReadAllBytes(path);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }

        try
        {
            var reader = new TpmReader(data);
            if (reader.ReadU8() != Version)
            {
                log($"  {path}: unknown version, ignoring it");
                return null;
            }

            var aik = new StoredAik(reader.ReadSized(), reader.ReadSized(), reader.ReadSized());
            return reader.Remaining == 0 ? aik : null;
        }
        catch (FormatException e)
        {
            log($"  {path}: corrupt, ignoring it ({e.Message})");
            return null;
        }
    }

    public void Write(StoredAik aik)
    {
        var data = new TpmWriter()
            .U8(Version)
            .Sized(aik.Private)
            .Sized(aik.Public)
            .Sized(aik.IdBinding)
            .ToArray();

        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);

        // Write then move, so a crash halfway can't leave half a key behind.
        var temp = path + ".tmp";
        File.WriteAllBytes(temp, data);

        // Only so this can be tested against a Windows TPM through TBS.
        if (OperatingSystem.IsLinux())
            File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        File.Move(temp, path, overwrite: true);
    }

    public bool Delete()
    {
        if (!File.Exists(path))
            return false;

        File.Delete(path);
        return true;
    }
}

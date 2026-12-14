using System;
using System.Runtime.InteropServices;
using SS14.Launcher.Models.Attestation.Tpm;

namespace SS14.Launcher.Models.Attestation.Windows;

/// <summary>
/// Raw TPM commands through TPM Base Services. PCP doesn't let us read arbitrary NV indices, this does.
/// </summary>
internal sealed partial class TbsTransport : ITpmTransport
{
    private IntPtr _context;

    private TbsTransport(IntPtr context)
    {
        _context = context;
    }

    /// <returns>Null if TBS won't give us a context, which just means no NV chain.</returns>
    public static TbsTransport? TryOpen(Action<string> log)
    {
        var param = new TBS_CONTEXT_PARAMS2 { version = 2, flags = TBS_CONTEXT_INCLUDE_TPM20 };
        var rc = Tbsi_Context_Create(ref param, out var context);
        if (rc == 0)
            return new TbsTransport(context);

        log($"  EK chain: no TBS context (0x{rc:X8})");
        return null;
    }

    public byte[] Submit(byte[] command)
    {
        var rsp = new byte[4096];
        var len = (uint)rsp.Length;
        var rc = Tbsip_Submit_Command(_context, 0, 200, command, (uint)command.Length, rsp, ref len);
        if (rc != 0)
            throw new TpmTransportException($"Tbsip_Submit_Command failed (0x{rc:X8})", rc);

        return rsp[..(int)len];
    }

    public void Dispose()
    {
        if (_context == IntPtr.Zero)
            return;

        Tbsip_Context_Close(_context);
        _context = IntPtr.Zero;
    }

    // ReSharper disable InconsistentNaming
    private const uint TBS_CONTEXT_INCLUDE_TPM20 = 1 << 2;

    [StructLayout(LayoutKind.Sequential)]
    private struct TBS_CONTEXT_PARAMS2
    {
        public uint version;
        public uint flags;
    }

    [LibraryImport("tbs.dll")]
    private static partial uint Tbsi_Context_Create(ref TBS_CONTEXT_PARAMS2 param, out IntPtr context);

    [DllImport("tbs.dll")]
    private static extern uint Tbsip_Context_Close(IntPtr context);

    [LibraryImport("tbs.dll")]
    private static partial uint Tbsip_Submit_Command(
        IntPtr context,
        uint locality,
        uint priority,
        byte[] command,
        uint commandLength,
        byte[] result,
        ref uint resultLength);
    // ReSharper restore InconsistentNaming
}

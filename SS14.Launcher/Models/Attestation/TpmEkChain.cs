using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace SS14.Launcher.Models.Attestation;

/// <summary>
/// Reads the EK certificate chain out of TPM NV memory (0x01C00100 to 0x01C001FF) through TBS.
/// Firmware TPMs stash their per chip intermediates there, and no vendor bundle has them.
/// </summary>
internal static partial class TpmEkChain
{
    private const uint FirstIndex = 0x01C00100;
    private const uint LastIndex = 0x01C001FF;
    private const ushort ChunkSize = 512;

    // ReSharper disable InconsistentNaming
    private const uint TPM_CC_NV_Read = 0x14E;
    private const uint TPM_CC_NV_ReadPublic = 0x169;
    private const uint TPM_CC_GetCapability = 0x17A;
    private const uint TPM_CAP_HANDLES = 1;
    private const uint TPM_RS_PW = 0x40000009;
    // ReSharper restore InconsistentNaming

    public static List<X509Certificate2> Read(Action<string> log)
    {
        var certs = new List<X509Certificate2>();

        var param = new TBS_CONTEXT_PARAMS2 { version = 2, flags = TBS_CONTEXT_INCLUDE_TPM20 };
        var rc = Tbsi_Context_Create(ref param, out var ctx);
        if (rc != 0)
        {
            log($"  EK chain: no TBS context (0x{rc:X8})");
            return certs;
        }

        try
        {
            foreach (var index in ListIndices(ctx, log))
            {
                var data = ReadIndex(ctx, index, log);
                if (data == null)
                    continue;

                var found = ParseCertificates(data, certs);
                log($"  EK chain: NV 0x{index:X8} holds {found} certificate(s)");
            }
        }
        catch (Exception e) when (e is ArgumentException or IndexOutOfRangeException)
        {
            log($"  EK chain: malformed TPM response: {e.Message}");
        }
        finally
        {
            Tbsip_Context_Close(ctx);
        }

        return certs;
    }

    private static List<uint> ListIndices(IntPtr ctx, Action<string> log)
    {
        var indices = new List<uint>();
        var rsp = Submit(ctx, Command(TPM_CC_GetCapability, U32(TPM_CAP_HANDLES), U32(FirstIndex), U32(64)), out var rc);
        if (rc != 0)
        {
            log($"  EK chain: GetCapability failed (0x{rc:X8})");
            return indices;
        }

        // moreData(1) capability(4) count(4) handles...
        var count = BinaryPrimitives.ReadUInt32BigEndian(rsp.AsSpan(15));
        for (var i = 0; i < count; i++)
        {
            var handle = BinaryPrimitives.ReadUInt32BigEndian(rsp.AsSpan(19 + 4 * i));
            if (handle > LastIndex)
                break;

            indices.Add(handle);
        }

        return indices;
    }

    private static byte[]? ReadIndex(IntPtr ctx, uint index, Action<string> log)
    {
        var pub = Submit(ctx, Command(TPM_CC_NV_ReadPublic, U32(index)), out var rc);
        if (rc != 0)
        {
            log($"  EK chain: NV_ReadPublic 0x{index:X8} failed (0x{rc:X8})");
            return null;
        }

        // size(2) nvIndex(4) nameAlg(2) attributes(4) authPolicy(2+n) dataSize(2)
        var policySize = BinaryPrimitives.ReadUInt16BigEndian(pub.AsSpan(22));
        var size = BinaryPrimitives.ReadUInt16BigEndian(pub.AsSpan(24 + policySize));

        var data = new byte[size];
        for (var offset = 0; offset < size;)
        {
            var chunk = (ushort)Math.Min(ChunkSize, size - offset);
            byte[] auth = [..U32(9), ..U32(TPM_RS_PW), 0, 0, 0, 0, 0]; // empty password session
            var cmd = Command(TPM_CC_NV_Read, U32(index), U32(index), auth, U16(chunk), U16((ushort)offset));
            BinaryPrimitives.WriteUInt16BigEndian(cmd, 0x8002); // TPM_ST_SESSIONS

            var rsp = Submit(ctx, cmd, out rc);
            if (rc != 0)
            {
                log($"  EK chain: NV_Read 0x{index:X8} failed (0x{rc:X8})");
                return null;
            }

            // parameterSize(4) TPM2B_MAX_NV_BUFFER
            var n = BinaryPrimitives.ReadUInt16BigEndian(rsp.AsSpan(14));
            if (n == 0)
                return null;

            rsp.AsSpan(16, n).CopyTo(data.AsSpan(offset));
            offset += n;
        }

        return data;
    }

    /// <summary>
    /// DER certificates back to back, sometimes with some padding junk at the end.
    /// </summary>
    private static int ParseCertificates(byte[] data, List<X509Certificate2> into)
    {
        var found = 0;
        var pos = 0;
        while (pos < data.Length && data[pos] == 0x30)
        {
            X509Certificate2 cert;
            try
            {
                cert = X509CertificateLoader.LoadCertificate(data.AsSpan(pos));
            }
            catch (Exception)
            {
                break;
            }

            into.Add(cert);
            pos += cert.RawData.Length;
            found++;
        }

        return found;
    }

    private static byte[] Submit(IntPtr ctx, byte[] cmd, out uint rc)
    {
        var rsp = new byte[4096];
        var len = (uint)rsp.Length;
        var tbs = Tbsip_Submit_Command(ctx, 0, 200, cmd, (uint)cmd.Length, rsp, ref len);
        if (tbs != 0)
        {
            rc = tbs;
            return [];
        }

        rc = len < 10 ? uint.MaxValue : BinaryPrimitives.ReadUInt32BigEndian(rsp.AsSpan(6));
        return rsp[..(int)len];
    }

    private static byte[] Command(uint code, params byte[][] parts)
    {
        var length = 10;
        foreach (var part in parts)
        {
            length += part.Length;
        }

        var cmd = new byte[length];
        BinaryPrimitives.WriteUInt16BigEndian(cmd, 0x8001); // TPM_ST_NO_SESSIONS
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(2), (uint)length);
        BinaryPrimitives.WriteUInt32BigEndian(cmd.AsSpan(6), code);

        var pos = 10;
        foreach (var part in parts)
        {
            part.CopyTo(cmd, pos);
            pos += part.Length;
        }

        return cmd;
    }

    private static byte[] U32(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return bytes;
    }

    private static byte[] U16(ushort value)
    {
        var bytes = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
        return bytes;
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

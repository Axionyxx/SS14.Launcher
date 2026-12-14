using System;
using System.Buffers.Binary;
using System.IO;

namespace SS14.Launcher.Models.Attestation.Tpm;

/// <summary>
/// Reads TPM structures. Everything is big endian, sized things have a u16 length in front.
/// </summary>
internal sealed class TpmReader(byte[] data, int start = 0, int? end = null)
{
    private readonly int _end = end ?? data.Length;
    private int _pos = start;

    public int Remaining => _end - _pos;

    public byte ReadU8()
    {
        Ensure(1);
        return data[_pos++];
    }

    public ushort ReadU16()
    {
        Ensure(2);
        var value = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(_pos));
        _pos += 2;
        return value;
    }

    public uint ReadU32()
    {
        Ensure(4);
        var value = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(_pos));
        _pos += 4;
        return value;
    }

    public byte[] ReadBytes(int count)
    {
        Ensure(count);
        var value = data.AsSpan(_pos, count).ToArray();
        _pos += count;
        return value;
    }

    /// <summary>
    /// Big endian u16 size, then that many bytes.
    /// </summary>
    public byte[] ReadSized()
    {
        return ReadBytes(ReadU16());
    }

    private void Ensure(int count)
    {
        if (_pos + count > _end)
            throw new FormatException($"Unexpected end of TPM structure at offset {_pos} (needed {count} more bytes, have {Remaining})");
    }
}

internal sealed class TpmWriter
{
    private readonly MemoryStream _buf = new();

    public int Length => (int)_buf.Length;

    public TpmWriter U8(byte value)
    {
        _buf.WriteByte(value);
        return this;
    }

    public TpmWriter U16(ushort value)
    {
        Span<byte> bytes = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
        _buf.Write(bytes);
        return this;
    }

    public TpmWriter U32(uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        _buf.Write(bytes);
        return this;
    }

    public TpmWriter Bytes(ReadOnlySpan<byte> value)
    {
        _buf.Write(value);
        return this;
    }

    public TpmWriter Sized(ReadOnlySpan<byte> value)
    {
        if (value.Length > ushort.MaxValue)
            throw new ArgumentException("Too big for a TPM2B");

        return U16((ushort)value.Length).Bytes(value);
    }

    public byte[] ToArray()
    {
        return _buf.ToArray();
    }
}

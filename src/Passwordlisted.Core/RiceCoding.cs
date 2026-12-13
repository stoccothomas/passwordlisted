// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Passwordlisted.Core;

/// <summary>
/// Lossless compression of one bucket: sorted 32-bit fingerprints stored as Rice-coded gaps.
/// With about 2 000 fingerprints per bucket a gap costs about 22.5 bits instead of 32.
///
/// Blob layout: varint count, one byte k, then for each gap: (gap >> k) in unary (ones, then a zero)
/// followed by the low k bits, most significant bit first, padded to a whole byte.
/// </summary>
public static class RiceCoding
{
    public static byte[] Encode(ReadOnlySpan<uint> sorted)
    {
        var k = BestK(sorted);
        var writer = new BitWriter(16 + sorted.Length * 3);
        writer.WriteVarint((uint)sorted.Length);
        writer.WriteByte((byte)k);
        uint previous = 0;
        for (var i = 0; i < sorted.Length; i++)
        {
            var gap = sorted[i] - previous;
            if (i > 0 && sorted[i] <= previous) throw new ArgumentException("Values must be sorted and unique");
            previous = sorted[i];
            writer.WriteUnary(gap >> k);
            writer.WriteBits(gap & ((1u << k) - 1), k);
        }
        return writer.ToArray();
    }

    public static uint[] Decode(ReadOnlySpan<byte> blob)
    {
        var reader = new BitReader(blob);
        var count = (int)reader.ReadVarint();
        var k = reader.ReadByte();
        var result = new uint[count];
        uint value = 0;
        for (var i = 0; i < count; i++)
        {
            var q = reader.ReadUnary();
            value += (q << k) | reader.ReadBits(k);
            result[i] = value;
        }
        return result;
    }

    /// <summary>Decodes only as far as needed to know whether the value is present.</summary>
    public static bool Contains(ReadOnlySpan<byte> blob, uint target)
    {
        var reader = new BitReader(blob);
        var count = (int)reader.ReadVarint();
        var k = reader.ReadByte();
        uint value = 0;
        for (var i = 0; i < count; i++)
        {
            var q = reader.ReadUnary();
            value += (q << k) | reader.ReadBits(k);
            if (value == target) return true;
            if (value > target) return false;
        }
        return false;
    }

    private static int BestK(ReadOnlySpan<uint> sorted)
    {
        if (sorted.Length == 0) return 0;
        var meanGap = (double)sorted[^1] / sorted.Length + 1;
        var estimate = (int)Math.Clamp(Math.Floor(Math.Log2(meanGap * 0.69)), 0, 31);
        var best = estimate;
        var bestBits = long.MaxValue;
        for (var k = Math.Max(0, estimate - 1); k <= Math.Min(31, estimate + 1); k++)
        {
            long bits = 0;
            uint previous = 0;
            foreach (var v in sorted)
            {
                bits += ((v - previous) >> k) + 1 + k;
                previous = v;
            }
            if (bits < bestBits) { bestBits = bits; best = k; }
        }
        return best;
    }

    private sealed class BitWriter(int capacity)
    {
        private byte[] _buffer = new byte[Math.Max(16, capacity)];
        private long _bitPos;

        private void Ensure(long bits)
        {
            var needed = (int)((_bitPos + bits + 7) >> 3);
            if (needed > _buffer.Length) Array.Resize(ref _buffer, Math.Max(needed, _buffer.Length * 2));
        }

        public void WriteBit(bool bit)
        {
            Ensure(1);
            if (bit) _buffer[_bitPos >> 3] |= (byte)(0x80 >> (int)(_bitPos & 7));
            _bitPos++;
        }

        public void WriteBits(uint value, int count)
        {
            for (var i = count - 1; i >= 0; i--) WriteBit(((value >> i) & 1) != 0);
        }

        public void WriteUnary(uint q)
        {
            Ensure(q + 1);
            for (uint i = 0; i < q; i++) WriteBit(true);
            WriteBit(false);
        }

        public void WriteByte(byte b) => WriteBits(b, 8);

        public void WriteVarint(uint value)
        {
            while (value >= 0x80)
            {
                WriteByte((byte)(value | 0x80));
                value >>= 7;
            }
            WriteByte((byte)value);
        }

        public byte[] ToArray() => _buffer.AsSpan(0, (int)((_bitPos + 7) >> 3)).ToArray();
    }

    private ref struct BitReader(ReadOnlySpan<byte> data)
    {
        private readonly ReadOnlySpan<byte> _data = data;
        private long _bitPos;

        private bool ReadBit()
        {
            var index = (int)(_bitPos >> 3);
            if (index >= _data.Length) throw new InvalidDataException("Truncated bucket");
            var bit = (_data[index] & (0x80 >> (int)(_bitPos & 7))) != 0;
            _bitPos++;
            return bit;
        }

        public uint ReadBits(int count)
        {
            uint value = 0;
            for (var i = 0; i < count; i++) value = (value << 1) | (ReadBit() ? 1u : 0u);
            return value;
        }

        public uint ReadUnary()
        {
            uint q = 0;
            while (ReadBit())
            {
                if (++q > 1u << 24) throw new InvalidDataException("Corrupted bucket");
            }
            return q;
        }

        public int ReadByte() => (int)ReadBits(8);

        public uint ReadVarint()
        {
            uint result = 0;
            for (var shift = 0; shift < 35; shift += 7)
            {
                var b = (uint)ReadByte();
                result |= (b & 0x7F) << shift;
                if ((b & 0x80) == 0) return result;
            }
            throw new InvalidDataException("Corrupted bucket header");
        }
    }
}

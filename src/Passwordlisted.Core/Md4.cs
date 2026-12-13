// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;
using System.Numerics;

namespace Passwordlisted.Core;

/// <summary>
/// MD4 (RFC 1320). Broken as a cryptographic hash and absent from .NET, but it is what Windows uses
/// for the NT hash of a password, the format Active Directory stores and Have I Been Pwned publishes.
/// Used here only to compute that hash, never to protect anything.
/// </summary>
public static class Md4
{
    public const int HashSize = 16;

    private static readonly int[] Round2Order = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
    private static readonly int[] Round3Order = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
    private static readonly int[] Shift1 = [3, 7, 11, 19];
    private static readonly int[] Shift2 = [3, 5, 9, 13];
    private static readonly int[] Shift3 = [3, 9, 11, 15];

    public static void HashData(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        if (destination.Length < HashSize) throw new ArgumentException("Destination too short", nameof(destination));
        Span<uint> state = [0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u];
        Span<uint> words = stackalloc uint[16];

        var fullBlocks = data.Length / 64;
        for (var i = 0; i < fullBlocks; i++) Process(data.Slice(i * 64, 64), state, words);

        // Padding: 0x80, zeros, then the length in bits as a little-endian 64-bit integer.
        Span<byte> tail = stackalloc byte[128];
        tail.Clear();
        var rest = data[(fullBlocks * 64)..];
        rest.CopyTo(tail);
        tail[rest.Length] = 0x80;
        var tailLength = rest.Length < 56 ? 64 : 128;
        BinaryPrimitives.WriteUInt64LittleEndian(tail[(tailLength - 8)..], (ulong)data.Length * 8);
        for (var offset = 0; offset < tailLength; offset += 64) Process(tail.Slice(offset, 64), state, words);

        for (var i = 0; i < 4; i++) BinaryPrimitives.WriteUInt32LittleEndian(destination[(i * 4)..], state[i]);
        tail.Clear();
        words.Clear();
    }

    private static void Process(ReadOnlySpan<byte> block, Span<uint> state, Span<uint> x)
    {
        for (var i = 0; i < 16; i++) x[i] = BinaryPrimitives.ReadUInt32LittleEndian(block[(i * 4)..]);
        uint a = state[0], b = state[1], c = state[2], d = state[3];

        // Each step updates one register, then the registers rotate: a, d, c, b as in the RFC.
        for (var i = 0; i < 16; i++)
            Step(ref a, ref b, ref c, ref d, ((b & c) | (~b & d)) + x[i], Shift1[i % 4]);
        for (var i = 0; i < 16; i++)
            Step(ref a, ref b, ref c, ref d, ((b & c) | (b & d) | (c & d)) + x[Round2Order[i]] + 0x5A827999u, Shift2[i % 4]);
        for (var i = 0; i < 16; i++)
            Step(ref a, ref b, ref c, ref d, (b ^ c ^ d) + x[Round3Order[i]] + 0x6ED9EBA1u, Shift3[i % 4]);

        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
    }

    private static void Step(ref uint a, ref uint b, ref uint c, ref uint d, uint addend, int shift)
    {
        var t = BitOperations.RotateLeft(a + addend, shift);
        a = d;
        d = c;
        c = b;
        b = t;
    }
}

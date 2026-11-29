// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Passwordlisted.Core;

/// <summary>
/// The NTLM hash of a password (MD4 of its UTF-16LE text, the hash Windows and Active Directory store),
/// split the way the database stores it: the first 20 bits select a bucket (the same 5 hex chars used
/// by the Pwned Passwords range API), the next 32 bits are the fingerprint kept in that bucket.
/// Up to version 0.3 the database used SHA-1: same passwords, different hash.
/// </summary>
public readonly record struct PasswordHash(int Prefix, uint Fingerprint)
{
    public const int PrefixBits = 20;
    public const int BucketCount = 1 << PrefixBits;

    public static PasswordHash FromPassword(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        Span<byte> ntlm = stackalloc byte[Md4.HashSize];
        Ntlm(password, ntlm);
        return FromHash(ntlm);
    }

    /// <summary>NT hash: MD4 of the UTF-16LE code units, exactly as Windows computes it.</summary>
    public static void Ntlm(string password, Span<byte> destination)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (BitConverter.IsLittleEndian)
        {
            Md4.HashData(MemoryMarshal.AsBytes(password.AsSpan()), destination);
            return;
        }
        var bytes = Encoding.Unicode.GetBytes(password);
        Md4.HashData(bytes, destination);
        CryptographicOperations.ZeroMemory(bytes);
    }

    public static PasswordHash FromHash(ReadOnlySpan<byte> hash)
    {
        if (hash.Length < 7) throw new ArgumentException("Hash too short", nameof(hash));
        // 52 bits: bytes 0..6 (56 bits) minus the last 4 bits.
        ulong top = 0;
        for (var i = 0; i < 7; i++) top = (top << 8) | hash[i];
        top >>= 4;
        var prefix = (int)(top >> 32);
        var fingerprint = (uint)(top & 0xFFFFFFFF);
        return new PasswordHash(prefix, fingerprint);
    }

    /// <summary>Prefix as the 5 uppercase hex characters the range API expects.</summary>
    public string PrefixHex => FormatPrefix(Prefix);

    public static string FormatPrefix(int prefix) => prefix.ToString("X5");

    /// <summary>Fingerprint from the first 8 hex characters of a range suffix (27 characters for NTLM).</summary>
    public static uint FingerprintFromSuffix(ReadOnlySpan<char> suffix)
    {
        if (suffix.Length < 8) throw new FormatException("Suffix too short");
        uint value = 0;
        for (var i = 0; i < 8; i++)
        {
            value = (value << 4) | (uint)HexValue(suffix[i]);
        }
        return value;
    }

    private static int HexValue(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'A' and <= 'F' => c - 'A' + 10,
        >= 'a' and <= 'f' => c - 'a' + 10,
        _ => throw new FormatException($"Invalid hex character '{c}'"),
    };
}

// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;

namespace Passwordlisted.Core;

/// <summary>
/// The SHA-1 of a password, split the way the database stores it:
/// the first 20 bits select a bucket (the same 5 hex chars used by the
/// Pwned Passwords range API), the next 32 bits are the fingerprint kept in that bucket.
/// </summary>
public readonly record struct PasswordHash(int Prefix, uint Fingerprint)
{
    public const int PrefixBits = 20;
    public const int BucketCount = 1 << PrefixBits;

    public static PasswordHash FromPassword(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        var bytes = Encoding.UTF8.GetBytes(password);
        Span<byte> sha1 = stackalloc byte[20];
        SHA1.HashData(bytes, sha1);
        CryptographicOperations.ZeroMemory(bytes);
        return FromSha1(sha1);
    }

    public static PasswordHash FromSha1(ReadOnlySpan<byte> sha1)
    {
        if (sha1.Length < 7) throw new ArgumentException("SHA-1 too short", nameof(sha1));
        // 52 bits: bytes 0..6 (56 bits) minus the last 4 bits.
        ulong top = 0;
        for (var i = 0; i < 7; i++) top = (top << 8) | sha1[i];
        top >>= 4;
        var prefix = (int)(top >> 32);
        var fingerprint = (uint)(top & 0xFFFFFFFF);
        return new PasswordHash(prefix, fingerprint);
    }

    /// <summary>Prefix as the 5 uppercase hex characters the range API expects.</summary>
    public string PrefixHex => FormatPrefix(Prefix);

    public static string FormatPrefix(int prefix) => prefix.ToString("X5");

    /// <summary>Fingerprint from the first 8 hex characters of a 35-char range suffix.</summary>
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

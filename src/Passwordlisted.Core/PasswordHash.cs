// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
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

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    // Windows-1252, bytes 0x80 to 0x9F. The five bytes the code page leaves undefined
    // (81, 8D, 8F, 90, 9D) become the control character with the same number, as Windows does.
    private const string Windows1252High =
        "\u20AC\u0081\u201A\u0192\u201E\u2026\u2020\u2021\u02C6\u2030\u0160\u2039\u0152\u008D\u017D\u008F" +
        "\u0090\u2018\u2019\u201C\u201D\u2022\u2013\u2014\u02DC\u2122\u0161\u203A\u0153\u009D\u017E\u0178";

    /// <summary>
    /// The password as it reads when its UTF-8 bytes are taken for Windows-1252 text
    /// ("kuddüs" becomes "kuddÃ¼s"), or null when the password is plain ASCII and the two are the same.
    /// In the NTLM list of Pwned Passwords many passwords with accented or non-Latin letters are
    /// found only under the hash of this form, while the SHA-1 list has the hash of the password as
    /// typed (see the README): a check of the password's own NTLM hash alone reports them as not found.
    /// </summary>
    public static string? Utf8ReadAsWindows1252(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (Ascii.IsValid(password)) return null;
        byte[] utf8;
        try { utf8 = StrictUtf8.GetBytes(password); }
        catch (EncoderFallbackException) { return null; } // unpaired surrogate: the text has no UTF-8 bytes
        var form = string.Create(utf8.Length, utf8, static (chars, bytes) =>
        {
            for (var i = 0; i < bytes.Length; i++)
                chars[i] = bytes[i] is >= 0x80 and <= 0x9F ? Windows1252High[bytes[i] - 0x80] : (char)bytes[i];
        });
        CryptographicOperations.ZeroMemory(utf8);
        return form;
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

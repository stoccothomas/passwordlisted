// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;

namespace Passwordlisted.Core;

/// <summary>The kinds of characters a generated password draws from.</summary>
[Flags]
public enum CharacterKinds
{
    None = 0,
    Uppercase = 1,
    Lowercase = 2,
    Digits = 4,
    Symbols = 8,
    All = Uppercase | Lowercase | Digits | Symbols,
}

/// <summary>
/// Random passwords, made of characters or of words. The randomness comes from the operating system's
/// cryptographic generator, the one used for encryption keys: nothing here can be predicted.
/// </summary>
public static class PasswordGenerator
{
    public const string Uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    public const string Lowercase = "abcdefghijklmnopqrstuvwxyz";
    public const string Digits = "0123456789";

    /// <summary>Symbols accepted by almost every system: no quotes, backslash, angle brackets or spaces.</summary>
    public const string Symbols = "!#$%&*+-=?@_";

    /// <summary>Characters easily mistaken for one another when read or typed by hand.</summary>
    public const string LookAlike = "0O1lI";

    /// <summary>
    /// A password of <paramref name="length"/> characters from the kinds asked for, at least one of each:
    /// a system with composition rules accepts it at the first try. Passwords lacking a kind are drawn
    /// again, so every acceptable password is equally likely.
    /// </summary>
    public static string Characters(int length, CharacterKinds kinds, bool excludeLookAlike = false, string? symbols = null)
    {
        var sets = Sets(kinds, excludeLookAlike, symbols);
        if (sets.Count == 0) throw new ArgumentException("No kind of character chosen", nameof(kinds));
        ArgumentOutOfRangeException.ThrowIfLessThan(length, sets.Count);
        var alphabet = string.Concat(sets);
        var chars = new char[length];
        while (true)
        {
            for (var i = 0; i < length; i++) chars[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
            if (sets.All(s => chars.Any(s.Contains))) return new string(chars);
        }
    }

    /// <summary>
    /// <paramref name="count"/> words drawn from <paramref name="words"/>, joined by <paramref name="separator"/>.
    /// Optionally each word starts with a capital and a digit follows the last one, for systems that ask
    /// for them.
    /// </summary>
    public static string Words(IReadOnlyList<string> words, int count, string separator, bool capitalize = false, bool addDigit = false)
    {
        ArgumentNullException.ThrowIfNull(words);
        if (words.Count < 2) throw new ArgumentException("The word list is empty", nameof(words));
        ArgumentOutOfRangeException.ThrowIfLessThan(count, 1);
        var sb = new StringBuilder();
        for (var i = 0; i < count; i++)
        {
            if (i > 0) sb.Append(separator);
            var w = words[RandomNumberGenerator.GetInt32(words.Count)];
            sb.Append(capitalize ? char.ToUpperInvariant(w[0]) + w[1..] : w);
        }
        if (addDigit) sb.Append(Digits[RandomNumberGenerator.GetInt32(Digits.Length)]);
        return sb.ToString();
    }

    /// <summary>Hexadecimal digits, 0-9 and A-F: what some devices (Wi-Fi keys, PINs of routers) accept.</summary>
    public const string HexDigits = "0123456789ABCDEF";

    /// <summary>A password of hexadecimal digits only.</summary>
    public static string Hex(int length)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(length, 1);
        var chars = new char[length];
        for (var i = 0; i < length; i++) chars[i] = HexDigits[RandomNumberGenerator.GetInt32(HexDigits.Length)];
        return new string(chars);
    }

    /// <summary>How many bits of randomness a password of characters carries: log2 of the passwords that could have come out.</summary>
    public static double CharactersBits(int length, CharacterKinds kinds, bool excludeLookAlike = false, string? symbols = null) =>
        length * Math.Log2(Sets(kinds, excludeLookAlike, symbols).Sum(s => s.Length));

    /// <summary>How many bits of randomness a password of words carries.</summary>
    public static double WordsBits(int wordListSize, int count, bool addDigit = false) =>
        count * Math.Log2(wordListSize) + (addDigit ? Math.Log2(10) : 0);

    /// <summary>
    /// The symbols a user typed, as a set the generator can use: printable ASCII only, no letters, digits or
    /// spaces, each once. Some systems refuse some symbols: the user chooses which ones.
    /// </summary>
    public static string CleanSymbols(string? typed) =>
        new((typed ?? "").Where(c => c is > ' ' and <= '~' && !char.IsAsciiLetterOrDigit(c)).Distinct().ToArray());

    private static List<string> Sets(CharacterKinds kinds, bool excludeLookAlike, string? symbols = null)
    {
        var sets = new List<string>();
        if (kinds.HasFlag(CharacterKinds.Uppercase)) sets.Add(Uppercase);
        if (kinds.HasFlag(CharacterKinds.Lowercase)) sets.Add(Lowercase);
        if (kinds.HasFlag(CharacterKinds.Digits)) sets.Add(Digits);
        if (kinds.HasFlag(CharacterKinds.Symbols) && CleanSymbols(symbols ?? Symbols) is { Length: > 0 } chosen) sets.Add(chosen);
        return excludeLookAlike ? sets.Select(s => new string(s.Where(c => !LookAlike.Contains(c)).ToArray())).ToList() : sets;
    }
}

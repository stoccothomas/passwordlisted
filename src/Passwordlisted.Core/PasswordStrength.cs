// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Globalization;
using System.Text;

namespace Passwordlisted.Core;

/// <summary>What a password still lacks, in the order the advice lists it.</summary>
[Flags]
public enum MissingTrait
{
    None = 0,
    Uppercase = 1,
    Digit = 2,
    Symbol = 4,
    Length = 8,
}

/// <summary>
/// The composition advice shown while a password is typed: uppercase letters, digits, symbols and
/// length. It is computed on the password alone, offline, and says nothing about leaks.
/// </summary>
public readonly record struct PasswordStrength(bool HasUppercase, bool HasDigit, bool HasSymbol, bool IsLongEnough, int Length)
{
    /// <summary>Recommended minimum length, in characters as the user sees them.</summary>
    public const int RecommendedLength = 15;

    public static PasswordStrength Of(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        bool upper = false, digit = false, symbol = false;
        foreach (var rune in password.EnumerateRunes())
        {
            if (Rune.IsUpper(rune)) upper = true;
            else if (Rune.IsDigit(rune)) digit = true;
            else if (!Rune.IsLetter(rune)) symbol = true; // punctuation, symbols, spaces, emoji
        }
        var length = new StringInfo(password).LengthInTextElements;
        return new PasswordStrength(upper, digit, symbol, length >= RecommendedLength, length);
    }

    public MissingTrait Missing =>
        (HasUppercase ? 0 : MissingTrait.Uppercase) | (HasDigit ? 0 : MissingTrait.Digit) |
        (HasSymbol ? 0 : MissingTrait.Symbol) | (IsLongEnough ? 0 : MissingTrait.Length);

    /// <summary>How many of the four traits the password has, 0 to 4.</summary>
    public int Score => (HasUppercase ? 1 : 0) + (HasDigit ? 1 : 0) + (HasSymbol ? 1 : 0) + (IsLongEnough ? 1 : 0);
}

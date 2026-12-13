// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Globalization;
using System.Text;

namespace Passwordlisted.Core;

/// <summary>What a password lacks to pass the old composition rules, in the order the advice lists it.</summary>
[Flags]
public enum MissingTrait
{
    None = 0,
    Uppercase = 1,
    Lowercase = 2,
    Digit = 4,
    Symbol = 8,
    /// <summary>Fewer than <see cref="PasswordStrength.OldRulesMinLength"/> characters.</summary>
    Length = 16,
}

/// <summary>
/// The kinds of characters in a password and its length, computed on the password alone, offline.
///
/// Two sets of rules use them. The current ones (NIST SP 800-63B-4, 2025) ask for length, at least
/// <see cref="RecommendedLength"/> characters for a password used alone, and forbid composition rules.
/// The old ones, still enforced by many systems, ask for uppercase and lowercase letters, digits and
/// symbols, with a shorter minimum length.
/// </summary>
public readonly record struct PasswordStrength(bool HasUppercase, bool HasLowercase, bool HasDigit, bool HasSymbol, int Length)
{
    /// <summary>Minimum length of the current rules for a password used alone, in characters as the user sees them.</summary>
    public const int RecommendedLength = 15;

    /// <summary>The usual minimum length of the old composition rules.</summary>
    public const int OldRulesMinLength = 8;

    public static PasswordStrength Of(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        bool upper = false, lower = false, digit = false, symbol = false;
        foreach (var rune in password.EnumerateRunes())
        {
            if (Rune.IsUpper(rune)) upper = true;
            else if (Rune.IsLetter(rune)) lower = true;   // lowercase, or a script without case
            else if (Rune.IsDigit(rune)) digit = true;
            else symbol = true;                          // punctuation, symbols, spaces, emoji
        }
        return new PasswordStrength(upper, lower, digit, symbol, new StringInfo(password).LengthInTextElements);
    }

    public bool IsLongEnough => Length >= RecommendedLength;

    /// <summary>What the old composition rules would still ask for.</summary>
    public MissingTrait MissingForOldRules =>
        (HasUppercase ? 0 : MissingTrait.Uppercase) | (HasLowercase ? 0 : MissingTrait.Lowercase) |
        (HasDigit ? 0 : MissingTrait.Digit) | (HasSymbol ? 0 : MissingTrait.Symbol) |
        (Length >= OldRulesMinLength ? 0 : MissingTrait.Length);

    public bool MeetsOldRules => MissingForOldRules == MissingTrait.None;
}

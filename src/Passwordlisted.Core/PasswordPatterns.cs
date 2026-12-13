// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Passwordlisted.Core;

/// <summary>Predictable pieces that guessing tools try first.</summary>
[Flags]
public enum PatternKind
{
    None = 0,
    /// <summary>abcd, 1234, 9876.</summary>
    Sequence = 1,
    /// <summary>Keys next to each other: qwerty, asdf, 1qaz.</summary>
    Keyboard = 2,
    /// <summary>aaa, !!!!, abab, 123123.</summary>
    Repeat = 4,
    /// <summary>A year (1940 to 2039) or a date: 2024, 15081990, 15/08/90.</summary>
    Date = 8,
}

/// <summary>
/// Finds predictable pieces in a password and builds the variants a guessing tool would derive from a
/// leaked password (a word with digits or symbols added, letters swapped for look-alike symbols).
/// Everything is computed on the password alone, offline.
/// </summary>
public static partial class PasswordPatterns
{
    /// <summary>The kinds found, and how many characters of the password are not part of any of them.</summary>
    public readonly record struct Result(PatternKind Kinds, int RemainingLength);

    // Keyboard rows and columns: QWERTY, QWERTZ (German, Serbian) and AZERTY (French).
    private static readonly string[] KeyboardLines =
    [
        "qwertyuiop", "asdfghjkl", "zxcvbnm",
        "qwertzuiop", "yxcvbnm",
        "azertyuiop", "qsdfghjklm", "wxcvbn",
        "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "8ik,", "9ol.", "0p;/",
    ];

    /// <summary>Only the first characters are analysed: enough for any password, and a huge paste stays fast.
    /// The characters after them count as length.</summary>
    public const int MaxAnalysedLength = 256;

    public static Result Find(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        var analysed = password.Length > MaxAnalysedLength ? password[..MaxAnalysedLength] : password;
        var text = analysed.ToLowerInvariant();
        var covered = new bool[text.Length];
        var kinds = PatternKind.None;

        void Mark(PatternKind kind, int start, int length)
        {
            kinds |= kind;
            for (var i = start; i < start + length; i++) covered[i] = true;
        }

        FindRepeats(analysed, Mark); // case matters here: "aAa" is no repeat
        FindSequences(text, Mark);
        FindKeyboard(text, Mark);
        FindDates(text, Mark);

        // Count characters as the user sees them: an emoji is two UTF-16 units but one character.
        var starts = StringInfo.ParseCombiningCharacters(analysed);
        var coveredCount = 0;
        for (var e = 0; e < starts.Length; e++)
        {
            var end = e + 1 < starts.Length ? starts[e + 1] : analysed.Length;
            for (var i = starts[e]; i < end; i++)
                if (covered[i]) { coveredCount++; break; }
        }
        var length = new StringInfo(password).LengthInTextElements;
        return new Result(kinds, Math.Max(0, length - coveredCount));
    }

    /// <summary>The same character or pair three times or more (aaa, ababab), or a longer chunk twice (123123).
    /// A pair twice ("erer" in "coherer", "inin") is common in ordinary words and random strings: not counted.</summary>
    private static void FindRepeats(string text, Action<PatternKind, int, int> mark)
    {
        for (var i = 0; i < text.Length; i++)
        {
            for (var size = 1; size <= (text.Length - i) / 2; size++)
            {
                var count = 1;
                while (i + (count + 1) * size <= text.Length &&
                       string.CompareOrdinal(text, i, text, i + count * size, size) == 0)
                    count++;
                var total = count * size;
                if (count >= (size <= 2 ? 3 : 2))
                {
                    mark(PatternKind.Repeat, i, total);
                    break;
                }
            }
        }
    }

    /// <summary>Characters going up or down by one: three digits (123) or four letters (abcd).</summary>
    private static void FindSequences(string text, Action<PatternKind, int, int> mark)
    {
        var i = 0;
        while (i < text.Length - 1)
        {
            var step = text[i + 1] - text[i];
            if (step is not (1 or -1) || !SameClass(text[i], text[i + 1])) { i++; continue; }
            var j = i + 1;
            while (j + 1 < text.Length && text[j + 1] - text[j] == step && SameClass(text[j], text[j + 1])) j++;
            var length = j - i + 1;
            if (length >= (char.IsAsciiDigit(text[i]) ? 3 : 4)) mark(PatternKind.Sequence, i, length);
            i = j;
        }

        static bool SameClass(char a, char b) =>
            (char.IsAsciiDigit(a) && char.IsAsciiDigit(b)) || (char.IsAsciiLetterLower(a) && char.IsAsciiLetterLower(b));
    }

    /// <summary>Four or more keys in a row of the keyboard, forwards or backwards.</summary>
    private static void FindKeyboard(string text, Action<PatternKind, int, int> mark)
    {
        foreach (var line in KeyboardLines)
        {
            foreach (var row in new[] { line, new string(line.Reverse().ToArray()) })
            {
                for (var length = row.Length; length >= 4; length--)
                {
                    for (var start = 0; start + length <= row.Length; start++)
                    {
                        // Inside a row ("erty", as in "liberty") five keys are needed; from its first key, four.
                        if (start > 0 && length < 5) continue;
                        var piece = row.AsSpan(start, length);
                        for (var at = text.AsSpan().IndexOf(piece); at >= 0;)
                        {
                            mark(PatternKind.Keyboard, at, length);
                            var next = text.AsSpan(at + 1).IndexOf(piece);
                            at = next < 0 ? -1 : at + 1 + next;
                        }
                    }
                }
            }
        }
    }

    [GeneratedRegex(@"(?<!\d)(\d{1,2})[./\-](\d{1,2})[./\-](\d{2}|\d{4})(?!\d)")]
    private static partial Regex SeparatedDate();

    [GeneratedRegex(@"\d+")]
    private static partial Regex DigitRun();

    /// <summary>Years from 1940 to 2039, dates written with separators, and dates of 6 or 8 digits.</summary>
    private static void FindDates(string text, Action<PatternKind, int, int> mark)
    {
        foreach (Match m in SeparatedDate().Matches(text))
            if (IsDayMonth(int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value)) ||
                IsDayMonth(int.Parse(m.Groups[2].Value), int.Parse(m.Groups[1].Value)))
                mark(PatternKind.Date, m.Index, m.Length);

        foreach (Match m in DigitRun().Matches(text))
        {
            var d = m.Value;
            if (d.Length == 8 && (IsDayMonthYear(d[..2], d[2..4], d[4..]) || IsDayMonthYear(d[6..], d[4..6], d[..4])))
                mark(PatternKind.Date, m.Index, 8);
            else if (d.Length == 6 && IsDayMonthYear(d[..2], d[2..4], null))
                mark(PatternKind.Date, m.Index, 6);
            else
                for (var i = 0; i + 4 <= d.Length; i++)
                    if (int.Parse(d.AsSpan(i, 4)) is >= 1940 and <= 2039)
                        mark(PatternKind.Date, m.Index + i, 4);
        }

        static bool IsDayMonth(int day, int month) => day is >= 1 and <= 31 && month is >= 1 and <= 12;
        static bool IsDayMonthYear(string day, string month, string? year) =>
            IsDayMonth(int.Parse(day), int.Parse(month)) && (year is null || int.Parse(year) is >= 1900 and <= 2039);
    }

    // Symbols and digits that stand for letters ("leet speak").
    private static readonly Dictionary<char, char> LookAlikes = new()
    {
        ['@'] = 'a', ['4'] = 'a', ['8'] = 'b', ['('] = 'c', ['3'] = 'e', ['6'] = 'g', ['9'] = 'g',
        ['1'] = 'i', ['!'] = 'i', ['|'] = 'l', ['0'] = 'o', ['$'] = 's', ['5'] = 's', ['7'] = 't', ['+'] = 't', ['2'] = 'z',
    };

    /// <summary>
    /// Simpler passwords a guessing tool would start from to reach this one: without the digits and symbols
    /// added at the start or the end, in lowercase, with look-alike symbols turned back into letters.
    /// If one of them is in the leaked lists, the password is a leaked one with a few changes.
    /// </summary>
    public static IReadOnlyList<string> BaseVariants(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        var variants = new List<string>();
        void Add(string v)
        {
            if (v.Length >= 4 && v != password && !variants.Contains(v)) variants.Add(v);
        }

        var core = TrimDecorations(password);
        var plain = Unleet(password);
        var plainCore = TrimDecorations(plain);
        var forms = new List<string> { core, plain, plainCore };
        // Every look-alike turned back into a letter, after taking off 0 to 4 digits added at the end:
        // "V@n3$$@7" becomes "Vanessa", "Ch33$37" becomes "Cheese" (its last 3 stands for an e).
        var trailingDigits = password.Length - password.TrimEnd("0123456789".ToCharArray()).Length;
        // Fewer digits taken off first, all of them kept last: a final digit is more often added than a letter.
        foreach (var k in Enumerable.Range(1, Math.Min(trailingDigits, 4)).Append(0))
        {
            var allPlain = UnleetAll(password[..^k]);
            forms.Add(allPlain);
            forms.Add(TrimDecorations(allPlain));
        }
        foreach (var v in forms)
        {
            Add(v);
            Add(v.ToLowerInvariant());
            if (v.Length > 0) Add(char.ToUpperInvariant(v[0]) + v[1..].ToLowerInvariant());
        }
        return variants;
    }

    /// <summary>Removes digits, symbols and spaces from both ends: "Password2024!!" becomes "Password".</summary>
    private static string TrimDecorations(string s)
    {
        int start = 0, end = s.Length;
        while (start < end && !char.IsLetter(s[start])) start++;
        while (end > start && !char.IsLetter(s[end - 1])) end--;
        return s[start..end];
    }

    /// <summary>Turns every look-alike symbol or digit back into a letter.</summary>
    private static string UnleetAll(string s)
    {
        var upper = s.Where(char.IsLetter).Any() && s.Where(char.IsLetter).All(char.IsUpper);
        return string.Concat(s.Select(c => LookAlikes.TryGetValue(c, out var l) ? (upper ? char.ToUpperInvariant(l) : l) : c));
    }

    /// <summary>Turns look-alike symbols back into letters, only between letters or at the start of a word,
    /// so that "P@ssw0rd" becomes "Password" while the digits of "Password2024" stay digits.</summary>
    private static string Unleet(string s)
    {
        var core = TrimDecorations(s);
        if (core.Length == 0) return s;
        var start = s.IndexOf(core, StringComparison.Ordinal);
        var end = start + core.Length;
        // A symbol just before the first letter is part of the word too ("@dmin"); a digit is not ("2admin").
        while (start > 0 && !char.IsAsciiDigit(s[start - 1]) && LookAlikes.ContainsKey(s[start - 1])) start--;
        var upper = core.Where(char.IsLetter).All(char.IsUpper);
        var sb = new StringBuilder(s);
        for (var i = start; i < end; i++)
            if (LookAlikes.TryGetValue(sb[i], out var letter)) sb[i] = upper ? char.ToUpperInvariant(letter) : letter;
        return sb.ToString();
    }
}

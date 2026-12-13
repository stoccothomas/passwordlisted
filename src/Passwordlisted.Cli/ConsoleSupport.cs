// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)
//
// Shared by the command line programs (passwordlisted, passwordlisted-search), so that they open the
// database, read their input and ask for secrets in the same way.

using System.Text;
using Passwordlisted.Core;

internal static class ConsoleSupport
{
    /// <summary>Opens the complete database, or explains on standard error why it cannot and returns null.</summary>
    public static LeakDatabase? OpenDatabase(string program, string path)
    {
        if (!File.Exists(path) && PartialDatabase.CoveredFraction(path) is { } covered)
        {
            // The command line answers only with the complete database: no partial answers in scripts.
            Console.Error.WriteLine($"{program}: the database is still downloading ({covered * 100:0.#}% so far). " +
                                    "The command line works when the download is complete.");
            return null;
        }
        if (!File.Exists(path))
        {
            Console.Error.WriteLine($"{program}: no database at {path}. Run 'passwordlisted download' or the app first.");
            return null;
        }
        return LeakDatabase.Open(path);
    }

    /// <summary>
    /// Reads standard input as UTF-8, the encoding Have I Been Pwned hashes. Console.In would use the
    /// console code page on Windows (850, 437...) and turn "perché" into a different password.
    /// A byte order mark is honoured and skipped: UTF-8 with BOM (Notepad) and UTF-16 (PowerShell 5 "&gt;")
    /// are read correctly instead of turning the passwords into different strings.
    /// </summary>
    public static IEnumerable<string> ReadStandardInput()
    {
        using var reader = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false), detectEncodingFromByteOrderMarks: true);
        string? line;
        var first = true;
        while ((line = reader.ReadLine()) is not null)
        {
            if (first && line.StartsWith('\uFEFF')) line = line[1..];
            first = false;
            yield return line.TrimEnd('\r');
        }
    }

    /// <summary>Asks for a secret without echoing it. Null when nothing is typed.</summary>
    public static string? PromptHidden(string what)
    {
        Console.Error.Write($"{what} (hidden): ");
        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
            if (!char.IsControl(key.KeyChar)) sb.Append(key.KeyChar);
        }
        Console.Error.WriteLine();
        return sb.Length == 0 ? null : sb.ToString();
    }
}

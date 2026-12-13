// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)
//
// Advanced search, a program of its own: tries every password a pattern describes and lists those in the
// leaked lists. The pattern holds part of a password, so like passwordlisted check it is read from standard
// input or typed at a hidden prompt, never from the command line (shell history, process lists).

using System.Diagnostics;
using System.Text.Json;
using Passwordlisted.Core;

return Search.Run(args);

internal static class Search
{
    private const int ExitClean = 0, ExitLeaked = 1, ExitError = 2, ExitNotCovered = 3;

    private const string Help = """
        passwordlisted-search - Passwordlisted advanced search
        Original project by TECH.TEAM Informatica - Stocco Thomas. GPLv3.
        Data: Pwned Passwords by Have I Been Pwned (CC BY 4.0).

        Do you make variants of the same password (juventus1, juventus2024!, Juventus99...)?
        Write the part you always keep and describe what changes: the program tries every
        password that fits, offline, and lists those already in the leaked lists.

        HOW TO USE IT
          1. Run it:            passwordlisted-search
          2. Type the pattern at the prompt (it is not shown on screen) and press Enter.
          3. It tells how many passwords that is and how long it will take: answer y to start.
          4. It lists the ones in the leaked lists. Change every password built that way.

        RECIPES  (replace juventus with your word)
          juventus\d*              juventus followed by 0 to 5 digits: juventus, juventus7, juventus2024
          juventus\d{2}            juventus followed by exactly 2 digits: juventus00 ... juventus99
          juventus[0-9!@#$]*       juventus followed by up to 5 characters among digits and ! @ # $
          juventus.{0,3}           juventus followed by up to 3 characters of any kind (slow: 866,496)
          [jJ]uventus\d*           as the first one, with a lowercase or uppercase j
          juventus(19|20)\d\d      juventus followed by a year from 1900 to 2099
          \d{0,2}juventus\d*       up to 2 digits before and up to 5 after
          (juve|juventus)\d*       either word, followed by up to 5 digits
          juventus!?               juventus or juventus!
          j[uü]ventus              juventus or jüventus

          Characters with a special meaning:  . * + ? ( ) [ ] { } | ^ $ \
          To use one of them as it is, put \ before it:  juventus\.it   juventus\?

        PATTERN, IN FULL
          It is a regular expression that describes a finite list of passwords.
            [abc]  [a-z]   one character among those; [^...] any printable ASCII character but those
            \d  \w  \s      a digit; a letter, digit or underscore; a space.  \D \W \S: the others
            .              any printable ASCII character, space included (95)
            ( )  (?: )     a group                      a|b   one or the other
            ?              0 or 1 time                  {n}   exactly n times
            {m,n}          from m to n times            *     0 to 5 times
            +              1 to 5 times                 {m,}  m to 5 times
          At most 25,000,000 passwords per search.

        USAGE
          passwordlisted-search [--yes] [--json] [--quiet] [--count] [--db FILE]
              The pattern is typed at a hidden prompt, or read from standard input (first line)
              in scripts. Never on the command line: it holds part of a password, and the
              command line ends up in the shell history.
              Output: the passwords of the pattern that are in the lists, one per line.
              --yes    start without asking (a pattern from standard input never asks)
              --json   one JSON object per line: {"password":"juventus2024"}
              --quiet  print nothing, use only the exit code
              --count  only tell how many passwords the pattern describes, do not search

        Each password is looked up as 'passwordlisted check' does. Like every lookup, a match can
        be false, about once every 2 million passwords tried: the summary says how many false
        matches to expect. Offline they cannot be told apart from the real ones.

        EXIT CODES
          0  no password of the pattern is in the lists
          1  at least one is in the lists
          2  error (no database, bad pattern, too many passwords, bad arguments) or not started
          3  part of the pattern is not covered by a partial database, nothing found

        The database is the one of 'passwordlisted' and of the app. Current location:
          {0}
        Override with --db, the PASSWORDLISTED_DB or the PASSWORDLISTED_DATA environment variable.

        SCRIPTS
          echo 'juventus\d*' | passwordlisted-search                    (macOS, Linux)
          echo juventus\d*| passwordlisted-search                       (Windows cmd)
          echo '[jJ]uventus(19|20)\d\d' | passwordlisted-search --count
        """;

    public static int Run(string[] args)
    {
        // Option names ignore case, as in passwordlisted; values such as file paths are left as they are.
        args = args.Select(a => a.StartsWith('-') ? a.ToLowerInvariant() : a).ToArray();
        if (args is ["-h" or "--help" or "help", ..])
        {
            Console.WriteLine(Help.Replace("{0}", AppPaths.DatabasePath));
            return ExitClean;
        }
        if (args is ["--version" or "version", ..])
        {
            Console.WriteLine(typeof(Search).Assembly.GetName().Version?.ToString(3));
            return ExitClean;
        }

        string dbPath = AppPaths.DatabasePath;
        bool json = false, quiet = false, countOnly = false, yes = false;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--json": json = true; break;
                case "--quiet": quiet = true; break;
                case "--count": countOnly = true; break;
                case "--yes": yes = true; break;
                case "--db" when i + 1 < args.Length: dbPath = args[++i]; break;
                case "--db": return Error("--db needs a file");
                default:
                    return Error(args[i].StartsWith('-')
                        ? $"unknown option '{args[i]}'. Try 'passwordlisted-search --help'."
                        : "the pattern is typed at the prompt, not written on the command line: run passwordlisted-search alone");
            }
        }

        string? text;
        if (Console.IsInputRedirected)
        {
            var lines = ConsoleSupport.ReadStandardInput().Where(l => l.Length > 0).Take(2).ToList();
            if (lines.Count > 1) return Error("one pattern at a time: standard input has more than one line");
            text = lines.FirstOrDefault();
        }
        else text = ConsoleSupport.PromptHidden("Pattern");
        if (string.IsNullOrEmpty(text)) return Error("no pattern");

        CandidatePattern pattern;
        try { pattern = CandidatePattern.Parse(text); }
        catch (PatternException ex) { return Error($"pattern: {ex.Message}"); }

        var count = pattern.Count;
        var countText = count == long.MaxValue ? "too many to count" : $"{count:N0}";
        if (countOnly)
        {
            if (!quiet) Console.WriteLine(json ? JsonSerializer.Serialize(new { count = count == long.MaxValue ? (long?)null : count }) : countText);
            return count > CombinationSearch.MaxCombinations ? ExitError : ExitClean;
        }
        if (count > CombinationSearch.MaxCombinations)
            return Error($"the pattern describes {countText} passwords, at most {CombinationSearch.MaxCombinations:N0}: narrow it (fewer repetitions, smaller classes)");

        try
        {
            using var db = ConsoleSupport.OpenDatabase("passwordlisted-search", dbPath);
            if (db is null) return ExitError;

            using var cts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
            var showProgress = !quiet && !Console.IsErrorRedirected;
            // Typed by hand: say what it will cost and ask. From a script: go ahead, as passwordlisted check does.
            if (!Console.IsInputRedirected && !yes)
            {
                Console.Error.Write($"{countText} passwords to try, about {FormatDuration(CombinationSearch.Estimate(db, pattern))}. Start? [y/N] ");
                var answer = Console.ReadLine()?.Trim().ToLowerInvariant();
                if (answer is not ("y" or "yes" or "s" or "si" or "sì" or "d" or "da")) return Error("not started");
            }
            else if (!quiet) Console.Error.WriteLine($"passwordlisted-search: {countText} passwords to try");
            var sw = Stopwatch.StartNew();
            var progress = showProgress ? new Progress<double>(f => Console.Error.Write($"\r{f * 100,5:F1}%  ")) : null;
            CombinationResult result;
            try { result = CombinationSearch.Run(db, pattern, progress, cts.Token); }
            catch (OperationCanceledException) { return Error("stopped"); }
            if (showProgress) Console.Error.Write("\r        \r");

            if (!quiet)
            {
                foreach (var p in result.Found)
                    Console.Out.WriteLine(json ? JsonSerializer.Serialize(new { password = p }) : p);
                Console.Out.Flush();
                var notCovered = result.NotCovered > 0 ? $", {result.NotCovered:N0} not covered by this partial database" : "";
                Console.Error.WriteLine($"passwordlisted-search: {result.Tried:N0} passwords tried in {sw.Elapsed.TotalSeconds:F1} s, " +
                                        $"{result.Found.Count:N0} in the lists{notCovered}. " +
                                        $"False matches to expect among them: {FormatExpected(result.ExpectedFalseMatches)}.");
            }
            return result.Found.Count > 0 ? ExitLeaked : result.NotCovered > 0 ? ExitNotCovered : ExitClean;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return Error(ex.Message);
        }
    }

    private static string FormatDuration(TimeSpan t) =>
        t.TotalSeconds < 2 ? "a second" : t.TotalSeconds < 90 ? $"{Math.Round(t.TotalSeconds):0} seconds" : $"{Math.Round(t.TotalMinutes):0} minutes";

    private static string FormatExpected(double x) => x < 0.01 ? "practically none" : x < 1 ? $"{x:0.##}" : $"about {Math.Round(x):N0}";

    private static int Error(string message)
    {
        Console.Error.WriteLine($"passwordlisted-search: {message}");
        return ExitError;
    }
}

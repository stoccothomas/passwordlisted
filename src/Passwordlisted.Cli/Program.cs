// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)
//
// Command line for scripts. Passwords are read from standard input (one per line) or typed at a
// hidden prompt, never from the command line: arguments end up in shell history and process lists.

using System.Text;
using System.Text.Json;
using Passwordlisted.Core;

return await Cli.RunAsync(args);

internal static class Cli
{
    private const int ExitClean = 0, ExitLeaked = 1, ExitError = 2, ExitNotCovered = 3;

    private const string Help = """
        Passwordlisted - offline password leak checker
        Original project by Stocco Thomas, TECH.TEAM Informatica. GPLv3.
        Data: Pwned Passwords by Have I Been Pwned (CC BY 4.0).

        USAGE
          passwordlisted check [--json] [--quiet] [--db FILE]
              Reads passwords from standard input, one per line, and checks them offline.
              With a terminal and no input, asks for one password without echoing it.
              Input is UTF-8, or UTF-16 with a byte order mark (PowerShell 5 redirection).
              Output: one line per input line, in the same order: "leaked", "not-found",
              "empty" (blank line), "invalid-utf8" (line not checked) or "not-covered"
              (partial test databases). The password is never printed.
              --json   one JSON object per line: {"line":1,"result":"leaked"}
              --quiet  print nothing, use only the exit code
              A password with accented or non-Latin letters is looked up in two forms, see the README.

          passwordlisted audit-ntlm [--json] [--quiet] [--db FILE]
              Checks the passwords of an Active Directory without knowing them: reads from
              standard input the NT hashes of the accounts, one account per line, in the
              formats DSInternals exports: PWDump (name:rid:LM:NT:::), HashcatNT (name:NT),
              JohnNT (name:$NT$NT) or NTHash (the hash alone).
              Output: one line per account, "name<TAB>result", where the result is "leaked",
              "not-found", "empty" (the account has an empty password), "no-hash" or "invalid".
              Accounts with the same password get a third column: "same-password-1", "-2"...
              The hashes are never printed or stored. Exit codes as for check; an empty
              password counts as leaked.

          passwordlisted version [--check]
              Prints the version; with --check, looks for a newer release on GitHub (exit 1 if
              there is one). It never downloads or installs anything.

          passwordlisted status [--db FILE]
              Shows the database date, edition, size and file path.

          passwordlisted download [--essential] [--buckets N] [--db FILE]
              Downloads or updates the database (about 34 GB of traffic). An existing
              database is deleted first. Resumable: press Ctrl+C to pause, run it again.
              --essential  keep only passwords seen at least 10 times (about 1.5 GB)

          passwordlisted update-check [--db FILE]
              Compares a random sample with Have I Been Pwned. Exit 1 if an update is available.

          passwordlisted verify --wordlist FILE [--sample N|all] [--random N] [--db FILE]
              Proves the database right: checks a random sample of the word list (default
              10000 lines, or every line with --sample all) plus N random strings (default 2000) both offline and against the
              Have I Been Pwned API (only 5-character hash prefixes are sent). Every password
              Have I Been Pwned knows must be found offline. Exit 0 if no password is missed.

        EXIT CODES (check)
          0  no password found in the lists
          1  at least one password is in the lists
          2  error (no database, unreadable file, bad arguments)
          3  at least one password not covered by a partial database, none leaked
          Lines that are not valid UTF-8 are not checked: exit 2 unless a password is leaked.

        The database is shared with the Passwordlisted app, including a location chosen in the
        app's settings (for example a network share). Current location:
          {0}
        Override with --db, the PASSWORDLISTED_DB or the PASSWORDLISTED_DATA environment variable.

        EXAMPLES
          echo 'Rovigo2024!' | passwordlisted check         (macOS, Linux)
          echo Rovigo2024!| passwordlisted check            (Windows cmd: no quotes, no space before |)
          passwordlisted check --json < passwords.txt
          passwordlisted audit-ntlm < accounts.txt
          read -rs PW; printf '%s\n' "$PW" | passwordlisted check --quiet && echo "not leaked"
        """;

    public static async Task<int> RunAsync(string[] args)
    {
        // Commands and option names ignore case (Windows users often type --DB or CHECK);
        // values such as file paths are left as they are.
        args = args.Select((a, i) => i == 0 || a.StartsWith('-') ? a.ToLowerInvariant() : a).ToArray();
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            Console.WriteLine(Help.Replace("{0}", AppPaths.DatabasePath));
            return args.Length == 0 ? ExitError : ExitClean;
        }
        if (args[0] is "--version" or "version")
        {
            Console.WriteLine(typeof(Cli).Assembly.GetName().Version?.ToString(3));
            if (args.Length > 1 && args[1] == "--check") return await CheckProgramVersionAsync();
            return ExitClean;
        }

        var options = Options.Parse(args.Skip(1).ToArray(), out var parseError);
        if (parseError is not null)
        {
            Console.Error.WriteLine($"passwordlisted: {parseError}");
            return ExitError;
        }

        try
        {
            return args[0] switch
            {
                "check" => Check(options),
                "audit-ntlm" => AuditNtlm(options),
                "status" => Status(options),
                "download" => await DownloadAsync(options),
                "update-check" => await UpdateCheckAsync(options),
                "verify" => await Verifier.RunAsync(options.DbPath, options.Wordlist, options.Sample, options.Random),
                _ => Unknown(args[0]),
            };
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or HttpRequestException)
        {
            Console.Error.WriteLine($"passwordlisted: {ex.Message}");
            return ExitError;
        }
    }

    /// <summary>Looks for a newer release on GitHub. Exit 1 if one exists. Never downloads it.</summary>
    private static async Task<int> CheckProgramVersionAsync()
    {
        const string api = "https://api.github.com/repos/stoccothomas/passwordlisted/releases/latest";
        var current = typeof(Cli).Assembly.GetName().Version ?? new Version(0, 1, 0);
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"Passwordlisted/{current.ToString(3)}");
        using var response = await http.GetAsync(api);
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            Console.WriteLine("no release published yet");
            return ExitClean;
        }
        response.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var tag = doc.RootElement.GetProperty("tag_name").GetString() ?? "";
        if (Version.TryParse(tag.TrimStart('v', 'V'), out var latest) && latest > new Version(current.Major, current.Minor, Math.Max(0, current.Build)))
        {
            Console.WriteLine($"version {latest} available: {doc.RootElement.GetProperty("html_url").GetString()}");
            return 1;
        }
        Console.WriteLine("up to date");
        return ExitClean;
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine($"passwordlisted: unknown command '{command}'. Try 'passwordlisted --help'.");
        return ExitError;
    }

    private static LeakDatabase? OpenDatabase(Options o)
    {
        if (!File.Exists(o.DbPath) && PartialDatabase.CoveredFraction(o.DbPath) is { } covered)
        {
            // The command line answers only with the complete database: no partial answers in scripts.
            Console.Error.WriteLine($"passwordlisted: the database is still downloading ({covered * 100:0.#}% so far). " +
                                    "The command line works when the download is complete.");
            return null;
        }
        if (!File.Exists(o.DbPath))
        {
            Console.Error.WriteLine($"passwordlisted: no database at {o.DbPath}. Run 'passwordlisted download' or the app first.");
            return null;
        }
        return LeakDatabase.Open(o.DbPath);
    }

    private static int Check(Options o)
    {
        using var db = OpenDatabase(o);
        if (db is null) return ExitError;

        IEnumerable<string> passwords = Console.IsInputRedirected
            ? ReadStandardInput()
            : PromptHidden() is { } typed ? [typed] : [];

        var leaked = false;
        var notCovered = false;
        var invalid = false;
        var lineNumber = 0;
        var stdout = Console.Out;
        foreach (var password in passwords)
        {
            lineNumber++;
            string word;
            if (password.Length == 0)
            {
                // Still one output line per input line, so scripts can pair them up.
                word = "empty";
            }
            else if (password.Contains('\uFFFD') || password.Contains('\0'))
            {
                // Not UTF-8 (for example a Windows-1252 file): its hash would not match Have I Been Pwned.
                invalid = true;
                Console.Error.WriteLine($"passwordlisted: line {lineNumber} is not valid UTF-8, not checked");
                word = "invalid-utf8";
            }
            else
            {
                var result = db.Check(password);
                leaked |= result == LookupResult.Found;
                notCovered |= result == LookupResult.NotCovered;
                word = result switch
                {
                    LookupResult.Found => "leaked",
                    LookupResult.NotFound => "not-found",
                    _ => "not-covered",
                };
            }
            if (o.Quiet) continue;
            stdout.WriteLine(o.Json ? JsonSerializer.Serialize(new { line = lineNumber, result = word }) : word);
        }
        stdout.Flush();
        return leaked ? ExitLeaked : invalid ? ExitError : notCovered ? ExitNotCovered : ExitClean;
    }

    private static int AuditNtlm(Options o)
    {
        if (!Console.IsInputRedirected)
        {
            // No prompt: a hash typed or pasted in a terminal stays in its scrollback.
            Console.Error.WriteLine("passwordlisted: audit-ntlm reads the accounts from standard input, for example: passwordlisted audit-ntlm < accounts.txt");
            return ExitError;
        }
        using var db = OpenDatabase(o);
        if (db is null) return ExitError;
        return Auditor.Run(db, ReadStandardInput(), Console.Out, Console.Error, o.Json, o.Quiet);
    }

    /// <summary>
    /// Reads standard input as UTF-8, the encoding Have I Been Pwned hashes. Console.In would use the
    /// console code page on Windows (850, 437...) and turn "perché" into a different password.
    /// A byte order mark is honoured and skipped: UTF-8 with BOM (Notepad) and UTF-16 (PowerShell 5 "&gt;")
    /// are read correctly instead of turning the passwords into different strings.
    /// </summary>
    private static IEnumerable<string> ReadStandardInput()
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

    private static string? PromptHidden()
    {
        Console.Error.Write("Password (hidden): ");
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

    private static int Status(Options o)
    {
        using var db = OpenDatabase(o);
        if (db is null) return ExitError;
        var h = db.Header;
        Console.WriteLine($"file:        {db.Path}");
        Console.WriteLine($"created:     {h.CreatedUtc.ToLocalTime():yyyy-MM-dd HH:mm}");
        Console.WriteLine($"edition:     {(h.MinOccurrences > 1 ? $"essential (seen at least {h.MinOccurrences} times)" : "complete")}");
        Console.WriteLine($"passwords:   {h.EntryCount:N0}");
        Console.WriteLine($"size:        {db.FileLength / 1e9:F2} GB");
        Console.WriteLine($"coverage:    {(h.IsFullCoverage ? "full" : $"partial ({h.CoveredBuckets} of {PasswordHash.BucketCount} buckets, test database)")}");
        return ExitClean;
    }

    private static async Task<int> DownloadAsync(Options o)
    {
        using var source = new PwnedPasswordsRangeSource();
        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
        var progress = new Progress<BuildProgress>(p =>
        {
            var left = p.Remaining is { } r ? $"{(int)r.TotalHours}:{r.Minutes:00}:{r.Seconds:00} left" : "";
            Console.Error.Write($"\r{p.Fraction * 100,5:F1}%  {p.EntriesWritten,15:N0} passwords  ~{p.EstimatedFinalBytes / 1e9:F2} GB  {left}     ");
        });
        try
        {
            // The old database is deleted first, so an update never needs space for two copies.
            if (File.Exists(o.DbPath)) File.Delete(o.DbPath);
            await new DatabaseBuilder(source, o.DbPath, o.Buckets, o.Essential ? 10 : 1).BuildAsync(progress, cts.Token);
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("\nPaused. Run the same command again to resume.");
            return ExitError;
        }
        Console.Error.WriteLine();
        return Status(o);
    }

    private static async Task<int> UpdateCheckAsync(Options o)
    {
        using var db = OpenDatabase(o);
        if (db is null) return ExitError;
        using var source = new PwnedPasswordsRangeSource();
        var available = await UpdateChecker.IsUpdateAvailableAsync(db, source, 24, CancellationToken.None);
        Console.WriteLine(available ? "update available" : "up to date");
        return available ? 1 : 0;
    }

    private sealed class Options
    {
        public string DbPath { get; private set; } = AppPaths.DatabasePath;
        public bool Json { get; private set; }
        public bool Quiet { get; private set; }
        public bool Essential { get; private set; }
        public int Buckets { get; private set; } = PasswordHash.BucketCount;
        public string? Wordlist { get; private set; }
        public int Sample { get; private set; } = 10_000;
        public int Random { get; private set; } = 2_000;

        public static Options Parse(string[] args, out string? error)
        {
            var o = new Options();
            error = null;
            for (var i = 0; i < args.Length; i++)
            {
                switch (args[i])
                {
                    case "--json": o.Json = true; break;
                    case "--quiet" or "-q": o.Quiet = true; break;
                    case "--essential": o.Essential = true; break;
                    case "--db" when i + 1 < args.Length: o.DbPath = args[++i]; break;
                    case "--wordlist" when i + 1 < args.Length: o.Wordlist = args[++i]; break;
                    case "--sample" when i + 1 < args.Length && args[i + 1] == "all":
                        o.Sample = 0; i++; break;
                    case "--sample" when i + 1 < args.Length && int.TryParse(args[i + 1], out var sm) && sm > 0:
                        o.Sample = sm; i++; break;
                    case "--random" when i + 1 < args.Length && int.TryParse(args[i + 1], out var rn) && rn >= 0:
                        o.Random = rn; i++; break;
                    case "--buckets" when i + 1 < args.Length && int.TryParse(args[i + 1], out var n) && n is > 0 and <= PasswordHash.BucketCount:
                        o.Buckets = n; i++; break;
                    default:
                        error = $"unknown or incomplete option '{args[i]}'. Passwords are read from standard input, not from arguments.";
                        return o;
                }
            }
            return o;
        }
    }
}

// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Passwordlisted.Core;

/// <summary>
/// Compares the offline database with the online Have I Been Pwned range API, password by password.
/// Ground truth = the online answer for the exact full SHA-1. Only 5-character prefixes go online.
/// </summary>
internal static class Verifier
{
    public static async Task<int> RunAsync(string dbPath, string? wordlist, int sample, int randomCount)
    {
        if (wordlist is not null && !File.Exists(wordlist))
        {
            Console.Error.WriteLine($"passwordlisted: word list not found: {wordlist}");
            return 2;
        }
        if (!File.Exists(dbPath))
        {
            Console.Error.WriteLine($"passwordlisted: no database at {dbPath}");
            return 2;
        }
        using var db = LeakDatabase.Open(dbPath);
        var minOcc = db.Header.MinOccurrences;

        var listSample = wordlist is null ? new List<string>() : ReservoirSample(wordlist, sample, out var totalLines);
        if (wordlist is not null) Console.Error.WriteLine($"word list: {wordlist}, sampled {listSample.Count:N0} lines");
        var randoms = Enumerable.Range(0, randomCount).Select(_ => RandomString(16)).ToList();

        using var http = PwnedPasswordsRangeSource.CreateClient();
        var ranges = new ConcurrentDictionary<string, Task<Dictionary<string, long>>>();

        async Task<long> OnlineCount(string password)
        {
            var hex = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password)));
            var range = await ranges.GetOrAdd(hex[..5], p => FetchRange(http, p));
            return range.TryGetValue(hex[5..], out var c) ? c : 0;
        }

        var results = new ConcurrentBag<(string Set, LookupResult Offline, long Online, string Password)>();
        var all = listSample.Select(p => ("list", p)).Concat(randoms.Select(p => ("random", p))).ToList();
        var done = 0;
        await Parallel.ForEachAsync(all, new ParallelOptions { MaxDegreeOfParallelism = 24 }, async (item, _) =>
        {
            var offline = db.Check(item.Item2);
            var online = await OnlineCount(item.Item2);
            results.Add((item.Item1, offline, online, item.Item2));
            var d = Interlocked.Increment(ref done);
            if (d % 500 == 0) Console.Error.Write($"\r{d:N0}/{all.Count:N0} checked   ");
        });
        Console.Error.WriteLine();

        var missed = 0;
        foreach (var set in new[] { "list", "random" })
        {
            var r = results.Where(x => x.Set == set).ToList();
            if (r.Count == 0) continue;
            var covered = r.Where(x => x.Offline != LookupResult.NotCovered).ToList();
            var truth = covered.Count(x => x.Online >= minOcc);
            var bothFound = covered.Count(x => x.Online >= minOcc && x.Offline == LookupResult.Found);
            var bothMissing = covered.Count(x => x.Online < minOcc && x.Offline == LookupResult.NotFound);
            var falseNeg = covered.Where(x => x.Online >= minOcc && x.Offline == LookupResult.NotFound).ToList();
            var falsePos = covered.Count(x => x.Online < minOcc && x.Offline == LookupResult.Found);
            missed += falseNeg.Count;

            Console.WriteLine();
            Console.WriteLine(set == "list" ? "WORD LIST SAMPLE" : "RANDOM STRINGS (control)");
            Console.WriteLine($"  checked:                          {r.Count,10:N0}");
            if (covered.Count < r.Count) Console.WriteLine($"  outside a partial database:       {r.Count - covered.Count,10:N0}");
            Console.WriteLine($"  in Have I Been Pwned:             {truth,10:N0}");
            Console.WriteLine($"  found offline, as online:         {bothFound,10:N0}");
            Console.WriteLine($"  absent offline, as online:        {bothMissing,10:N0}");
            Console.WriteLine($"  MISSED offline (must be 0):       {falseNeg.Count,10:N0}");
            Console.WriteLine($"  extra offline (false positives):  {falsePos,10:N0}");
            if (truth > 0) Console.WriteLine($"  agreement on leaked passwords:    {100.0 * bothFound / truth,9:F3}%");
        }
        Console.WriteLine();
        Console.WriteLine(missed == 0
            ? "RESULT: every password known to Have I Been Pwned was found offline."
            : $"RESULT: {missed} passwords known to Have I Been Pwned were NOT found offline (newer than the database, or a bug).");
        return missed == 0 ? 0 : 1;
    }

    private static async Task<Dictionary<string, long>> FetchRange(HttpClient http, string prefix)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                var body = await http.GetStringAsync(PwnedPasswordsRangeSource.BaseUrl + prefix);
                var dict = new Dictionary<string, long>(2048);
                foreach (var line in body.Split('\n'))
                {
                    var t = line.Trim();
                    var colon = t.IndexOf(':');
                    if (colon == 35 && long.TryParse(t.AsSpan(36), out var c)) dict[t[..35]] = c;
                }
                return dict;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && attempt < 8)
            {
                await Task.Delay(1000 * (attempt + 1));
            }
        }
    }

    /// <summary>Uniform random sample of the lines of a (possibly huge) file, in one pass.</summary>
    private static List<string> ReservoirSample(string path, int size, out long total)
    {
        var reservoir = new List<string>(size);
        var rng = new Random();
        total = 0;
        using var reader = new StreamReader(path, new UTF8Encoding(false, false), detectEncodingFromByteOrderMarks: false, bufferSize: 1 << 20);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0) continue;
            total++;
            if (reservoir.Count < size) reservoir.Add(line);
            else
            {
                var j = rng.NextInt64(total);
                if (j < size) reservoir[(int)j] = line;
            }
        }
        return reservoir;
    }

    private static string RandomString(int length)
    {
        const string chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%&*-_";
        return string.Create(length, 0, (span, _) =>
        {
            for (var i = 0; i < span.Length; i++) span[i] = chars[RandomNumberGenerator.GetInt32(chars.Length)];
        });
    }
}

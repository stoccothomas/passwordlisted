// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers;
using System.Security.Cryptography;
using Passwordlisted.Core;

/// <summary>
/// Compares the offline database with the online Have I Been Pwned range API, password by password.
/// Ground truth = the online answer for the exact full SHA-1. Only 5-character prefixes go online.
///
/// Word list lines are hashed as raw bytes, exactly as they are in the file: old lists such as
/// rockyou.txt contain Latin-1 bytes that are not valid UTF-8, and Have I Been Pwned hashed them as-is.
/// With --sample all, every line is checked: hashes are grouped by bucket, each bucket is downloaded
/// once and decoded once.
/// </summary>
internal static class Verifier
{
    private readonly record struct Item(int Prefix, string Suffix, uint Fingerprint, bool IsRandom);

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

        var items = new List<Item>();
        long totalLines = 0;
        if (wordlist is not null)
        {
            var lines = sample == 0 ? ReadAll(wordlist, out totalLines) : ReservoirSample(wordlist, sample, out totalLines);
            items.AddRange(lines.Select(l => ToItem(l, false)));
            Console.Error.WriteLine($"word list: {wordlist}: {totalLines:N0} lines, checking {lines.Count:N0}");
        }
        for (var i = 0; i < randomCount; i++) items.Add(ToItem(RandomBytes(16), true));

        var groups = items.GroupBy(x => x.Prefix).OrderBy(g => g.Key).ToList();
        Console.Error.WriteLine($"{items.Count:N0} passwords in {groups.Count:N0} buckets");

        using var http = PwnedPasswordsRangeSource.CreateClient();
        // [set][category]: 0 both found, 1 both absent, 2 missed offline, 3 extra offline, 4 not covered
        var counts = new long[2, 5];
        var done = 0;
        await Parallel.ForEachAsync(groups, new ParallelOptions { MaxDegreeOfParallelism = 64 }, async (g, _) =>
        {
            var covered = g.Key < db.Header.CoveredBuckets;
            var online = await FetchRange(http, PasswordHash.FormatPrefix(g.Key));
            var local = covered ? db.ReadBucket(g.Key) : [];
            foreach (var it in g)
            {
                var set = it.IsRandom ? 1 : 0;
                int cat;
                if (!covered) cat = 4;
                else
                {
                    var inHibp = online.TryGetValue(it.Suffix, out var c) && c >= minOcc;
                    var offline = Array.BinarySearch(local, it.Fingerprint) >= 0;
                    cat = inHibp ? (offline ? 0 : 2) : (offline ? 3 : 1);
                }
                Interlocked.Increment(ref counts[set, cat]);
            }
            var d = Interlocked.Increment(ref done);
            if (d % 1000 == 0) Console.Error.Write($"\r{d:N0}/{groups.Count:N0} buckets   ");
        });
        Console.Error.WriteLine();

        long missed = 0;
        for (var set = 0; set < 2; set++)
        {
            var total = Enumerable.Range(0, 5).Sum(c => counts[set, c]);
            if (total == 0) continue;
            var truth = counts[set, 0] + counts[set, 2];
            missed += counts[set, 2];
            Console.WriteLine();
            Console.WriteLine(set == 0 ? "WORD LIST" : "RANDOM STRINGS (control)");
            Console.WriteLine($"  checked:                          {total,14:N0}");
            if (counts[set, 4] > 0) Console.WriteLine($"  outside a partial database:       {counts[set, 4],14:N0}");
            Console.WriteLine($"  in Have I Been Pwned:             {truth,14:N0}");
            Console.WriteLine($"  found offline, as online:         {counts[set, 0],14:N0}");
            Console.WriteLine($"  absent offline, as online:        {counts[set, 1],14:N0}");
            Console.WriteLine($"  MISSED offline (must be 0):       {counts[set, 2],14:N0}");
            Console.WriteLine($"  extra offline (false positives):  {counts[set, 3],14:N0}");
            if (truth > 0) Console.WriteLine($"  found offline / in HIBP:          {100.0 * counts[set, 0] / truth,13:F4}%");
        }
        Console.WriteLine();
        Console.WriteLine(missed == 0
            ? "RESULT: every password known to Have I Been Pwned was found offline."
            : $"RESULT: {missed:N0} passwords known to Have I Been Pwned were NOT found offline (newer than the database, or a bug).");
        return missed == 0 ? 0 : 1;
    }

    private static Item ToItem(byte[] password, bool isRandom)
    {
        Span<byte> sha = stackalloc byte[20];
        SHA1.HashData(password, sha);
        var h = PasswordHash.FromSha1(sha);
        var hex = Convert.ToHexString(sha);
        return new Item(h.Prefix, hex[5..], h.Fingerprint, isRandom);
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
                    if (t.Length > 36 && t[35] == ':' && long.TryParse(t.AsSpan(36), out var c)) dict[t[..35]] = c;
                }
                return dict;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && attempt < 8)
            {
                await Task.Delay(1000 * (attempt + 1));
            }
        }
    }

    /// <summary>Every non-empty line of the file, as raw bytes.</summary>
    private static List<byte[]> ReadAll(string path, out long total)
    {
        var list = new List<byte[]>();
        foreach (var line in Lines(path)) list.Add(line);
        total = list.Count;
        return list;
    }

    /// <summary>Uniform random sample of the lines of a (possibly huge) file, in one pass.</summary>
    private static List<byte[]> ReservoirSample(string path, int size, out long total)
    {
        var reservoir = new List<byte[]>(size);
        var rng = new Random();
        total = 0;
        foreach (var line in Lines(path))
        {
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

    private static IEnumerable<byte[]> Lines(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20);
        var buffer = ArrayPool<byte>.Shared.Rent(1 << 20);
        var pending = new List<byte>(256);
        try
        {
            int n;
            while ((n = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                var start = 0;
                for (var i = 0; i < n; i++)
                {
                    if (buffer[i] != (byte)'\n') continue;
                    pending.AddRange(new ReadOnlySpan<byte>(buffer, start, i - start));
                    if (pending.Count > 0 && pending[^1] == (byte)'\r') pending.RemoveAt(pending.Count - 1);
                    if (pending.Count > 0) yield return pending.ToArray();
                    pending.Clear();
                    start = i + 1;
                }
                pending.AddRange(new ReadOnlySpan<byte>(buffer, start, n - start));
            }
            if (pending.Count > 0 && pending[^1] == (byte)'\r') pending.RemoveAt(pending.Count - 1);
            if (pending.Count > 0) yield return pending.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static byte[] RandomBytes(int length)
    {
        const string chars = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%&*-_";
        var result = new byte[length];
        for (var i = 0; i < length; i++) result[i] = (byte)chars[RandomNumberGenerator.GetInt32(chars.Length)];
        return result;
    }
}

// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Passwordlisted.Core;

/// <summary>
/// Compares the offline database with the online Have I Been Pwned range API, password by password.
/// Ground truth = the online answer for the exact full NTLM hash. Only 5-character prefixes go online.
///
/// NTLM hashes text (UTF-16), not bytes: word list lines that are not valid UTF-8 (old lists such as
/// rockyou.txt contain Latin-1 bytes) have no single NTLM hash and are skipped and counted.
/// With --sample all, every line is checked: hashes are grouped by bucket, each bucket is downloaded
/// once and decoded once.
/// </summary>
internal static class Verifier
{
    private const int SuffixLength = 27;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>A hashed password: the full NTLM hash as two integers, no references (14 million of them stay cheap).</summary>
    private readonly record struct Item(ulong Hi, ulong Lo, bool IsRandom) : IComparable<Item>
    {
        public int Prefix => (int)(Hi >> 44);
        public uint Fingerprint => (uint)(Hi >> 12);
        public int CompareTo(Item other) => Hi != other.Hi ? Hi.CompareTo(other.Hi) : Lo.CompareTo(other.Lo);

        /// <summary>The 27 hex characters after the 5-character prefix, as the NTLM range lists them.</summary>
        public string Suffix
        {
            get
            {
                Span<byte> hash = stackalloc byte[16];
                BinaryPrimitives.WriteUInt64BigEndian(hash, Hi);
                BinaryPrimitives.WriteUInt64BigEndian(hash[8..], Lo);
                return Convert.ToHexString(hash)[5..];
            }
        }
    }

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

        var list = new List<Item>();
        if (wordlist is not null)
        {
            long totalLines = 0, notUtf8 = 0;
            var lines = sample == 0 ? Lines(wordlist).Select(l => { totalLines++; return l; }) : ReservoirSample(wordlist, sample, out totalLines);
            foreach (var line in lines)
            {
                if (ToItem(line, false) is { } item) list.Add(item);
                else notUtf8++;
            }
            Console.Error.WriteLine($"word list: {wordlist}: {totalLines:N0} lines, checking {list.Count:N0}" +
                                    (notUtf8 > 0 ? $" ({notUtf8:N0} lines skipped: not valid UTF-8)" : ""));
        }
        for (var i = 0; i < randomCount; i++) list.Add(ToItem(RandomBytes(16), true)!.Value);
        var items = list.ToArray();
        list = null;
        Array.Sort(items);

        // Contiguous runs of the same bucket.
        var runs = new List<(int Start, int End)>();
        for (int i = 0, j; i < items.Length; i = j)
        {
            j = i + 1;
            while (j < items.Length && items[j].Prefix == items[i].Prefix) j++;
            runs.Add((i, j));
        }
        Console.Error.WriteLine($"{items.Length:N0} passwords in {runs.Count:N0} buckets");

        using var http = PwnedPasswordsRangeSource.CreateClient();
        // [set][category]: 0 both found, 1 both absent, 2 missed offline, 3 extra offline, 4 not covered
        var counts = new long[2, 5];
        var done = 0;
        await Parallel.ForEachAsync(runs, new ParallelOptions { MaxDegreeOfParallelism = 48 }, async (run, _) =>
        {
            var prefix = items[run.Start].Prefix;
            var covered = prefix < db.Header.CoveredBuckets;
            var online = await FetchRange(http, prefix);
            var local = covered ? db.ReadBucket(prefix) : [];
            for (var k = run.Start; k < run.End; k++)
            {
                var it = items[k];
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
            if (d % 2000 == 0) Console.Error.Write($"\r{d:N0}/{runs.Count:N0} buckets   ");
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

    /// <summary>The NTLM hash of a line, or null when the line is not valid UTF-8.</summary>
    private static Item? ToItem(byte[] password, bool isRandom)
    {
        string text;
        try { text = StrictUtf8.GetString(password); }
        catch (DecoderFallbackException) { return null; }
        Span<byte> hash = stackalloc byte[16];
        PasswordHash.Ntlm(text, hash);
        return new Item(BinaryPrimitives.ReadUInt64BigEndian(hash), BinaryPrimitives.ReadUInt64BigEndian(hash[8..]), isRandom);
    }

    private static async Task<Dictionary<string, long>> FetchRange(HttpClient http, int prefix)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                var body = await http.GetStringAsync(PwnedPasswordsRangeSource.RangeUrl(prefix));
                var dict = new Dictionary<string, long>(2048);
                foreach (var line in body.Split('\n'))
                {
                    var t = line.Trim();
                    if (t.Length > SuffixLength + 1 && t[SuffixLength] == ':' && long.TryParse(t.AsSpan(SuffixLength + 1), out var c))
                        dict[t[..SuffixLength]] = c;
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

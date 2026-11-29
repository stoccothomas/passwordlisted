// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using System.Text;

namespace Passwordlisted.Core;

/// <summary>
/// What to try: a fixed part, with up to <see cref="MaxBefore"/> characters before it and up to
/// <see cref="MaxAfter"/> after it, each taken from <see cref="Characters"/>.
/// </summary>
public sealed record CombinationQuery(string Fixed, int MaxBefore, int MaxAfter, string Characters)
{
    public const string Digits = "0123456789";
    /// <summary>The printable ASCII symbols, space excluded.</summary>
    public const string Symbols = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    public const string Letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

    /// <summary>How many candidates the query makes: every length of prefix and suffix, from 0 to the maximum.</summary>
    public long Count
    {
        get
        {
            var before = SpaceSize(Characters.Length, MaxBefore);
            var after = SpaceSize(Characters.Length, MaxAfter);
            return before == long.MaxValue || after == long.MaxValue || before > long.MaxValue / after ? long.MaxValue : before * after;
        }
    }

    /// <summary>1 + n + n² + … + n^max, or long.MaxValue when it does not fit.</summary>
    internal static long SpaceSize(int n, int max)
    {
        long total = 0, power = 1;
        for (var k = 0; k <= max; k++)
        {
            if (total > long.MaxValue - power) return long.MaxValue;
            total += power;
            if (k < max && n > 0 && power > long.MaxValue / n) return long.MaxValue;
            power *= n;
        }
        return total;
    }

    /// <summary>The candidate with this number, from 0 to <see cref="Count"/> - 1: shorter prefixes and suffixes first.</summary>
    public string Candidate(long index)
    {
        var suffixSpace = SpaceSize(Characters.Length, MaxAfter);
        var (beforeLength, beforeValue) = Split(index / suffixSpace);
        var (afterLength, afterValue) = Split(index % suffixSpace);
        var sb = new StringBuilder(beforeLength + Fixed.Length + afterLength);
        Append(sb, beforeLength, beforeValue);
        sb.Append(Fixed);
        Append(sb, afterLength, afterValue);
        return sb.ToString();
    }

    private (int Length, long Value) Split(long index)
    {
        long power = 1;
        var length = 0;
        while (index >= power)
        {
            index -= power;
            power *= Characters.Length;
            length++;
        }
        return (length, index);
    }

    private void Append(StringBuilder sb, int length, long value)
    {
        Span<char> chars = stackalloc char[length];
        for (var i = length - 1; i >= 0; i--)
        {
            chars[i] = Characters[(int)(value % Characters.Length)];
            value /= Characters.Length;
        }
        sb.Append(chars);
    }
}

public sealed record CombinationResult(IReadOnlyList<string> Found, long Tried, long NotCovered, double ExpectedFalseMatches);

/// <summary>
/// Tries every combination of a <see cref="CombinationQuery"/> against the database, offline.
/// The hashes of all the candidates are computed and sorted first, then each bucket of the database is
/// read once for all the candidates that fall in it: a few minutes at most instead of one disk read per
/// candidate. Like every lookup, a match can be false, about once in 2 million candidates: the result
/// tells how many to expect.
/// </summary>
public static class CombinationSearch
{
    /// <summary>The largest search allowed: its sorted hashes take 8 bytes each, 200 MB at most.</summary>
    public const long MaxCombinations = 25_000_000;

    public static CombinationResult Run(LeakDatabase db, CombinationQuery query, IProgress<double>? progress = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(query);
        var count = query.Count;
        if (count > MaxCombinations) throw new ArgumentException($"Too many combinations: {count}");
        if (query.Characters.Length == 0 && (query.MaxBefore > 0 || query.MaxAfter > 0)) throw new ArgumentException("No characters to try");

        // Non-ASCII candidates are looked up in two forms, like every typed password (see LeakDatabase.Check).
        var twoForms = !Ascii.IsValid(query.Fixed) || !Ascii.IsValid(query.Characters);
        var keys = new ulong[twoForms ? count * 2 : count];

        // 1. Hashes of every candidate, in parallel. Key = bucket (20 bits) then fingerprint (32 bits).
        long done = 0;
        Parallel.For(0, (count + 65535) / 65536, new ParallelOptions { CancellationToken = ct }, chunk =>
        {
            var end = Math.Min(count, (chunk + 1) * 65536);
            for (var i = chunk * 65536; i < end; i++)
            {
                var candidate = query.Candidate(i);
                keys[twoForms ? i * 2 : i] = Key(PasswordHash.FromPassword(candidate));
                if (twoForms)
                    keys[i * 2 + 1] = PasswordHash.Utf8ReadAsWindows1252(candidate) is { } form ? Key(PasswordHash.FromPassword(form)) : keys[i * 2];
            }
            progress?.Report(0.4 * Interlocked.Add(ref done, end - chunk * 65536) / count);
        });

        // 2. Sorted, so that each bucket is read once.
        Array.Sort(keys);
        progress?.Report(0.45);

        // 3. One read per bucket that holds at least one candidate.
        var groups = new List<(int Start, int End)>();
        for (var i = 0; i < keys.Length;)
        {
            var bucket = keys[i] >> 32;
            var j = i;
            while (j < keys.Length && keys[j] >> 32 == bucket) j++;
            groups.Add((i, j));
            i = j;
        }
        var matches = new ConcurrentBag<ulong>();
        long notCoveredKeys = 0, groupsDone = 0, entriesInReadBuckets = 0;
        Parallel.ForEach(groups, new ParallelOptions { CancellationToken = ct }, g =>
        {
            var prefix = (int)(keys[g.Start] >> 32);
            if (prefix >= db.Header.CoveredBuckets)
            {
                Interlocked.Add(ref notCoveredKeys, g.End - g.Start);
            }
            else
            {
                var fingerprints = db.ReadBucket(prefix);
                Interlocked.Add(ref entriesInReadBuckets, (long)fingerprints.Length * (g.End - g.Start));
                for (var k = g.Start; k < g.End; k++)
                    if (Array.BinarySearch(fingerprints, (uint)keys[k]) >= 0) matches.Add(keys[k]);
            }
            var n = Interlocked.Increment(ref groupsDone);
            if (n % 1024 == 0) progress?.Report(0.45 + 0.45 * n / groups.Count);
        });

        // 4. Back from hashes to candidates: the matched keys are few, the candidates are computed again.
        var matched = matches.ToHashSet();
        var found = new ConcurrentBag<(long Index, string Candidate)>();
        if (matched.Count > 0)
        {
            Parallel.For(0, (count + 65535) / 65536, new ParallelOptions { CancellationToken = ct }, chunk =>
            {
                var end = Math.Min(count, (chunk + 1) * 65536);
                for (var i = chunk * 65536; i < end; i++)
                {
                    var candidate = query.Candidate(i);
                    if (matched.Contains(Key(PasswordHash.FromPassword(candidate))) ||
                        (twoForms && PasswordHash.Utf8ReadAsWindows1252(candidate) is { } form && matched.Contains(Key(PasswordHash.FromPassword(form)))))
                        found.Add((i, candidate));
                }
            });
        }
        progress?.Report(1);

        // A fingerprint matches by chance with probability (fingerprints in the bucket) / 2^32.
        var expectedFalse = entriesInReadBuckets / 4294967296.0;
        var notCovered = twoForms ? (notCoveredKeys + 1) / 2 : notCoveredKeys;
        return new CombinationResult(found.OrderBy(f => f.Index).Select(f => f.Candidate).ToList(), count, notCovered, expectedFalse);
    }

    private static ulong Key(PasswordHash h) => ((ulong)(uint)h.Prefix << 32) | h.Fingerprint;
}

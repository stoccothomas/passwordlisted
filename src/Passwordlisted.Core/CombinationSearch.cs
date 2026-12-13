// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using System.Text;

namespace Passwordlisted.Core;

public sealed record CombinationResult(IReadOnlyList<string> Found, long Tried, long NotCovered, double ExpectedFalseMatches);

/// <summary>
/// Tries every password a <see cref="CandidatePattern"/> describes against the database, offline.
/// The hashes of all the candidates are computed and sorted first, then each bucket of the database is
/// read once for all the candidates that fall in it: a few minutes at most instead of one disk read per
/// candidate. Like every lookup, a match can be false, about once in 2 million candidates: the result
/// tells how many to expect.
/// </summary>
public static class CombinationSearch
{
    /// <summary>The largest search allowed: its sorted hashes take 8 bytes each, 200 MB at most.</summary>
    public const long MaxCombinations = 25_000_000;

    public static CombinationResult Run(LeakDatabase db, CandidatePattern query, IProgress<double>? progress = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(query);
        var count = query.Count;
        if (count > MaxCombinations) throw new ArgumentException($"Too many combinations: {count}");

        // Non-ASCII candidates are looked up in two forms, like every typed password (see LeakDatabase.Check).
        var twoForms = !Ascii.IsValid(query.Source);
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
        //    With a partial database the same pass counts the candidates it cannot answer, as
        //    LeakDatabase.Check would: not found in either form, and at least one form not covered.
        var matched = matches.ToHashSet();
        var found = new ConcurrentBag<(long Index, string Candidate)>();
        var covered = db.Header.CoveredBuckets;
        var partial = covered < PasswordHash.BucketCount && notCoveredKeys > 0;
        long notCovered = 0;
        if (matched.Count > 0 || partial)
        {
            Parallel.For(0, (count + 65535) / 65536, new ParallelOptions { CancellationToken = ct }, chunk =>
            {
                var end = Math.Min(count, (chunk + 1) * 65536);
                long chunkNotCovered = 0;
                for (var i = chunk * 65536; i < end; i++)
                {
                    var candidate = query.Candidate(i);
                    var first = PasswordHash.FromPassword(candidate);
                    PasswordHash? second = twoForms && PasswordHash.Utf8ReadAsWindows1252(candidate) is { } form ? PasswordHash.FromPassword(form) : null;
                    if (matched.Contains(Key(first)) || (second is { } s2 && matched.Contains(Key(s2))))
                        found.Add((i, candidate));
                    else if (partial && (first.Prefix >= covered || second?.Prefix >= covered))
                        chunkNotCovered++;
                }
                Interlocked.Add(ref notCovered, chunkNotCovered);
            });
        }
        progress?.Report(1);

        // A fingerprint matches by chance with probability (fingerprints in the bucket) / 2^32.
        var expectedFalse = entriesInReadBuckets / 4294967296.0;
        // Overlapping alternatives ("(a|a)") make the same candidate twice: reported once.
        return new CombinationResult(found.OrderBy(f => f.Index).Select(f => f.Candidate).Distinct().ToList(), count, notCovered, expectedFalse);
    }

    /// <summary>
    /// How long <see cref="Run"/> should take on this computer with this database. Measured, not assumed:
    /// a few thousand candidates are hashed and a few dozen buckets read (a database in a network share is
    /// much slower than one on a local disk), then the cost is scaled to the whole search. About a second.
    /// </summary>
    public static TimeSpan Estimate(LeakDatabase db, CandidatePattern query)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(query);
        var count = query.Count;
        if (count == long.MaxValue) return TimeSpan.MaxValue;
        var keys = Ascii.IsValid(query.Source) ? count : count * 2;

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var sample = (int)Math.Min(count, 20_000);
        var step = Math.Max(1, count / sample);
        for (var i = 0; i < sample; i++) _ = PasswordHash.FromPassword(query.Candidate(i * step % count));
        var perCandidate = sw.Elapsed.TotalSeconds / sample;

        var buckets = db.Header.CoveredBuckets;
        sw.Restart();
        const int bucketSample = 48;
        for (var i = 0; i < bucketSample; i++) _ = db.ReadBucket((int)((long)i * buckets / bucketSample));
        var perBucket = sw.Elapsed.TotalSeconds / bucketSample;

        // Buckets holding at least one candidate, when the keys fall at random among them.
        var touched = buckets * (1 - Math.Exp(-(double)keys / buckets));
        var cores = Environment.ProcessorCount;
        var seconds = 2 * keys * perCandidate / cores   // hashes, computed again at the end to name the matches
                      + keys * 1e-7                      // sort
                      + touched * perBucket / cores;     // bucket reads and decoding
        // Calibrated on the complete database, 8 cores, local SSD: the parallel parts run faster than the
        // single-threaded sample suggests (measured 0.5 to 0.6 of the sum above), plus a fixed start-up cost.
        return TimeSpan.FromSeconds(0.3 + 0.6 * seconds);
    }

    private static ulong Key(PasswordHash h) => ((ulong)(uint)h.Prefix << 32) | h.Fingerprint;
}

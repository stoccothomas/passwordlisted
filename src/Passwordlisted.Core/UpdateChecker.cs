// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Passwordlisted.Core;

/// <summary>
/// Pwned Passwords has no version number. To know whether new passwords were added,
/// download a random sample of buckets and compare them with the local copy.
/// Runs only when the user asks for it (or enabled the check at startup).
/// </summary>
public static class UpdateChecker
{
    public static async Task<bool> IsUpdateAvailableAsync(LeakDatabase db, IRangeSource source, int sampleSize, CancellationToken ct)
    {
        var random = Random.Shared;
        var prefixes = Enumerable.Range(0, sampleSize)
            .Select(_ => random.Next(db.Header.CoveredBuckets))
            .Distinct()
            .ToArray();

        var changed = 0;
        await Parallel.ForEachAsync(prefixes, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct },
            async (prefix, token) =>
            {
                var (remote, _) = await source.GetBucketAsync(prefix, db.Header.MinOccurrences, token).ConfigureAwait(false);
                var local = db.ReadBucket(prefix);
                if (!remote.AsSpan().SequenceEqual(local)) Interlocked.Increment(ref changed);
            }).ConfigureAwait(false);
        return changed > 0;
    }
}

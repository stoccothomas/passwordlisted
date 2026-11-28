// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;
using System.Diagnostics;

namespace Passwordlisted.Core;

public sealed record BuildProgress(
    int BucketsDone,
    int BucketsTotal,
    long EntriesWritten,
    long BytesWritten,
    TimeSpan Elapsed)
{
    public double Fraction => BucketsTotal == 0 ? 0 : (double)BucketsDone / BucketsTotal;

    /// <summary>Estimated size of the finished file, from the buckets written so far.</summary>
    public long EstimatedFinalBytes => BucketsDone == 0
        ? 0
        : (long)(BytesWritten * (double)BucketsTotal / BucketsDone) + DatabaseFormat.IndexSize;

    public TimeSpan? Remaining { get; init; }
}

/// <summary>
/// Downloads every bucket and writes a .pwld file. Resumable: progress is saved after each batch,
/// a cancelled build continues from the last saved batch. The finished file replaces the target
/// atomically, so an existing database stays usable until the very end.
/// </summary>
public sealed class DatabaseBuilder
{
    private readonly IRangeSource _source;
    private readonly string _targetPath;
    private readonly int _bucketsToBuild;
    private readonly int _minOccurrences;

    public int Parallelism { get; init; } = 48;
    public int BatchSize { get; init; } = 4096;

    public DatabaseBuilder(IRangeSource source, string targetPath, int bucketsToBuild = PasswordHash.BucketCount, int minOccurrences = 1)
    {
        if (bucketsToBuild < 1 || bucketsToBuild > PasswordHash.BucketCount)
            throw new ArgumentOutOfRangeException(nameof(bucketsToBuild));
        if (minOccurrences < 1) throw new ArgumentOutOfRangeException(nameof(minOccurrences));
        _source = source;
        _targetPath = targetPath;
        _bucketsToBuild = bucketsToBuild;
        _minOccurrences = minOccurrences;
    }

    public string PartialPath => PartialPathFor(_targetPath);
    private string StatePath => _targetPath + ".partial.state";

    public static string PartialPathFor(string targetPath) => targetPath + ".partial";
    public static bool HasPartial(string targetPath) => File.Exists(targetPath + ".partial") && File.Exists(targetPath + ".partial.state");

    /// <summary>Approximate size of a finished database (November 2026 data, plus 15% for growth).</summary>
    public static long EstimatedDatabaseBytes(int minOccurrences, int buckets = PasswordHash.BucketCount)
    {
        var full = minOccurrences > 1 ? 1.55e9 : 5.9e9;
        return (long)(full * 1.15 * buckets / PasswordHash.BucketCount) + DatabaseFormat.IndexSize;
    }

    /// <summary>
    /// Free space still needed to finish building into <paramref name="targetPath"/>, counting what a
    /// partial download already wrote and an existing database at the target (callers delete it before
    /// building), plus a 500 MB margin for the system.
    /// </summary>
    public static long RequiredFreeBytes(string targetPath, int minOccurrences, int buckets = PasswordHash.BucketCount)
    {
        var partial = File.Exists(PartialPathFor(targetPath)) ? new FileInfo(PartialPathFor(targetPath)).Length : 0;
        var existing = File.Exists(targetPath) ? new FileInfo(targetPath).Length : 0;
        return Math.Max(0, EstimatedDatabaseBytes(minOccurrences, buckets) - partial - existing) + 500_000_000;
    }

    /// <summary>Free space on the volume that holds <paramref name="targetPath"/>, or null if unknown.</summary>
    public static long? AvailableFreeBytes(string targetPath)
    {
        try
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(targetPath))!;
            Directory.CreateDirectory(dir);
            return new DriveInfo(dir).AvailableFreeSpace;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static void DeletePartial(string targetPath)
    {
        TryDelete(targetPath + ".partial");
        TryDelete(targetPath + ".partial.state");
    }

    public async Task BuildAsync(IProgress<BuildProgress>? progress, CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_targetPath))!);
        var needed = RequiredFreeBytes(_targetPath, _minOccurrences, _bucketsToBuild);
        if (AvailableFreeBytes(_targetPath) is { } free && free < needed)
            throw new NotEnoughSpaceException(needed, free);
        var lengths = new int[_bucketsToBuild];
        var counts = new int[_bucketsToBuild];
        var (startBucket, createdUtc) = LoadResumeState(lengths, counts);
        long dataBytes = 0, entries = 0;
        for (var i = 0; i < startBucket; i++) { dataBytes += lengths[i]; entries += counts[i]; }

        var stopwatch = Stopwatch.StartNew();
        var sessionStartBucket = startBucket;

        // Readers may check passwords against the buckets already written (see PartialDatabase).
        await using (var data = new FileStream(PartialPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read | FileShare.Delete, 1 << 20))
        {
            var dataEnd = DatabaseFormat.HeaderSize + dataBytes;
            data.SetLength(dataEnd);
            if (startBucket == 0)
            {
                var header = new byte[DatabaseFormat.HeaderSize];
                DatabaseFormat.WriteHeader(header, new DatabaseFormat.Header(createdUtc, 0, DatabaseFormat.HeaderSize, _bucketsToBuild, _minOccurrences, false));
                data.Position = 0;
                await data.WriteAsync(header, ct).ConfigureAwait(false);
            }
            data.Position = dataEnd;

            Report(startBucket);

            for (var batchStart = startBucket; batchStart < _bucketsToBuild; batchStart += BatchSize)
            {
                var batchEnd = Math.Min(batchStart + BatchSize, _bucketsToBuild);
                var blobs = new byte[batchEnd - batchStart][];
                var blobCounts = new int[batchEnd - batchStart];
                var done = 0;

                await Parallel.ForEachAsync(
                    Enumerable.Range(batchStart, batchEnd - batchStart),
                    new ParallelOptions { MaxDegreeOfParallelism = Parallelism, CancellationToken = ct },
                    async (prefix, token) =>
                    {
                        var (fps, _) = await _source.GetBucketAsync(prefix, _minOccurrences, token).ConfigureAwait(false);
                        blobs[prefix - batchStart] = RiceCoding.Encode(fps);
                        blobCounts[prefix - batchStart] = fps.Length;
                        var d = Interlocked.Increment(ref done);
                        if (d % 256 == 0) Report(batchStart + d);
                    }).ConfigureAwait(false);

                // Write the batch in bucket order, then persist the state: that is the resume point.
                for (var i = 0; i < blobs.Length; i++)
                {
                    await data.WriteAsync(blobs[i], CancellationToken.None).ConfigureAwait(false);
                    lengths[batchStart + i] = blobs[i].Length;
                    counts[batchStart + i] = blobCounts[i];
                    dataBytes += blobs[i].Length;
                    entries += blobCounts[i];
                }
                await data.FlushAsync(CancellationToken.None).ConfigureAwait(false);
                SaveResumeState(lengths, counts, batchEnd, createdUtc);
                Report(batchEnd);
                ct.ThrowIfCancellationRequested();
            }

            // Index: file offset of each bucket's blob, plus the end of the data.
            var indexOffset = DatabaseFormat.HeaderSize + dataBytes;
            data.Position = indexOffset;
            var idx = new byte[8 * 8192];
            var pos = 0;
            long offset = DatabaseFormat.HeaderSize; // buckets beyond coverage point at the end of the data
            for (var bucket = 0; bucket <= PasswordHash.BucketCount; bucket++)
            {
                if (pos == idx.Length)
                {
                    await data.WriteAsync(idx.AsMemory(0, pos), CancellationToken.None).ConfigureAwait(false);
                    pos = 0;
                }
                BinaryPrimitives.WriteInt64LittleEndian(idx.AsSpan(pos), Math.Min(offset, indexOffset));
                pos += 8;
                if (bucket < _bucketsToBuild) offset += lengths[bucket];
            }
            await data.WriteAsync(idx.AsMemory(0, pos), CancellationToken.None).ConfigureAwait(false);

            var finalHeader = new byte[DatabaseFormat.HeaderSize];
            DatabaseFormat.WriteHeader(finalHeader, new DatabaseFormat.Header(createdUtc, entries, indexOffset, _bucketsToBuild, _minOccurrences, true));
            data.Position = 0;
            await data.WriteAsync(finalHeader, CancellationToken.None).ConfigureAwait(false);
            await data.FlushAsync(CancellationToken.None).ConfigureAwait(false);
            data.Flush(flushToDisk: true);
        }

        if (!LeakDatabase.TryValidate(PartialPath, out var error))
            throw new InvalidDataException("The downloaded database failed verification: " + error);

        File.Move(PartialPath, _targetPath, overwrite: true);
        TryDelete(StatePath);

        void Report(int bucketsDone)
        {
            if (progress is null) return;
            TimeSpan? remaining = null;
            var doneThisSession = bucketsDone - sessionStartBucket;
            if (doneThisSession > 0 && stopwatch.Elapsed.TotalSeconds >= 3)
                remaining = TimeSpan.FromSeconds(stopwatch.Elapsed.TotalSeconds / doneThisSession * (_bucketsToBuild - bucketsDone));
            progress.Report(new BuildProgress(bucketsDone, _bucketsToBuild, Interlocked.Read(ref entries),
                Interlocked.Read(ref dataBytes), stopwatch.Elapsed) { Remaining = remaining });
        }
    }

    private (int StartBucket, DateTime CreatedUtc) LoadResumeState(int[] lengths, int[] counts)
    {
        if (!File.Exists(PartialPath) || !File.Exists(StatePath)) return Restart();
        try
        {
            var bytes = File.ReadAllBytes(StatePath);
            var n = lengths.Length;
            if (bytes.Length != 20 + n * 8) return Restart();
            var next = BinaryPrimitives.ReadInt32LittleEndian(bytes);
            var total = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(4));
            var created = new DateTime(BinaryPrimitives.ReadInt64LittleEndian(bytes.AsSpan(8)), DateTimeKind.Utc);
            var minOcc = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(16));
            if (total != n || next < 0 || next > n || minOcc != _minOccurrences) return Restart();
            long dataBytes = 0;
            for (var i = 0; i < n; i++)
            {
                lengths[i] = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(20 + i * 8));
                counts[i] = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(24 + i * 8));
                if (i < next) dataBytes += lengths[i];
            }
            if (new FileInfo(PartialPath).Length < DatabaseFormat.HeaderSize + dataBytes) return Restart();
            // A partial older than a week would mix data from different moments: start over.
            if (DateTime.UtcNow - created > TimeSpan.FromDays(7)) return Restart();
            return (next, created);
        }
        catch (IOException)
        {
            return Restart();
        }

        (int, DateTime) Restart()
        {
            Array.Clear(lengths);
            Array.Clear(counts);
            DeletePartial(_targetPath);
            return (0, DateTime.UtcNow);
        }
    }

    private void SaveResumeState(int[] lengths, int[] counts, int nextBucket, DateTime createdUtc)
    {
        var bytes = new byte[20 + lengths.Length * 8];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, nextBucket);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(4), lengths.Length);
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(8), createdUtc.Ticks);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(16), _minOccurrences);
        for (var i = 0; i < lengths.Length; i++)
        {
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(20 + i * 8), lengths[i]);
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(24 + i * 8), counts[i]);
        }
        var tmp = StatePath + ".tmp";
        File.WriteAllBytes(tmp, bytes);
        File.Move(tmp, StatePath, overwrite: true);
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}

/// <summary>Not enough free disk space to build the database. Nothing has been downloaded.</summary>
public sealed class NotEnoughSpaceException(long requiredBytes, long availableBytes)
    : IOException($"Not enough disk space: about {requiredBytes / 1e9:F1} GB needed, {availableBytes / 1e9:F1} GB free.")
{
    public long RequiredBytes { get; } = requiredBytes;
    public long AvailableBytes { get; } = availableBytes;
}

// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Passwordlisted.Core;

/// <summary>Why a database file cannot be used, or could not be copied.</summary>
public enum DatabaseProblem
{
    None,
    /// <summary>The file is shorter than its header says: a copy that did not finish.</summary>
    Truncated,
    /// <summary>A download that never finished.</summary>
    Incomplete,
    /// <summary>Made by Passwordlisted 0.3 or earlier (SHA-1).</summary>
    Outdated,
    NotADatabase,
    /// <summary>Not enough free space where the copy goes.</summary>
    DiskFull,
    /// <summary>The file could not be read or written: network share offline, no permission…</summary>
    Unreadable,
}

/// <summary>The outcome of checking or copying a database: the problem, plus the system's own message when useful.</summary>
public sealed record DatabaseCheck(DatabaseProblem Problem, string? Detail = null, long RequiredBytes = 0)
{
    public bool Ok => Problem == DatabaseProblem.None;
    public static readonly DatabaseCheck Fine = new(DatabaseProblem.None);
}

/// <summary>
/// Copies a database (export, import, move to a shared folder) so that a copy that fails half way
/// never leaves a file with the final name: it writes to a temporary file next to the target,
/// flushes it to disk, checks it as a database and only then gives it the final name.
/// </summary>
public static class DatabaseCopy
{
    private const int BufferSize = 4 * 1024 * 1024;

    /// <summary>Checks a file as a complete database and says what is wrong with it.</summary>
    public static DatabaseCheck Diagnose(string path)
    {
        if (DatabaseFormat.IsSha1Database(path)) return new(DatabaseProblem.Outdated);
        try
        {
            if (!File.Exists(path)) return new(DatabaseProblem.Unreadable, "File not found");
            using var db = LeakDatabase.Open(path);
            db.VerifyIndex();
            return DatabaseCheck.Fine;
        }
        catch (InvalidDataException ex)
        {
            return ex.Message switch
            {
                "Database is incomplete" => new(DatabaseProblem.Incomplete),
                "Database size does not match its header" => new(DatabaseProblem.Truncated),
                "File too short" => new(DatabaseProblem.Truncated),
                "Unexpected end of file" => new(DatabaseProblem.Truncated),
                _ => new(DatabaseProblem.NotADatabase, ex.Message),
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new(DatabaseProblem.Unreadable, ex.Message);
        }
    }

    /// <summary>
    /// Copies <paramref name="source"/> to <paramref name="target"/>, reporting progress from 0 to 1.
    /// The source must be a complete database; the target is replaced only if the copy is complete and valid.
    /// </summary>
    public static async Task<DatabaseCheck> CopyAsync(string source, string target, IProgress<double>? progress = null,
        CancellationToken ct = default)
    {
        var check = Diagnose(source);
        if (!check.Ok) return check;
        if (string.Equals(Path.GetFullPath(source), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase))
            return DatabaseCheck.Fine;

        var folder = Path.GetDirectoryName(Path.GetFullPath(target))!;
        var tmp = target + ".copy";
        try
        {
            Directory.CreateDirectory(folder);
            var length = new FileInfo(source).Length;
            if (FreeSpace(folder) is { } free && free < length)
                return new(DatabaseProblem.DiskFull, null, length);

            await using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
                             BufferSize, FileOptions.Asynchronous | FileOptions.SequentialScan))
            await using (var output = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None,
                             BufferSize, FileOptions.Asynchronous))
            {
                output.SetLength(length);
                var buffer = new byte[BufferSize];
                long done = 0;
                progress?.Report(0);
                int read;
                while ((read = await input.ReadAsync(buffer, ct)) > 0)
                {
                    await output.WriteAsync(buffer.AsMemory(0, read), ct);
                    done += read;
                    progress?.Report((double)done / length);
                }
                if (done != length) throw new IOException($"Read {done} of {length} bytes");
                await output.FlushAsync(ct);
                output.Flush(flushToDisk: true);
            }

            check = Diagnose(tmp);
            if (!check.Ok)
            {
                TryDelete(tmp);
                return check;
            }
            File.Move(tmp, target, overwrite: true);
            progress?.Report(1);
            return DatabaseCheck.Fine;
        }
        catch (OperationCanceledException)
        {
            TryDelete(tmp);
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            TryDelete(tmp);
            return IsDiskFull(ex)
                ? new(DatabaseProblem.DiskFull, ex.Message, SafeLength(source))
                : new(DatabaseProblem.Unreadable, ex.Message);
        }
    }

    /// <summary>Free bytes in a folder, or null when it cannot be told (some network shares).</summary>
    private static long? FreeSpace(string folder)
    {
        try
        {
            var root = Path.GetPathRoot(folder);
            if (string.IsNullOrEmpty(root) || root.StartsWith(@"\\", StringComparison.Ordinal)) return null;
            return new DriveInfo(root).AvailableFreeSpace;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    // Windows ERROR_HANDLE_DISK_FULL (39) and ERROR_DISK_FULL (112); ENOSPC (28) elsewhere.
    private static bool IsDiskFull(Exception ex) =>
        (ex.HResult & 0xFFFF) is 39 or 112 || (!OperatingSystem.IsWindows() && ex.HResult == 28);

    private static long SafeLength(string path)
    {
        try { return new FileInfo(path).Length; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;

namespace Passwordlisted.Core;

/// <summary>
/// Checks passwords against a download still in progress. Buckets arrive in order and every password
/// belongs to exactly one bucket: if its bucket has arrived the answer is as reliable as with the
/// finished database, otherwise the answer is <see cref="LookupResult.NotYetDownloaded"/>.
/// Reads the resume state written by <see cref="DatabaseBuilder"/>, which is saved only after the
/// data it describes has been flushed.
/// </summary>
public static class PartialDatabase
{
    /// <summary>Checks a password, or returns null when there is no partial download for that target.</summary>
    public static LookupResult? Check(string targetPath, PasswordHash hash)
    {
        if (!TryReadState(targetPath, out var next, out _, out var lengths)) return null;
        if (hash.Prefix >= next) return LookupResult.NotYetDownloaded;
        long offset = DatabaseFormat.HeaderSize;
        for (var i = 0; i < hash.Prefix; i++) offset += lengths[i];
        var blob = new byte[lengths[hash.Prefix]];
        using (var handle = File.OpenHandle(DatabaseBuilder.PartialPathFor(targetPath), FileMode.Open, FileAccess.Read,
                   FileShare.ReadWrite | FileShare.Delete))
        {
            var read = 0;
            while (read < blob.Length)
            {
                var n = RandomAccess.Read(handle, blob.AsSpan(read), offset + read);
                if (n == 0) throw new InvalidDataException("Unexpected end of file");
                read += n;
            }
        }
        return RiceCoding.Contains(blob, hash.Fingerprint) ? LookupResult.Found : LookupResult.NotFound;
    }

    /// <summary>Checks a password, with the same double lookup as <see cref="LeakDatabase.Check(string)"/>.</summary>
    public static LookupResult? Check(string targetPath, string password)
    {
        var result = Check(targetPath, PasswordHash.FromPassword(password));
        if (result is null or LookupResult.Found || PasswordHash.Utf8ReadAsWindows1252(password) is not { } form) return result;
        return Check(targetPath, PasswordHash.FromPassword(form)) is { } second ? LeakDatabase.Either(result.Value, second) : null;
    }

    /// <summary>Fraction of the buckets already usable, or null when there is no partial download.</summary>
    public static double? CoveredFraction(string targetPath) =>
        TryReadState(targetPath, out var next, out var total, out _) ? (double)next / total : null;

    /// <summary>Passwords already downloaded, or null when there is no partial download.</summary>
    public static long? DownloadedEntries(string targetPath)
    {
        var statePath = DatabaseBuilder.StatePathFor(targetPath);
        if (!TryReadState(targetPath, out var next, out _, out _)) return null;
        try
        {
            var bytes = File.ReadAllBytes(statePath);
            long sum = 0;
            for (var i = 0; i < next; i++) sum += BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(DatabaseBuilder.StateHeaderSize + 4 + i * 8));
            return sum;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static bool TryReadState(string targetPath, out int next, out int total, out int[] lengths)
    {
        next = 0;
        total = 0;
        lengths = [];
        var statePath = DatabaseBuilder.StatePathFor(targetPath);
        if (!File.Exists(statePath) || !File.Exists(DatabaseBuilder.PartialPathFor(targetPath))) return false;
        byte[] bytes;
        try { bytes = File.ReadAllBytes(statePath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
        const int h = DatabaseBuilder.StateHeaderSize;
        if (bytes.Length < h || BinaryPrimitives.ReadUInt32LittleEndian(bytes) != DatabaseBuilder.StateMagic) return false;
        next = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(4));
        total = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(8));
        if (total < 1 || bytes.Length != h + (long)total * 8 || next < 0 || next > total) return false;
        lengths = new int[next];
        for (var i = 0; i < next; i++) lengths[i] = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(h + i * 8));
        return true;
    }
}

// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;
using Microsoft.Win32.SafeHandles;

namespace Passwordlisted.Core;

public enum LookupResult
{
    /// <summary>The password is in the leaked password lists.</summary>
    Found,
    /// <summary>The password is not in the lists.</summary>
    NotFound,
    /// <summary>This database does not cover that part of the hash space (development builds only).</summary>
    NotCovered,
    /// <summary>The database is still downloading and the part that holds this password has not arrived yet.</summary>
    NotYetDownloaded,
}

/// <summary>
/// Read-only access to a .pwld file. Never touches the network.
/// Thread safe: every lookup uses positional reads on the same handle.
/// </summary>
public sealed class LeakDatabase : IDisposable
{
    private readonly SafeFileHandle _handle;

    public string Path { get; }
    public DatabaseFormat.Header Header { get; }
    public long FileLength { get; }

    private LeakDatabase(string path, SafeFileHandle handle, DatabaseFormat.Header header, long length)
    {
        Path = path;
        _handle = handle;
        Header = header;
        FileLength = length;
    }

    public static LeakDatabase Open(string path)
    {
        var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        try
        {
            var length = RandomAccess.GetLength(handle);
            Span<byte> buffer = stackalloc byte[DatabaseFormat.HeaderSize];
            if (length < DatabaseFormat.HeaderSize || RandomAccess.Read(handle, buffer, 0) != DatabaseFormat.HeaderSize)
                throw new InvalidDataException("File too short");
            var header = DatabaseFormat.ReadHeader(buffer);
            if (!header.Complete) throw new InvalidDataException("Database is incomplete");
            if (length != header.IndexOffset + DatabaseFormat.IndexSize)
                throw new InvalidDataException("Database size does not match its header");
            return new LeakDatabase(path, handle, header, length);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>Checks that the file is a complete, readable database without keeping it open.</summary>
    public static bool TryValidate(string path, out string? error)
    {
        try
        {
            using var db = Open(path);
            db.VerifyIndex();
            error = null;
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            error = ex.Message;
            return false;
        }
    }

    /// <summary>
    /// Checks a password. One with non-ASCII characters is looked up twice: under its NTLM hash and
    /// under the hash of <see cref="PasswordHash.Utf8ReadAsWindows1252"/>, the form under which many
    /// of them are found in the Pwned Passwords NTLM list.
    /// </summary>
    public LookupResult Check(string password)
    {
        var result = Check(PasswordHash.FromPassword(password));
        if (result == LookupResult.Found || PasswordHash.Utf8ReadAsWindows1252(password) is not { } form) return result;
        return Either(result, Check(PasswordHash.FromPassword(form)));
    }

    /// <summary>
    /// The answer for a password looked up under two hashes: found if either is found, not found
    /// only if both are known to be absent, otherwise the reason one of them could not be answered.
    /// </summary>
    internal static LookupResult Either(LookupResult first, LookupResult second) =>
        first == LookupResult.Found || second == LookupResult.Found ? LookupResult.Found
        : first != LookupResult.NotFound ? first
        : second;

    public LookupResult Check(PasswordHash hash)
    {
        if (hash.Prefix >= Header.CoveredBuckets) return LookupResult.NotCovered;
        var blob = ReadBlob(hash.Prefix);
        return RiceCoding.Contains(blob, hash.Fingerprint) ? LookupResult.Found : LookupResult.NotFound;
    }

    /// <summary>All fingerprints stored for one bucket, sorted.</summary>
    public uint[] ReadBucket(int prefix) => RiceCoding.Decode(ReadBlob(prefix));

    private byte[] ReadBlob(int prefix)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(prefix);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(prefix, PasswordHash.BucketCount);

        Span<byte> idx = stackalloc byte[16];
        ReadExactly(idx, Header.IndexOffset + prefix * 8L);
        var start = BinaryPrimitives.ReadInt64LittleEndian(idx);
        var end = BinaryPrimitives.ReadInt64LittleEndian(idx[8..]);
        if (start < DatabaseFormat.HeaderSize || end < start || end > Header.IndexOffset || end - start > 1 << 24)
            throw new InvalidDataException("Corrupted index");
        var blob = new byte[end - start];
        ReadExactly(blob, start);
        return blob;
    }

    internal void VerifyIndex()
    {
        Span<byte> buf = stackalloc byte[8];
        ReadExactly(buf, Header.IndexOffset);
        if (BinaryPrimitives.ReadInt64LittleEndian(buf) != DatabaseFormat.HeaderSize) throw new InvalidDataException("Corrupted index");
        ReadExactly(buf, Header.IndexOffset + PasswordHash.BucketCount * 8L);
        if (BinaryPrimitives.ReadInt64LittleEndian(buf) != Header.IndexOffset) throw new InvalidDataException("Corrupted index");
        // Spot-check a few buckets decode cleanly.
        foreach (var p in new[] { 0, Header.CoveredBuckets / 2, Header.CoveredBuckets - 1 })
            _ = ReadBucket(p);
    }

    private void ReadExactly(Span<byte> buffer, long offset)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = RandomAccess.Read(_handle, buffer[read..], offset + read);
            if (n == 0) throw new InvalidDataException("Unexpected end of file");
            read += n;
        }
    }

    public void Dispose() => _handle.Dispose();
}

// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;

namespace Passwordlisted.Core;

/// <summary>
/// Layout of a .pwld file (all integers little endian):
///
///   [0..64)              header
///   [64..IndexOffset)    one Rice-coded blob per bucket (see <see cref="RiceCoding"/>)
///   [IndexOffset..)      (BucketCount + 1) int64: file offset where each bucket's blob starts
///
/// A lookup reads two index entries and decodes one blob (about 2 000 fingerprints, 5-6 KB).
/// The fingerprints are the 32 bits after the 20-bit bucket prefix: the chance that a password
/// not in the lists is reported as leaked is about bucketSize / 2^32, roughly 1 in 2 million.
/// </summary>
public static class DatabaseFormat
{
    public const int HeaderSize = 64;
    public const uint Magic = 0x444C5750; // "PWLD"
    /// <summary>3: NTLM hashes (0.4 and later). 2: SHA-1 hashes (0.3 and earlier), no longer readable.</summary>
    public const uint Version = 3;
    public const uint Sha1Version = 2;
    public const string OutdatedMessage =
        "This database was made by Passwordlisted 0.3 or earlier, with a different hash: download it again.";
    public const long IndexSize = (PasswordHash.BucketCount + 1L) * 8;

    public sealed record Header(
        DateTime CreatedUtc,
        long EntryCount,
        long IndexOffset,
        int CoveredBuckets,
        int MinOccurrences,
        bool Complete)
    {
        public bool IsFullCoverage => CoveredBuckets == PasswordHash.BucketCount;
    }

    public static void WriteHeader(Span<byte> buffer, Header header)
    {
        buffer[..HeaderSize].Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(buffer[0..], Magic);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer[4..], Version);
        BinaryPrimitives.WriteInt64LittleEndian(buffer[8..], header.CreatedUtc.Ticks);
        BinaryPrimitives.WriteInt64LittleEndian(buffer[16..], header.EntryCount);
        BinaryPrimitives.WriteInt64LittleEndian(buffer[24..], header.IndexOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer[32..], PasswordHash.PrefixBits);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer[36..], 32);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer[40..], header.Complete ? 1u : 0u);
        BinaryPrimitives.WriteInt32LittleEndian(buffer[44..], header.CoveredBuckets);
        BinaryPrimitives.WriteInt32LittleEndian(buffer[48..], header.MinOccurrences);
    }

    /// <summary>True when the file is a database made by 0.3 or earlier (SHA-1), which must be downloaded again.</summary>
    public static bool IsSha1Database(string path)
    {
        try
        {
            using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Span<byte> head = stackalloc byte[8];
            return f.Read(head) == 8 && BinaryPrimitives.ReadUInt32LittleEndian(head) == Magic &&
                   BinaryPrimitives.ReadUInt32LittleEndian(head[4..]) == Sha1Version;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    public static Header ReadHeader(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < HeaderSize) throw new InvalidDataException("File too short");
        if (BinaryPrimitives.ReadUInt32LittleEndian(buffer) != Magic)
            throw new InvalidDataException("Not a Passwordlisted database");
        var version = BinaryPrimitives.ReadUInt32LittleEndian(buffer[4..]);
        if (version == Sha1Version)
            throw new InvalidDataException(OutdatedMessage);
        if (version != Version)
            throw new InvalidDataException("Unsupported database version");
        if (BinaryPrimitives.ReadUInt32LittleEndian(buffer[32..]) != PasswordHash.PrefixBits ||
            BinaryPrimitives.ReadUInt32LittleEndian(buffer[36..]) != 32)
            throw new InvalidDataException("Unsupported database layout");

        var created = new DateTime(BinaryPrimitives.ReadInt64LittleEndian(buffer[8..]), DateTimeKind.Utc);
        var entries = BinaryPrimitives.ReadInt64LittleEndian(buffer[16..]);
        var indexOffset = BinaryPrimitives.ReadInt64LittleEndian(buffer[24..]);
        var complete = BinaryPrimitives.ReadUInt32LittleEndian(buffer[40..]) == 1;
        var covered = BinaryPrimitives.ReadInt32LittleEndian(buffer[44..]);
        var minOccurrences = BinaryPrimitives.ReadInt32LittleEndian(buffer[48..]);
        if (entries < 0 || indexOffset < HeaderSize || covered < 1 || covered > PasswordHash.BucketCount || minOccurrences < 1)
            throw new InvalidDataException("Corrupted header");
        return new Header(created, entries, indexOffset, covered, minOccurrences, complete);
    }
}


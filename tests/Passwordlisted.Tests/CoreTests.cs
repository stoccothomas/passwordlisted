using System.Security.Cryptography;
using System.Text;
using Passwordlisted.Core;

namespace Passwordlisted.Tests;

/// <summary>
/// Fake range source: a handful of known leaked passwords plus deterministic random filler,
/// so tests never touch the network.
/// </summary>
internal sealed class FakeRangeSource : IRangeSource
{
    private readonly Dictionary<int, List<uint>> _extra = new();
    private readonly int _buckets;
    private readonly int _filler;
    public int Calls;
    public int FailAfterCalls = int.MaxValue;

    public FakeRangeSource(int buckets, IEnumerable<string> leaked, int fillerPerBucket = 50)
    {
        _buckets = buckets;
        _filler = fillerPerBucket;
        foreach (var pw in leaked)
        {
            var h = PasswordHash.FromPassword(pw);
            if (h.Prefix < buckets) AddToBucket(h.Prefix, h.Fingerprint);
        }
    }

    public Task<(uint[] Fingerprints, long Bytes)> GetBucketAsync(int prefix, int minOccurrences, CancellationToken ct)
    {
        if (Interlocked.Increment(ref Calls) > FailAfterCalls) throw new OperationCanceledException(ct);
        var set = new SortedSet<uint>();
        if (prefix < _buckets)
        {
            var rng = new Random(prefix);
            for (var i = 0; i < _filler; i++) set.Add((uint)rng.NextInt64(0, uint.MaxValue));
            lock (_extra)
            {
                if (_extra.TryGetValue(prefix, out var more)) set.UnionWith(more);
            }
        }
        var arr = set.ToArray();
        return Task.FromResult((arr, (long)arr.Length * 40));
    }

    public void AddToBucket(int prefix, uint fp)
    {
        lock (_extra)
        {
            if (!_extra.TryGetValue(prefix, out var list)) _extra[prefix] = list = new List<uint>();
            list.Add(fp);
        }
    }
}

public class PasswordHashTests
{
    [Theory]
    // RFC 1320, appendix A.5
    [InlineData("", "31D6CFE0D16AE931B73C59D7E0C089C0")]
    [InlineData("a", "BDE52CB31DE33E46245E05FBDBD6FB24")]
    [InlineData("abc", "A448017AAF21D8525FC10AE87AA6729D")]
    [InlineData("message digest", "D9130A8164549FE818874806E1C7014B")]
    [InlineData("abcdefghijklmnopqrstuvwxyz", "D79E1C308AA5BBCDEEA8ED63DF412DA9")]
    [InlineData("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043F8582F241DB351CE627E153E7F0E4")]
    [InlineData("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "E33B4DDC9C38F2199C3E7B164FCC0536")]
    public void Md4_matches_rfc_test_vectors(string input, string expected)
    {
        var hash = new byte[16];
        Md4.HashData(Encoding.ASCII.GetBytes(input), hash);
        Assert.Equal(expected, Convert.ToHexString(hash));
    }

    [Fact]
    public void Md4_handles_every_padding_length()
    {
        // Lengths around the 56- and 64-byte block boundaries must not throw and must all differ.
        var seen = new HashSet<string>();
        var hash = new byte[16];
        for (var n = 0; n <= 200; n++)
        {
            Md4.HashData(new byte[n], hash);
            Assert.True(seen.Add(Convert.ToHexString(hash)));
        }
    }

    [Fact]
    public void Splits_ntlm_into_prefix_and_fingerprint()
    {
        // NTLM("password") = 8846F7EAEE8FB117AD06BDD830B7586C
        var h = PasswordHash.FromPassword("password");
        Assert.Equal("8846F", h.PrefixHex);
        Assert.Equal(0x7EAEE8FBu, h.Fingerprint);
    }

    [Theory]
    // Hashes listed by the Pwned Passwords NTLM range API (checked on 29 November 2026).
    [InlineData("password", "8846F7EAEE8FB117AD06BDD830B7586C")]
    [InlineData("Gonçalves", "CEF198099D37F92B1ECC8F762D1653A7")]
    [InlineData("Пароль123", "D94170C841C202D8A662C7855DA40BEA")]
    [InlineData("contraseña", "305A42A96D4DF77C1F0434F63A28239A")]
    public void Ntlm_matches_have_i_been_pwned(string password, string expected)
    {
        var hash = new byte[16];
        PasswordHash.Ntlm(password, hash);
        Assert.Equal(expected, Convert.ToHexString(hash));
    }

    [Fact]
    public void Fingerprint_from_range_suffix_matches_hash()
    {
        var bytes = new byte[16];
        PasswordHash.Ntlm("Rovigo2024!", bytes);
        var full = Convert.ToHexString(bytes);
        var h = PasswordHash.FromPassword("Rovigo2024!");
        Assert.Equal(full[..5], h.PrefixHex);
        Assert.Equal(h.Fingerprint, PasswordHash.FingerprintFromSuffix(full[5..]));
    }

    [Fact]
    public void Range_parser_sorts_dedupes_and_skips_padding()
    {
        var body = "FFFFFFFF000000000000000000000000000:3\r\n" +
                   "1E4C9B93F3F0682250B6CF8331B7EE68FD8:52373976\r\n" +
                   "1E4C9B93000000000000000000000000000:2\r\n" +
                   "00000000000000000000000000000000001:0\r\n";
        var fps = RangeParser.Parse(body);
        Assert.Equal(new uint[] { 0x1E4C9B93, 0xFFFFFFFF }, fps);
        Assert.Equal(new uint[] { 0x1E4C9B93 }, RangeParser.Parse(body, minOccurrences: 1000));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2000)]
    [InlineData(5000)]
    public void Rice_coding_round_trips(int n)
    {
        var rng = new Random(n);
        var values = Enumerable.Range(0, n).Select(_ => (uint)rng.NextInt64(0, uint.MaxValue + 1L)).Distinct().Order().ToArray();
        var blob = RiceCoding.Encode(values);
        Assert.Equal(values, RiceCoding.Decode(blob));
        foreach (var v in values.Take(50)) Assert.True(RiceCoding.Contains(blob, v));
        Assert.False(RiceCoding.Contains(blob, values.Length > 0 ? values[0] + 1 == (values.Length > 1 ? values[1] : 0) ? 0 : values[0] + 1 : 5));
        if (n >= 2000) Assert.True(blob.Length * 8.0 / values.Length < 24, $"{blob.Length * 8.0 / values.Length:F1} bits per value");
    }

    [Fact]
    public void Rice_coding_handles_extremes()
    {
        uint[] values = [0, 1, 2, uint.MaxValue - 1, uint.MaxValue];
        Assert.Equal(values, RiceCoding.Decode(RiceCoding.Encode(values)));
    }
}

public class DatabaseTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "pwl-tests-" + Guid.NewGuid().ToString("N"));
    private string DbPath => Path.Combine(_dir, "test.pwld");

    public DatabaseTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    private static readonly string[] Leaked = ["password", "123456", "qwerty", "Rovigo2024!"];

    private static int CoveringBuckets()
    {
        // Cover every bucket up to the highest prefix among the leaked test passwords.
        return Leaked.Max(p => PasswordHash.FromPassword(p).Prefix) + 1;
    }

    [Fact]
    public async Task Built_database_finds_leaked_and_not_others()
    {
        var buckets = CoveringBuckets();
        var source = new FakeRangeSource(buckets, Leaked, fillerPerBucket: 2);
        await new DatabaseBuilder(source, DbPath, buckets) { BatchSize = 50_000 }.BuildAsync(null, default);

        using var db = LeakDatabase.Open(DbPath);
        foreach (var pw in Leaked) Assert.Equal(LookupResult.Found, db.Check(pw));
        // A password that is not leaked, in a bucket the test database covers.
        var other = Enumerable.Range(0, 1000).Select(i => "correct horse battery staple " + i)
            .First(p => PasswordHash.FromPassword(p).Prefix < buckets);
        Assert.Equal(LookupResult.NotFound, db.Check(other));
        Assert.False(File.Exists(DbPath + ".partial"));
    }

    [Fact]
    public async Task Passwords_outside_coverage_are_reported_as_not_covered()
    {
        var source = new FakeRangeSource(16, [], fillerPerBucket: 5);
        await new DatabaseBuilder(source, DbPath, 16).BuildAsync(null, default);
        using var db = LeakDatabase.Open(DbPath);
        var h = PasswordHash.FromPassword("password"); // prefix 8846F, far beyond 16
        Assert.Equal(LookupResult.NotCovered, db.Check(h));
    }

    [Fact]
    public async Task Interrupted_build_resumes_and_matches_full_build()
    {
        const int buckets = 1000;
        var leaked = Enumerable.Range(0, 3000).Select(i => "pw" + i).ToArray();

        var interrupted = new FakeRangeSource(buckets, leaked) { FailAfterCalls = 450 };
        var builder = new DatabaseBuilder(interrupted, DbPath, buckets) { BatchSize = 100, Parallelism = 4 };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => builder.BuildAsync(null, default));
        Assert.True(DatabaseBuilder.HasPartial(DbPath));

        var resumed = new FakeRangeSource(buckets, leaked);
        await new DatabaseBuilder(resumed, DbPath, buckets) { BatchSize = 100, Parallelism = 4 }.BuildAsync(null, default);
        Assert.True(resumed.Calls <= buckets - 400, $"resume should skip finished batches, made {resumed.Calls} calls");

        var reference = Path.Combine(_dir, "ref.pwld");
        await new DatabaseBuilder(new FakeRangeSource(buckets, leaked), reference, buckets).BuildAsync(null, default);

        var a = File.ReadAllBytes(DbPath);
        var b = File.ReadAllBytes(reference);
        Assert.Equal(a.Length, b.Length);
        Assert.True(a.AsSpan(DatabaseFormat.HeaderSize).SequenceEqual(b.AsSpan(DatabaseFormat.HeaderSize)));
    }

    [Fact]
    public async Task Passwords_can_be_checked_while_the_database_downloads()
    {
        const int buckets = 1000;
        var source = new FakeRangeSource(buckets, [], fillerPerBucket: 30) { FailAfterCalls = 450 };
        var builder = new DatabaseBuilder(source, DbPath, buckets) { BatchSize = 100, Parallelism = 4 };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => builder.BuildAsync(null, default));

        Assert.Equal(400.0 / buckets, PartialDatabase.CoveredFraction(DbPath));
        var reference = new FakeRangeSource(buckets, [], fillerPerBucket: 30);
        foreach (var prefix in new[] { 0, 1, 199, 399 })
        {
            var (fps, _) = await reference.GetBucketAsync(prefix, 1, default);
            foreach (var fp in fps) Assert.Equal(LookupResult.Found, PartialDatabase.Check(DbPath, new PasswordHash(prefix, fp)));
            Assert.Equal(LookupResult.NotFound, PartialDatabase.Check(DbPath, new PasswordHash(prefix, fps[0] + 1 == fps[1] ? fps[0] - 1 : fps[0] + 1)));
        }
        Assert.Equal(LookupResult.NotYetDownloaded, PartialDatabase.Check(DbPath, new PasswordHash(400, 1)));
        Assert.Equal(LookupResult.NotYetDownloaded, PartialDatabase.Check(DbPath, PasswordHash.FromPassword("password")));
        Assert.Null(PartialDatabase.Check(Path.Combine(_dir, "none.pwld"), PasswordHash.FromPassword("password")));
    }

    [Fact]
    public async Task Corrupted_or_partial_files_are_rejected()
    {
        var source = new FakeRangeSource(8, [], fillerPerBucket: 3);
        await new DatabaseBuilder(source, DbPath, 8).BuildAsync(null, default);
        Assert.True(LeakDatabase.TryValidate(DbPath, out _));

        var bytes = File.ReadAllBytes(DbPath);
        File.WriteAllBytes(DbPath, bytes[..^10]);
        Assert.False(LeakDatabase.TryValidate(DbPath, out _));

        File.WriteAllText(DbPath, "not a database");
        Assert.False(LeakDatabase.TryValidate(DbPath, out _));
    }

    [Fact]
    public async Task Sha1_database_and_download_from_0_3_are_recognised_and_not_used()
    {
        var source = new FakeRangeSource(8, [], fillerPerBucket: 3);
        await new DatabaseBuilder(source, DbPath, 8).BuildAsync(null, default);
        Assert.False(DatabaseFormat.IsSha1Database(DbPath));

        // Same file with the 0.3 version number.
        var bytes = File.ReadAllBytes(DbPath);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4), DatabaseFormat.Sha1Version);
        File.WriteAllBytes(DbPath, bytes);
        Assert.True(DatabaseFormat.IsSha1Database(DbPath));
        Assert.Equal(DatabaseFormat.OutdatedMessage, Assert.Throws<InvalidDataException>(() => LeakDatabase.Open(DbPath)).Message);
        Assert.False(LeakDatabase.TryValidate(DbPath, out _));

        // A 0.3 resume state (no magic, 20-byte header) is neither resumed nor read.
        const int buckets = 100;
        var target = Path.Combine(_dir, "old.pwld");
        File.WriteAllBytes(DatabaseBuilder.PartialPathFor(target), new byte[DatabaseFormat.HeaderSize + 1000]);
        var state = new byte[20 + buckets * 8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(state, 50);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(state.AsSpan(4), buckets);
        File.WriteAllBytes(DatabaseBuilder.StatePathFor(target), state);
        Assert.False(DatabaseBuilder.HasPartial(target));
        Assert.Null(PartialDatabase.CoveredFraction(target));
        DatabaseBuilder.DeleteOutdatedPartial(target);
        Assert.False(File.Exists(DatabaseBuilder.PartialPathFor(target)));
        Assert.False(File.Exists(DatabaseBuilder.StatePathFor(target)));
    }

    [Fact]
    public async Task Update_checker_notices_new_passwords()
    {
        var source = new FakeRangeSource(4, [], fillerPerBucket: 10);
        await new DatabaseBuilder(source, DbPath, 4).BuildAsync(null, default);
        using var db = LeakDatabase.Open(DbPath);

        Assert.False(await UpdateChecker.IsUpdateAvailableAsync(db, source, 32, default));
        for (var p = 0; p < 4; p++) source.AddToBucket(p, 7);
        Assert.True(await UpdateChecker.IsUpdateAvailableAsync(db, source, 32, default));
    }
}

public class DiskSpaceTests
{
    [Fact]
    public void Required_space_covers_the_edition_and_shrinks_with_a_partial_download()
    {
        var dir = Path.Combine(Path.GetTempPath(), "pwl-space-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var target = Path.Combine(dir, "db.pwld");
            var full = DatabaseBuilder.RequiredFreeBytes(target, 1);
            var essential = DatabaseBuilder.RequiredFreeBytes(target, 10);
            Assert.InRange(full, 6_500_000_000L, 8_000_000_000L);
            Assert.InRange(essential, 1_900_000_000L, 2_700_000_000L);

            File.WriteAllBytes(DatabaseBuilder.PartialPathFor(target), new byte[1_000_000]);
            Assert.Equal(full - 1_000_000, DatabaseBuilder.RequiredFreeBytes(target, 1));
            Assert.NotNull(DatabaseBuilder.AvailableFreeBytes(target));
        }
        finally { Directory.Delete(dir, true); }
    }
}

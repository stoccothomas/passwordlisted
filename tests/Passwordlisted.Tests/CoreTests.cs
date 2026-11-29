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

    [Theory]
    // UTF-8 bytes read as Windows-1252: C3 BC, C3 A0, E2 82 AC, and C3 81 (0x81 is undefined in the
    // code page and stays the control character U+0081).
    [InlineData("kuddüs198485", "kuddÃ¼s198485")]
    [InlineData("città", "cittÃ\u00A0")]
    [InlineData("100€", "100â‚¬")]
    [InlineData("Ángel", "Ã\u0081ngel")]
    [InlineData("пароль", "Ð¿Ð°Ñ€Ð¾Ð»ÑŒ")]
    public void Utf8_read_as_windows_1252_maps_each_byte_to_a_character(string password, string expected)
    {
        Assert.Equal(expected, PasswordHash.Utf8ReadAsWindows1252(password));
    }

    [Fact]
    public void Utf8_read_as_windows_1252_keeps_every_continuation_byte_distinct()
    {
        // Every UTF-8 lead and continuation byte goes through the table: the result must turn back
        // into the same bytes when each character is mapped to its Windows-1252 byte.
        var back = new Dictionary<char, byte>();
        for (var b = 0x80; b <= 0xFF; b++)
        {
            var form = PasswordHash.Utf8ReadAsWindows1252("a" + (char)b)!; // U+0080..U+00FF: bytes C2/C3 + 80..BF
            Assert.Equal(3, form.Length);
            back[form[2]] = Encoding.UTF8.GetBytes(((char)b).ToString())[1];
        }
        Assert.Equal(64, back.Count); // 64 different continuation bytes, 64 different characters
        Assert.Equal(0x20AC, PasswordHash.Utf8ReadAsWindows1252("\u0080")![1]); // C2 80 -> Â €
    }

    [Fact]
    public void Utf8_read_as_windows_1252_is_null_when_there_is_nothing_to_look_up()
    {
        Assert.Null(PasswordHash.Utf8ReadAsWindows1252("Rovigo2024!"));
        Assert.Null(PasswordHash.Utf8ReadAsWindows1252(""));
        Assert.Null(PasswordHash.Utf8ReadAsWindows1252("abc\uD83D")); // unpaired surrogate: no UTF-8 bytes
    }

    [Fact]
    public void Utf8_read_as_windows_1252_has_the_hash_listed_by_have_i_been_pwned()
    {
        // Checked on 29 November 2026: the NTLM range API lists the second hash and not the first,
        // while the SHA-1 range API lists the SHA-1 of the password as typed.
        var hash = new byte[16];
        PasswordHash.Ntlm("kuddüs198485", hash);
        Assert.Equal("1D1EC1CEBA98E91DF2ED534CDF8F447F", Convert.ToHexString(hash));
        PasswordHash.Ntlm(PasswordHash.Utf8ReadAsWindows1252("kuddüs198485")!, hash);
        Assert.Equal("81B18336E12676FC38DAD6277E2B43BC", Convert.ToHexString(hash));
    }

    [Theory]
    [InlineData("mario.rossi:1105:NO LM-HASH**********************:8846F7EAEE8FB117AD06BDD830B7586C:::", "mario.rossi")]
    [InlineData("mario.rossi:8846f7eaee8fb117ad06bdd830b7586c", "mario.rossi")]
    [InlineData("mario.rossi:$NT$8846F7EAEE8FB117AD06BDD830B7586C", "mario.rossi")]
    [InlineData("  8846F7EAEE8FB117AD06BDD830B7586C\r", "")]
    public void Account_hash_lines_are_read_in_the_dsinternals_formats(string line, string account)
    {
        var parsed = AccountHash.Parse(line);
        Assert.Equal(AccountHashKind.Hash, parsed.Kind);
        Assert.Equal(account, parsed.Account);
        Assert.Equal(PasswordHash.FromPassword("password"), parsed.ToPasswordHash());
        Assert.False(parsed.IsEmptyPassword);
    }

    [Fact]
    public void Account_hash_lines_without_a_usable_hash_are_told_apart()
    {
        Assert.Equal(AccountHashKind.NoHash, AccountHash.Parse("guest:501:NO LM-HASH**********************:NO NT-HASH**********************:::").Kind);
        Assert.Equal(AccountHashKind.NoHash, AccountHash.Parse("guest:").Kind);
        Assert.Equal(AccountHashKind.Invalid, AccountHash.Parse("SamAccountName: guest").Kind);
        Assert.Equal(AccountHashKind.Invalid, AccountHash.Parse("guest:501:8846F7EAEE8FB117AD06BDD830B7586C").Kind);
        Assert.Equal(AccountHashKind.Invalid, AccountHash.Parse("guest:8846F7EAEE8FB117AD06BDD830B7586").Kind);
        Assert.Equal(AccountHashKind.Invalid, AccountHash.Parse("guest:8846F7EAEE8FB117AD06BDD830B7586Z").Kind);
        Assert.True(AccountHash.Parse("admin:500:NO LM-HASH**********************:31D6CFE0D16AE931B73C59D7E0C089C0:::").IsEmptyPassword);
        var empty = new byte[16];
        PasswordHash.Ntlm("", empty);
        Assert.Equal(PasswordHash.FromHash(empty), AccountHash.Parse("31D6CFE0D16AE931B73C59D7E0C089C0").ToPasswordHash());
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
    public async Task Password_listed_only_in_its_windows_1252_form_is_found()
    {
        const string typed = "kuddüs198485";
        var listed = PasswordHash.Utf8ReadAsWindows1252(typed)!;
        var right = PasswordHash.FromPassword(typed);       // prefix 1D1EC
        var wrong = PasswordHash.FromPassword(listed);      // prefix 81B18
        Assert.True(right.Prefix < wrong.Prefix);

        var buckets = wrong.Prefix + 1;
        await new DatabaseBuilder(new FakeRangeSource(buckets, [listed], fillerPerBucket: 2), DbPath, buckets) { BatchSize = 50_000 }.BuildAsync(null, default);
        using (var db = LeakDatabase.Open(DbPath))
        {
            Assert.Equal(LookupResult.NotFound, db.Check(right)); // a hash is looked up as it is
            Assert.Equal(LookupResult.Found, db.Check(typed));
            Assert.Equal(LookupResult.Found, db.Check(listed));
            // Not listed in either form, both buckets covered by the test database.
            var other = Enumerable.Range(0, 1000).Select(i => "kuddüs" + i).First(p =>
                PasswordHash.FromPassword(p).Prefix < buckets && PasswordHash.FromPassword(PasswordHash.Utf8ReadAsWindows1252(p)!).Prefix < buckets);
            Assert.Equal(LookupResult.NotFound, db.Check(other));
        }

        // A test database that stops before the second bucket cannot say "not found".
        var shorter = Path.Combine(_dir, "short.pwld");
        await new DatabaseBuilder(new FakeRangeSource(right.Prefix + 1, [], fillerPerBucket: 2), shorter, right.Prefix + 1) { BatchSize = 50_000 }.BuildAsync(null, default);
        using var partial = LeakDatabase.Open(shorter);
        Assert.Equal(LookupResult.NotFound, partial.Check(right));
        Assert.Equal(LookupResult.NotCovered, partial.Check(typed));
    }

    [Fact]
    public async Task Account_audit_checks_hashes_and_groups_equal_ones()
    {
        var buckets = CoveringBuckets();
        await new DatabaseBuilder(new FakeRangeSource(buckets, Leaked, fillerPerBucket: 2), DbPath, buckets) { BatchSize = 50_000 }.BuildAsync(null, default);
        using var db = LeakDatabase.Open(DbPath);

        static string Nt(string password)
        {
            var hash = new byte[16];
            PasswordHash.Ntlm(password, hash);
            return Convert.ToHexString(hash);
        }
        var safe = Enumerable.Range(0, 1000).Select(i => "correct horse battery staple " + i)
            .First(p => PasswordHash.FromPassword(p).Prefix < buckets);
        var beyond = Enumerable.Range(0, 1000).Select(i => "beyond " + i)
            .First(p => PasswordHash.FromPassword(p).Prefix >= buckets);
        string[] lines =
        [
            "",
            $"Administrator:500:NO LM-HASH**********************:{Nt("password")}:::",
            "Guest:501:NO LM-HASH**********************:NO NT-HASH**********************:::",
            $"mario.rossi:1105:NO LM-HASH**********************:{Nt(safe)}:::",
            $"anna.bianchi:{Nt("password").ToLowerInvariant()}",
            $"luca.verdi:$NT${Nt(safe)}",
            $"svc.backup:1108:NO LM-HASH**********************:{Nt("")}:::",
            $"svc.print:1109:NO LM-HASH**********************:{Nt("")}:::",
            "SamAccountName: something else",
            Nt("qwerty"),
            $"far.away:{Nt(beyond)}",
            "   ",
        ];
        var entries = AccountAudit.Run(db, lines);

        Assert.Equal(
        [
            new AccountAuditEntry(2, "Administrator", AccountResult.Leaked, 1),
            new AccountAuditEntry(3, "Guest", AccountResult.NoHash, null),
            new AccountAuditEntry(4, "mario.rossi", AccountResult.NotFound, 2),
            new AccountAuditEntry(5, "anna.bianchi", AccountResult.Leaked, 1),
            new AccountAuditEntry(6, "luca.verdi", AccountResult.NotFound, 2),
            new AccountAuditEntry(7, "svc.backup", AccountResult.EmptyPassword, 3),
            new AccountAuditEntry(8, "svc.print", AccountResult.EmptyPassword, 3),
            new AccountAuditEntry(9, "SamAccountName", AccountResult.Invalid, null),
            new AccountAuditEntry(10, "", AccountResult.Leaked, null),
            new AccountAuditEntry(11, "far.away", AccountResult.NotCovered, null),
        ], entries);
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
        Assert.Null(PartialDatabase.Check(Path.Combine(_dir, "none.pwld"), "città"));
    }

    [Fact]
    public async Task Double_lookup_works_while_the_database_downloads()
    {
        // 400 of 1000 buckets downloaded. Three passwords with an accented letter, chosen by their hashes.
        const int buckets = 1000, downloaded = 400;
        static int Right(string p) => PasswordHash.FromPassword(p).Prefix;
        static int Wrong(string p) => PasswordHash.FromPassword(PasswordHash.Utf8ReadAsWindows1252(p)!).Prefix;
        var candidates = Enumerable.Range(0, 2_000_000).Select(i => "città" + i);
        var listedLate = candidates.First(p => Wrong(p) < downloaded && Right(p) >= downloaded);   // found before its own bucket arrives
        var waiting = candidates.First(p => Wrong(p) < downloaded && Right(p) >= downloaded && p != listedLate);
        var halfKnown = candidates.First(p => Right(p) < downloaded && Wrong(p) >= downloaded);

        var source = new FakeRangeSource(buckets, [PasswordHash.Utf8ReadAsWindows1252(listedLate)!], fillerPerBucket: 30) { FailAfterCalls = 450 };
        var builder = new DatabaseBuilder(source, DbPath, buckets) { BatchSize = 100, Parallelism = 4 };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => builder.BuildAsync(null, default));
        Assert.Equal((double)downloaded / buckets, PartialDatabase.CoveredFraction(DbPath));

        Assert.Equal(LookupResult.Found, PartialDatabase.Check(DbPath, listedLate));
        Assert.Equal(LookupResult.NotYetDownloaded, PartialDatabase.Check(DbPath, waiting));
        Assert.Equal(LookupResult.NotFound, PartialDatabase.Check(DbPath, PasswordHash.FromPassword(halfKnown)));
        Assert.Equal(LookupResult.NotYetDownloaded, PartialDatabase.Check(DbPath, halfKnown));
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

    [Fact]
    public async Task Combination_search_finds_the_same_as_checking_one_by_one()
    {
        // Covers the bucket of the Windows-1252 form of kuddüs198485 (81B18), so non-ASCII is tested too.
        const string typed = "kuddüs198485";
        var listedForm = PasswordHash.Utf8ReadAsWindows1252(typed)!;
        var buckets = PasswordHash.FromPassword(listedForm).Prefix + 1;
        var query = CandidatePattern.Parse(@"\d?kuddüs1984\d{0,2}");
        var candidates = Enumerable.Range(0, (int)query.Count).Select(i => query.Candidate(i)).ToList();
        var covered = candidates.Where(c => PasswordHash.FromPassword(c).Prefix < buckets).ToList();
        var listed = covered.Where((_, i) => i % 3 == 0).Append(listedForm).ToList();
        await new DatabaseBuilder(new FakeRangeSource(buckets, listed, fillerPerBucket: 2), DbPath, buckets) { BatchSize = 50_000 }.BuildAsync(null, default);

        using var db = LeakDatabase.Open(DbPath);
        var result = CombinationSearch.Run(db, query);
        var oneByOne = candidates.Where(c => db.Check(c) == LookupResult.Found).ToList();
        Assert.Equal(oneByOne, result.Found);
        Assert.Contains(typed, result.Found);
        Assert.Equal(candidates.Count, result.Tried);
        Assert.Equal(candidates.Count(c => db.Check(c) == LookupResult.NotCovered), result.NotCovered);
        Assert.True(result.NotCovered > 0);
        Assert.True(result.ExpectedFalseMatches < 0.01);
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

public class PasswordStrengthTests
{
    [Theory]
    [InlineData("lakers1", false, true, true, false)]
    [InlineData("QZVMFAXW", true, false, false, false)]
    [InlineData("Qzvm7faxwkTr", true, true, true, false)]
    [InlineData("Qz7!vmfaxwkTrplo", true, true, true, true)]
    [InlineData("città di rovigo 2024", false, true, true, true)] // spaces count as symbols
    [InlineData("ÀÉÎ", true, false, false, false)]                 // uppercase letters of any alphabet
    [InlineData("пароль-Пароль", true, true, false, true)]
    [InlineData("密码密码", false, true, false, false)]              // a script without case counts as lowercase
    public void Password_strength_tells_which_kinds_of_characters_are_there(string password, bool upper, bool lower, bool digit, bool symbol)
    {
        var s = PasswordStrength.Of(password);
        Assert.Equal((upper, lower, digit, symbol), (s.HasUppercase, s.HasLowercase, s.HasDigit, s.HasSymbol));
    }

    [Fact]
    public void Password_strength_counts_characters_as_the_user_sees_them()
    {
        // 15 emoji are 30 UTF-16 units but 15 characters: long enough, and no shorter string is.
        Assert.True(PasswordStrength.Of(string.Concat(Enumerable.Repeat("\U0001F600", 15))).IsLongEnough);
        Assert.False(PasswordStrength.Of(string.Concat(Enumerable.Repeat("\U0001F600", 14))).IsLongEnough);
    }

    [Fact]
    public void Old_rules_ask_for_every_kind_of_character_and_8_characters()
    {
        Assert.Equal(MissingTrait.Uppercase | MissingTrait.Lowercase | MissingTrait.Digit | MissingTrait.Symbol | MissingTrait.Length,
            PasswordStrength.Of("").MissingForOldRules);
        Assert.True(PasswordStrength.Of("Qz7!vmfa").MeetsOldRules);
        Assert.Equal(MissingTrait.Length, PasswordStrength.Of("Qz7!vmf").MissingForOldRules);
        Assert.Equal(MissingTrait.Uppercase | MissingTrait.Digit, PasswordStrength.Of("cavallo batteria graffetta").MissingForOldRules);
    }

    [Theory]
    [InlineData("Qz7!vmfaxwkTrplo", PatternKind.None)]
    [InlineData("liberty-Mondo-Rovigo", PatternKind.None)]          // "erty" inside a word is not a keyboard run
    [InlineData("first student", PatternKind.None)]                   // "rst", "stu": three letters are not a sequence
    [InlineData("abcd1234", PatternKind.Sequence)]
    [InlineData("zyxw", PatternKind.Sequence)]
    [InlineData("Qwerty!x", PatternKind.Keyboard)]
    [InlineData("1qaz2wsx", PatternKind.Keyboard)]
    [InlineData("asdfgh", PatternKind.Keyboard)]
    [InlineData("aaaQ", PatternKind.Repeat)]
    [InlineData("xyxyxy", PatternKind.Repeat)]
    [InlineData("coherer-tininck", PatternKind.None)]                // a pair twice is ordinary
    [InlineData("kxaAaqzv", PatternKind.None)]                        // case matters for repeats
    [InlineData("ciao123ciao", PatternKind.Sequence)]
    [InlineData("Mario2024", PatternKind.Date)]
    [InlineData("anna15081990", PatternKind.Date)]
    [InlineData("anna15/08/90", PatternKind.Date)]
    [InlineData("Password2024!!!!", PatternKind.Date | PatternKind.Repeat)]
    public void Patterns_are_found(string password, PatternKind expected)
    {
        Assert.Equal(expected, PasswordPatterns.Find(password).Kinds);
    }

    [Fact]
    public void Characters_in_a_pattern_do_not_count_as_length()
    {
        Assert.Equal(16, PasswordPatterns.Find("Qz7!vmfaxwkTrplo").RemainingLength);
        Assert.Equal(8, PasswordPatterns.Find("Password2024!!!!").RemainingLength);   // 2024 and !!!! are predictable
        Assert.Equal(0, PasswordPatterns.Find("qwerty123456").RemainingLength);
        // An emoji is one character: three repeated emoji take three characters off, not six.
        Assert.Equal(15, PasswordPatterns.Find("😀😀😀" + "Qz7!vmfaxwkTrpl").RemainingLength);
        // Past the analysed part, characters only count as length.
        Assert.Equal(1000, PasswordPatterns.Find(new string('k', 300) + new string('x', 700)).RemainingLength + 256);
    }

    [Theory]
    [InlineData("Password2024!!!!", "Password")]
    [InlineData("P@ssw0rd", "Password")]
    [InlineData("P@ssw0rd1", "password")]
    [InlineData("@dmin2024", "admin")]
    [InlineData("!!Juventus!!", "juventus")]
    [InlineData("ROV1GO", "ROVIGO")]
    [InlineData("V@n3$$@7", "Vanessa")]
    [InlineData("Ch33$37", "Cheese")]
    [InlineData("$0fi@", "sofia")]
    public void Base_variants_undo_the_usual_changes(string password, string expected)
    {
        Assert.Contains(expected, PasswordPatterns.BaseVariants(password));
        Assert.DoesNotContain(password, PasswordPatterns.BaseVariants(password));
    }

    [Fact]
    public void Base_variants_try_the_most_likely_form_first()
    {
        var v = PasswordPatterns.BaseVariants("V@n3$$@7").ToList();
        Assert.True(v.IndexOf("Vanessa") < v.IndexOf("Vanessat"));   // the final 7 was added, not a t
        Assert.Equal("Password", PasswordPatterns.BaseVariants("Password2024!!!!")[0]);
    }

    [Fact]
    public void Base_variants_skip_short_pieces()
    {
        Assert.DoesNotContain("ab", PasswordPatterns.BaseVariants("ab12"));   // a 2-letter word is not looked up
        Assert.All(PasswordPatterns.BaseVariants("Abc!123"), v => Assert.True(v.Length >= 4));
    }
}

public class CandidatePatternTests
{
    private static List<string> All(string pattern)
    {
        var p = CandidatePattern.Parse(pattern);
        return Enumerable.Range(0, (int)p.Count).Select(i => p.Candidate(i)).ToList();
    }

    [Fact]
    public void Candidates_are_numbered_fewer_repetitions_first()
    {
        Assert.Equal(["x", "xa", "xb", "xaa", "xab", "xba", "xbb"], All("x[ab]{0,2}"));
        var both = CandidatePattern.Parse("[ab]?x[ab]{0,2}");
        Assert.Equal(21, both.Count);
        Assert.Equal("ax", both.Candidate(7));
        Assert.Equal("bxbb", both.Candidate(20));
        Assert.Equal(21, All("[ab]?x[ab]{0,2}").Distinct().Count());
    }

    [Theory]
    [InlineData(@"juventus\d{0,5}", 111_111)]
    [InlineData(@"[jJ]uventus(19|20)\d\d[!$]?", 2 * 2 * 100 * 3)]
    [InlineData(@"^juve(?:ntus)?$", 2)]
    [InlineData(@"a.b", 95)]
    [InlineData(@"[^0-9]", 85)]
    [InlineData(@"\W", 95 - 63)]
    [InlineData(@"\.\*\{\}", 1)]
    [InlineData(@"x{3}", 1)]
    [InlineData(@"a{1,3}b{2}", 3)]
    [InlineData(@"città[àé]", 2)]
    [InlineData("😀{2}", 1)]
    [InlineData(@"a{b", 1)]                       // a '{' that is no quantifier is a literal
    [InlineData(@"juventus\d*", 111_111)]        // * is {0,5}
    [InlineData(@"x\d+", 111_110)]               // + is {1,5}
    [InlineData(@"x\d{4,}", 110_000)]            // {m,} is {m,5}
    [InlineData(@"x\d{7,}", 10_000_000)]         // ... or {m} when m is larger than 5
    public void Count_is_the_number_of_passwords(string pattern, long count)
    {
        Assert.Equal(count, CandidatePattern.Parse(pattern).Count);
        if (count < 100_000) Assert.Equal(count, All(pattern).Count);
    }

    [Fact]
    public void Candidates_are_the_expected_strings()
    {
        Assert.Equal(["juventus2024", "Juventus1990!"], All(@"[jJ]uventus(19|20)\d\d!?").Where(c => c is "Juventus1990!" or "juventus2024"));
        Assert.Equal(["juve", "juventus"], All("^juve(?:ntus)?$"));
        Assert.Equal(["😀😀"], All("😀{2}"));
        Assert.Equal(["a{b"], All("a{b"));
        Assert.Equal([".*{}"], All(@"\.\*\{\}"));
        Assert.Equal(["a b"], All(@"a\sb"));
    }

    [Theory]
    [InlineData("a{5,2}", "smaller than the minimum")]
    [InlineData("a{100}", "at most 64")]
    [InlineData("(ab", "missing ')'")]
    [InlineData("ab)", "without a matching '('")]
    [InlineData("[ab", "missing ']'")]
    [InlineData("[z-a]", "goes backwards")]
    [InlineData("?a", "must follow something")]
    [InlineData("(?=a)", "only plain groups")]
    [InlineData("\\b", "not supported")]
    [InlineData("a\\", "at the end")]
    public void Patterns_without_a_finite_list_are_refused(string pattern, string message)
    {
        var ex = Assert.Throws<PatternException>(() => CandidatePattern.Parse(pattern));
        Assert.Contains(message, ex.Message);
    }

    [Fact]
    public void Huge_patterns_are_counted_without_overflow()
    {
        Assert.Equal(long.MaxValue, CandidatePattern.Parse(".{64}").Count);
        Assert.True(CandidatePattern.Parse(".{5}x.{5}").Count > CombinationSearch.MaxCombinations);
    }
}

public class PasswordGeneratorTests
{
    [Theory]
    [InlineData(CharacterKinds.All)]
    [InlineData(CharacterKinds.Uppercase | CharacterKinds.Lowercase | CharacterKinds.Digits)]
    [InlineData(CharacterKinds.Lowercase)]
    [InlineData(CharacterKinds.Digits | CharacterKinds.Symbols)]
    public void Characters_have_the_length_and_every_kind_asked_for(CharacterKinds kinds)
    {
        for (var i = 0; i < 2000; i++)
        {
            var p = PasswordGenerator.Characters(16, kinds);
            Assert.Equal(16, p.Length);
            Assert.Equal(kinds.HasFlag(CharacterKinds.Uppercase), p.Any(char.IsAsciiLetterUpper));
            Assert.Equal(kinds.HasFlag(CharacterKinds.Lowercase), p.Any(char.IsAsciiLetterLower));
            Assert.Equal(kinds.HasFlag(CharacterKinds.Digits), p.Any(char.IsAsciiDigit));
            Assert.Equal(kinds.HasFlag(CharacterKinds.Symbols), p.Any(c => PasswordGenerator.Symbols.Contains(c)));
        }
    }

    [Fact]
    public void All_kinds_meet_the_2004_rules()
    {
        for (var i = 0; i < 1000; i++)
            Assert.True(PasswordStrength.Of(PasswordGenerator.Characters(8, CharacterKinds.All)).MeetsOldRules);
    }

    [Fact]
    public void Look_alike_characters_can_be_left_out()
    {
        for (var i = 0; i < 2000; i++)
            Assert.DoesNotContain(PasswordGenerator.Characters(32, CharacterKinds.All, excludeLookAlike: true), c => PasswordGenerator.LookAlike.Contains(c));
    }

    [Fact]
    public void Chosen_symbols_only_and_always_one()
    {
        for (var i = 0; i < 2000; i++)
        {
            var p = PasswordGenerator.Characters(16, CharacterKinds.All, symbols: "!@ab1 !");
            Assert.All(p.Where(c => !char.IsAsciiLetterOrDigit(c)), c => Assert.Contains(c, "!@"));
            Assert.Contains(p, c => c is '!' or '@');
        }
    }

    [Theory]
    [InlineData("!#$", "!#$")]
    [InlineData("a!b!c 1#", "!#")]
    [InlineData("é€!", "!")]
    [InlineData("", "")]
    [InlineData(null, "")]
    public void Typed_symbols_are_cleaned(string? typed, string expected) =>
        Assert.Equal(expected, PasswordGenerator.CleanSymbols(typed));

    [Fact]
    public void No_usable_symbol_means_no_symbols()
    {
        var p = PasswordGenerator.Characters(16, CharacterKinds.All, symbols: "abc");
        Assert.All(p, c => Assert.True(char.IsAsciiLetterOrDigit(c)));
    }

    [Fact]
    public void Hex_is_hexadecimal_digits()
    {
        var p = PasswordGenerator.Hex(40);
        Assert.Equal(40, p.Length);
        Assert.All(p, c => Assert.Contains(c, PasswordGenerator.HexDigits));
    }

    [Fact]
    public void Words_with_separator_capitals_and_digit()
    {
        string[] list = ["alfa", "bravo", "charlie", "delta"];
        var plain = PasswordGenerator.Words(list, 5, "-");
        Assert.Equal(5, plain.Split('-').Length);
        Assert.All(plain.Split('-'), w => Assert.Contains(w, list));

        var both = PasswordGenerator.Words(list, 4, ".", capitalize: true, addDigit: true);
        Assert.True(char.IsAsciiDigit(both[^1]));
        Assert.All(both[..^1].Split('.'), w => Assert.True(char.IsAsciiLetterUpper(w[0])));
        Assert.True(PasswordStrength.Of(both).MeetsOldRules);
    }

    [Fact]
    public void Characters_are_spread_evenly()
    {
        // One kind only, so that no password is drawn again: 26 letters, 208,000 draws, each about
        // 8,000 times (standard deviation about 88). With several kinds, the passwords lacking one are
        // drawn again and the smaller kinds (digits) come out a little more often: that is expected.
        var counts = new Dictionary<char, int>();
        for (var i = 0; i < 13000; i++)
            foreach (var c in PasswordGenerator.Characters(16, CharacterKinds.Lowercase))
                counts[c] = counts.GetValueOrDefault(c) + 1;
        Assert.Equal(26, counts.Count);
        var expected = 208000.0 / 26;
        Assert.All(counts.Values, n => Assert.InRange(n, expected * 0.95, expected * 1.05));
    }

    [Fact]
    public void Bits()
    {
        Assert.Equal(16 * Math.Log2(26 + 26 + 10 + 12), PasswordGenerator.CharactersBits(16, CharacterKinds.All), 6);
        Assert.Equal(6 * Math.Log2(7776), PasswordGenerator.WordsBits(7776, 6), 6);
    }
}

public class WordListTests
{
    private static string ListPath(string code)
    {
        var dir = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(dir, "Passwordlisted.slnx"))) dir = Path.GetDirectoryName(dir)!;
        return Path.Combine(dir, "src", "Passwordlisted.App", "Words", code + ".txt");
    }

    [Theory]
    [InlineData("en", 7000)]
    [InlineData("it", 3000)]
    [InlineData("sr", 3000)]
    public void Lists_are_plain_lowercase_words_without_repeats(string code, int atLeast)
    {
        var words = File.ReadAllLines(ListPath(code)).Where(l => l.Length > 0).ToArray();
        Assert.True(words.Length >= atLeast, $"{code}: {words.Length} words");
        Assert.All(words, w => Assert.Matches("^[a-z]{3,9}$", w));
        Assert.Equal(words.Length, words.Distinct().Count());
    }

    [Theory]
    [InlineData("en")]
    [InlineData("it")]
    [InlineData("sr")]
    public void Six_words_meet_the_2025_length(string code)
    {
        // The shortest possible password of six words with a separator: still 15 characters or more.
        var words = File.ReadAllLines(ListPath(code)).Where(l => l.Length > 0).ToArray();
        Assert.True(6 * words.Min(w => w.Length) + 5 >= PasswordStrength.RecommendedLength);
    }
}

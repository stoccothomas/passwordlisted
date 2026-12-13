// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Passwordlisted.Core;
using Xunit;

namespace Passwordlisted.Tests;

/// <summary>Export, import and move: a copy that does not finish must never look like a database.</summary>
public class DatabaseCopyTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "pwl-copy-" + Guid.NewGuid().ToString("N"));
    private string Source => Path.Combine(_dir, "source.pwld");
    private string Target => Path.Combine(_dir, "out", "passwords.pwld");

    public DatabaseCopyTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    private async Task BuildAsync()
    {
        var source = new FakeRangeSource(64, ["password", "123456"], fillerPerBucket: 400);
        await new DatabaseBuilder(source, Source, 64) { BatchSize = 50_000 }.BuildAsync(null, default);
    }

    private sealed class Collect : IProgress<double>
    {
        public readonly List<double> Values = [];
        public void Report(double value) { lock (Values) Values.Add(value); }
    }

    [Fact]
    public async Task Copy_is_identical_checked_and_reports_progress_to_the_end()
    {
        await BuildAsync();
        var progress = new Collect();
        var check = await DatabaseCopy.CopyAsync(Source, Target, progress);
        Assert.True(check.Ok);
        Assert.Equal(File.ReadAllBytes(Source), File.ReadAllBytes(Target));
        Assert.False(File.Exists(Target + ".copy"));
        Assert.Equal(1.0, progress.Values[^1]);
        Assert.True(progress.Values.Zip(progress.Values.Skip(1)).All(p => p.First <= p.Second));
        using var db = LeakDatabase.Open(Target);
        using var original = LeakDatabase.Open(Source);
        Assert.Equal(original.ReadBucket(0), db.ReadBucket(0));
    }

    [Fact]
    public async Task A_copy_that_stopped_half_way_is_told_apart_as_truncated()
    {
        await BuildAsync();
        var bytes = File.ReadAllBytes(Source);
        var cut = Path.Combine(_dir, "cut.pwld");
        File.WriteAllBytes(cut, bytes[..(bytes.Length / 2)]);
        Assert.Equal(DatabaseProblem.Truncated, DatabaseCopy.Diagnose(cut).Problem);
        File.WriteAllBytes(cut, bytes[..40]);
        Assert.Equal(DatabaseProblem.Truncated, DatabaseCopy.Diagnose(cut).Problem);
    }

    [Fact]
    public async Task A_truncated_source_is_not_copied_and_the_old_target_stays()
    {
        await BuildAsync();
        Directory.CreateDirectory(Path.GetDirectoryName(Target)!);
        File.Copy(Source, Target);
        var bytes = File.ReadAllBytes(Source);
        var cut = Path.Combine(_dir, "cut.pwld");
        File.WriteAllBytes(cut, bytes[..(bytes.Length - 10)]);

        var check = await DatabaseCopy.CopyAsync(cut, Target);
        Assert.Equal(DatabaseProblem.Truncated, check.Problem);
        Assert.Equal(bytes, File.ReadAllBytes(Target));
        Assert.False(File.Exists(Target + ".copy"));
    }

    [Fact]
    public async Task A_cancelled_copy_leaves_nothing_behind()
    {
        await BuildAsync();
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => DatabaseCopy.CopyAsync(Source, Target, null, cts.Token));
        Assert.False(File.Exists(Target));
        Assert.False(File.Exists(Target + ".copy"));
    }

    [Fact]
    public void Other_files_are_told_apart()
    {
        var text = Path.Combine(_dir, "text.pwld");
        File.WriteAllText(text, new string('x', 200));
        Assert.Equal(DatabaseProblem.NotADatabase, DatabaseCopy.Diagnose(text).Problem);
        Assert.Equal(DatabaseProblem.Unreadable, DatabaseCopy.Diagnose(Path.Combine(_dir, "missing.pwld")).Problem);
    }

    [Fact]
    public async Task A_download_that_did_not_finish_is_told_apart()
    {
        var source = new FakeRangeSource(64, ["password"], fillerPerBucket: 50) { FailAfterCalls = 10 };
        await Assert.ThrowsAnyAsync<Exception>(() =>
            new DatabaseBuilder(source, Source, 64) { BatchSize = 1 }.BuildAsync(null, default));
        var partial = Source + ".partial";
        Assert.True(File.Exists(partial));
        Assert.Equal(DatabaseProblem.Incomplete, DatabaseCopy.Diagnose(partial).Problem);
    }

    [Fact]
    public async Task Copying_onto_itself_does_nothing()
    {
        await BuildAsync();
        var before = File.ReadAllBytes(Source);
        Assert.True((await DatabaseCopy.CopyAsync(Source, Source)).Ok);
        Assert.Equal(before, File.ReadAllBytes(Source));
    }
}

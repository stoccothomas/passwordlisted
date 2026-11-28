// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using Passwordlisted.Core;

namespace Passwordlisted.App.Services;

public enum BuildState { Idle, Running, Paused, Completed, Failed }

/// <summary>
/// Owns the local database and the (only) code path that uses the network:
/// building, updating and checking for updates. All three start only from a user action,
/// or from the "check for updates at startup" setting, which is off by default.
/// </summary>
public sealed partial class DatabaseService : ObservableObject
{
    public static DatabaseService Instance { get; } = new();

    /// <summary>Approximate sizes, measured on the Pwned Passwords data in November 2026.</summary>
    public const double DownloadGigabytes = 43;
    public const double FullEditionGigabytes = 5.9;
    public const double EssentialEditionGigabytes = 1.5;
    public const int EssentialMinOccurrences = 10;

    private CancellationTokenSource? _cts;

    [ObservableProperty] public partial LeakDatabase? Database { get; private set; }
    [ObservableProperty] public partial BuildState State { get; private set; }
    [ObservableProperty] public partial BuildProgress? Progress { get; private set; }
    [ObservableProperty] public partial string? LastError { get; private set; }
    [ObservableProperty] public partial bool IsUpdate { get; private set; }
    [ObservableProperty] public partial int BuildMinOccurrences { get; private set; } = 1;

    public event Action? DatabaseChanged;

    /// <summary>Number of buckets to download. Developers can shorten it with PASSWORDLISTED_DEV_BUCKETS.</summary>
    public static int BucketsToBuild =>
        int.TryParse(Environment.GetEnvironmentVariable("PASSWORDLISTED_DEV_BUCKETS"), out var n) && n is > 0 and <= PasswordHash.BucketCount
            ? n
            : PasswordHash.BucketCount;

    public bool HasDatabase => Database is not null;
    public bool HasPartialDownload => DatabaseBuilder.HasPartial(AppPaths.DatabasePath);

    public void Initialize()
    {
        TryOpen();
        if (State == BuildState.Idle && HasPartialDownload) State = BuildState.Paused;
    }

    private void TryOpen()
    {
        var old = Database;
        LeakDatabase? db = null;
        if (File.Exists(AppPaths.DatabasePath))
        {
            try { db = LeakDatabase.Open(AppPaths.DatabasePath); }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException) { db = null; }
        }
        Database = db;
        old?.Dispose();
        OnPropertyChanged(nameof(HasDatabase));
        DatabaseChanged?.Invoke();
    }

    public async Task StartBuildAsync(int minOccurrences)
    {
        if (State == BuildState.Running) return;
        _cts = new CancellationTokenSource();
        BuildMinOccurrences = minOccurrences;
        IsUpdate = HasDatabase;
        // The old database is deleted first, so an update never needs space for two copies.
        DeleteDatabase();
        LastError = null;
        State = BuildState.Running;
        var progress = new Progress<BuildProgress>(p => Progress = p);
        try
        {
            using var source = new PwnedPasswordsRangeSource();
            var builder = new DatabaseBuilder(source, AppPaths.DatabasePath, BucketsToBuild, minOccurrences);
            await Task.Run(() => builder.BuildAsync(progress, _cts.Token));
            TryOpen();
            State = BuildState.Completed;
        }
        catch (OperationCanceledException)
        {
            State = HasPartialDownload ? BuildState.Paused : BuildState.Idle;
        }
        catch (NotEnoughSpaceException ex)
        {
            LastError = Loc.Instance.Format("Error_DiskSpace", ex.RequiredBytes / 1e9, ex.AvailableBytes / 1e9);
            State = BuildState.Failed;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            State = BuildState.Failed;
        }
    }

    public void Pause() => _cts?.Cancel();

    private void DeleteDatabase()
    {
        var old = Database;
        Database = null;
        old?.Dispose();
        try { File.Delete(AppPaths.DatabasePath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        OnPropertyChanged(nameof(HasDatabase));
        DatabaseChanged?.Invoke();
    }

    public void Discard()
    {
        _cts?.Cancel();
        DatabaseBuilder.DeletePartial(AppPaths.DatabasePath);
        Progress = null;
        State = BuildState.Idle;
        IsUpdate = false;
    }

    public void AcknowledgeCompleted()
    {
        if (State == BuildState.Completed) State = BuildState.Idle;
        Progress = null;
        IsUpdate = false;
    }

    /// <summary>Downloads a random sample of buckets and compares them with the local copy.</summary>
    public async Task<bool> CheckForUpdateAsync(CancellationToken ct)
    {
        var db = Database ?? throw new InvalidOperationException("No database");
        using var source = new PwnedPasswordsRangeSource();
        return await Task.Run(() => UpdateChecker.IsUpdateAvailableAsync(db, source, 24, ct), ct);
    }

    /// <summary>Imports a database file prepared on another computer.</summary>
    public async Task<string?> ImportAsync(string path)
    {
        if (!LeakDatabase.TryValidate(path, out var error)) return error ?? "Invalid file";
        Directory.CreateDirectory(AppPaths.DataDirectory);
        var tmp = AppPaths.DatabasePath + ".import";
        await Task.Run(() => File.Copy(path, tmp, overwrite: true));
        if (!LeakDatabase.TryValidate(tmp, out error))
        {
            File.Delete(tmp);
            return error ?? "Invalid file";
        }
        File.Move(tmp, AppPaths.DatabasePath, overwrite: true);
        TryOpen();
        return null;
    }

    public Task ExportAsync(string destination) =>
        Task.Run(() => File.Copy(AppPaths.DatabasePath, destination, overwrite: true));
}

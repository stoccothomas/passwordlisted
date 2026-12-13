// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using Passwordlisted.Core;

namespace Passwordlisted.App.Services;

public enum BuildState { Idle, Running, Paused, Completed, Failed }

/// <summary>What the app knows about the database file, without keeping it open.</summary>
public sealed record DatabaseSnapshot(string Path, DatabaseFormat.Header Header, long FileLength);

/// <summary>The database could not be read (network share offline, file being replaced).</summary>
public sealed class DatabaseUnavailableException(Exception inner) : Exception(inner.Message, inner);

/// <summary>
/// Owns the database and the (only) code path that uses the network: building, updating and
/// checking for updates. All three start only from a user action, or from the "check for updates
/// at startup" setting, which is off by default.
///
/// The file is opened for each check and closed right after, never kept open: the database can sit
/// in a network share used by several computers, and the one that updates it must be able to
/// replace the file.
/// </summary>
public sealed partial class DatabaseService : ObservableObject
{
    public static DatabaseService Instance { get; } = new();

    /// <summary>Approximate sizes, measured on the Pwned Passwords data in November 2026.</summary>
    public const double DownloadGigabytes = 34; // NTLM ranges: about 79% of the SHA-1 ones
    public const double FullEditionGigabytes = 5.9;
    public const double EssentialEditionGigabytes = 1.5;
    public const int EssentialMinOccurrences = 10;

    private CancellationTokenSource? _cts;
    private Task _build = Task.CompletedTask;

    [ObservableProperty] public partial DatabaseSnapshot? Database { get; private set; }
    [ObservableProperty] public partial BuildState State { get; private set; }
    [ObservableProperty] public partial BuildProgress? Progress { get; private set; }
    [ObservableProperty] public partial string? LastError { get; private set; }
    [ObservableProperty] public partial bool IsUpdate { get; private set; }
    [ObservableProperty] public partial int BuildMinOccurrences { get; private set; } = 1;
    [ObservableProperty] public partial bool IsBusyCopying { get; private set; }
    /// <summary>The database file was made by 0.3 or earlier (SHA-1): it has to be downloaded again.</summary>
    [ObservableProperty] public partial bool HasOutdatedDatabase { get; private set; }

    public event Action? DatabaseChanged;

    /// <summary>Number of buckets to download. Developers can shorten it with PASSWORDLISTED_DEV_BUCKETS.</summary>
    public static int BucketsToBuild =>
        int.TryParse(Environment.GetEnvironmentVariable("PASSWORDLISTED_DEV_BUCKETS"), out var n) && n is > 0 and <= PasswordHash.BucketCount
            ? n
            : PasswordHash.BucketCount;

    public bool HasDatabase => Database is not null;
    /// <summary>A download is running or paused: passwords can be checked against the part already downloaded.</summary>
    public bool IsDownloading => State is BuildState.Running or BuildState.Paused;
    public bool CanCheck => HasDatabase || IsDownloading;
    /// <summary>Share of the database already usable for checks, 0 to 1.</summary>
    public double DownloadedFraction => PartialDatabase.CoveredFraction(AppPaths.DatabasePath) ?? 0;
    public bool HasPartialDownload => DatabaseBuilder.HasPartial(AppPaths.DatabasePath);
    public string DatabasePath => AppPaths.DatabasePath;
    public bool IsCustomLocation => AppPaths.IsCustomDatabasePath;

    public void Initialize()
    {
        DatabaseBuilder.DeleteOutdatedPartial(AppPaths.DatabasePath);
        Refresh();
        if (State == BuildState.Idle && HasPartialDownload) State = BuildState.Paused;
    }

    /// <summary>Re-reads the database header (after a download, an import or a change of location).</summary>
    public void Refresh()
    {
        DatabaseSnapshot? snapshot = null;
        if (File.Exists(AppPaths.DatabasePath))
        {
            try
            {
                using var db = LeakDatabase.Open(AppPaths.DatabasePath);
                snapshot = new DatabaseSnapshot(db.Path, db.Header, db.FileLength);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException) { }
        }
        Database = snapshot;
        HasOutdatedDatabase = snapshot is null && DatabaseFormat.IsSha1Database(AppPaths.DatabasePath);
        OnPropertyChanged(nameof(HasDatabase));
        OnPropertyChanged(nameof(DatabasePath));
        OnPropertyChanged(nameof(IsCustomLocation));
        DatabaseChanged?.Invoke();
    }

    /// <summary>Checks one password, offline. Opens and closes the file.</summary>
    public LookupResult Check(string password)
    {
        try
        {
            if (Database is null && IsDownloading)
                return PartialDatabase.Check(AppPaths.DatabasePath, password) ?? LookupResult.NotYetDownloaded;
            using var db = LeakDatabase.Open(AppPaths.DatabasePath);
            return db.Check(password);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            throw new DatabaseUnavailableException(ex);
        }
    }

    public async Task StartBuildAsync(int minOccurrences = 1)
    {
        if (State == BuildState.Running) return;
        _cts = new CancellationTokenSource();
        BuildMinOccurrences = minOccurrences;
        IsUpdate = HasDatabase;
        // The old database is deleted first, so an update never needs space for two copies.
        DeleteDatabase();
        LastError = null;
        State = BuildState.Running;
        var progress = new Progress<BuildProgress>(p => { if (State == BuildState.Running) Progress = p; });
        try
        {
            using var source = new PwnedPasswordsRangeSource();
            var builder = new DatabaseBuilder(source, AppPaths.DatabasePath, BucketsToBuild, minOccurrences);
            var token = _cts.Token;
            _build = Task.Run(() => builder.BuildAsync(progress, token), token);
            await _build;
            Refresh();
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
        try { File.Delete(AppPaths.DatabasePath); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        Refresh();
    }

    /// <summary>Stops the download and deletes what was downloaded. Waits for the builder to stop first,
    /// otherwise its last save would recreate the files just deleted.</summary>
    public async Task DiscardAsync()
    {
        _cts?.Cancel();
        try { await _build; } catch (Exception) { /* cancelled or failed: either way it has stopped */ }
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
        using var source = new PwnedPasswordsRangeSource();
        return await Task.Run(async () =>
        {
            using var db = LeakDatabase.Open(AppPaths.DatabasePath);
            return await UpdateChecker.IsUpdateAvailableAsync(db, source, 24, ct);
        }, ct);
    }

    /// <summary>Share of the running copy (import, export, move) already done, 0 to 1.</summary>
    [ObservableProperty] public partial double CopyProgress { get; private set; }

    /// <summary>Imports a database file prepared on another computer into the current location.</summary>
    public Task<DatabaseCheck> ImportAsync(string path) =>
        RunCopyAsync(path, AppPaths.DatabasePath, Refresh);

    /// <summary>Copies the database for another computer; the copy is checked before it gets its name.</summary>
    public Task<DatabaseCheck> ExportAsync(string destination) =>
        RunCopyAsync(AppPaths.DatabasePath, destination, null);

    /// <summary>Uses a database that already exists, typically in a network share.</summary>
    public DatabaseCheck UseExistingDatabase(string path, AppSettings settings)
    {
        var check = DatabaseCopy.Diagnose(path);
        if (check.Ok) SetLocation(path, settings);
        return check;
    }

    /// <summary>
    /// Copies the current database into a folder (typically a network share) and uses it from there.
    /// The local copy is removed afterwards to free disk space.
    /// </summary>
    public async Task<DatabaseCheck> MoveDatabaseToFolderAsync(string folder, AppSettings settings)
    {
        if (Database is null) return new(DatabaseProblem.Unreadable, "No database");
        var source = AppPaths.DatabasePath;
        var target = Path.Combine(folder, "passwords.pwld");
        var check = await RunCopyAsync(source, target, null);
        if (!check.Ok) return check;
        SetLocation(target, settings);
        if (!string.Equals(Path.GetFullPath(source), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase) &&
            string.Equals(Path.GetFullPath(source), Path.GetFullPath(AppPaths.DefaultDatabasePath), StringComparison.OrdinalIgnoreCase))
        {
            try { File.Delete(source); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        return check;
    }

    private async Task<DatabaseCheck> RunCopyAsync(string source, string target, Action? onSuccess)
    {
        if (IsBusyCopying) return new(DatabaseProblem.Unreadable, "A copy is already running");
        IsBusyCopying = true;
        CopyProgress = 0;
        try
        {
            // Progress<T> posts to the UI thread; reports are thinned to whole percents.
            var last = -1;
            var progress = new Progress<double>(p =>
            {
                var pct = (int)(p * 100);
                if (pct == last) return;
                last = pct;
                CopyProgress = p;
            });
            var check = await Task.Run(() => DatabaseCopy.CopyAsync(source, target, progress));
            if (check.Ok) onSuccess?.Invoke();
            return check;
        }
        finally
        {
            IsBusyCopying = false;
        }
    }

    /// <summary>Why a database could not be used or copied, in the user's language.</summary>
    public static string ProblemText(DatabaseCheck check) => check.Problem switch
    {
        DatabaseProblem.None => "",
        DatabaseProblem.Truncated => Loc.Instance["Problem_Truncated"],
        DatabaseProblem.Incomplete => Loc.Instance["Problem_Incomplete"],
        DatabaseProblem.Outdated => Loc.Instance["Database_Outdated"],
        DatabaseProblem.NotADatabase => Loc.Instance["Import_Invalid"],
        DatabaseProblem.DiskFull => Loc.Instance.Format("Problem_DiskFull", (check.RequiredBytes / 1e9).ToString("0.#")),
        _ => Loc.Instance.Format("Problem_Unreadable", check.Detail ?? ""),
    };

    /// <summary>Back to the database in this computer's data folder.</summary>
    public void UseLocalDatabase(AppSettings settings) => SetLocation(null, settings);

    private void SetLocation(string? path, AppSettings settings)
    {
        settings.DatabasePath = path ?? "";
        settings.Save();
        AppPaths.SetDatabasePath(path);
        Refresh();
    }
}

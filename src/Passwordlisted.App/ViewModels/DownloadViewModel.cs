// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passwordlisted.App.Services;
using Passwordlisted.Core;

namespace Passwordlisted.App.ViewModels;

public partial class DownloadViewModel : ViewModelBase
{
    private readonly ShellViewModel _shell;
    private DatabaseService Db => _shell.Db;

    public DownloadViewModel(ShellViewModel shell)
    {
        _shell = shell;
        Db.PropertyChanged += OnDbChanged;
        Loc.Instance.LanguageChanged += RefreshAll;
    }

    private void OnDbChanged(object? sender, PropertyChangedEventArgs e) => RefreshAll();

    private void RefreshAll() => OnPropertyChanged(string.Empty);

    private BuildProgress? P => Db.Progress;

    public bool IsRunning => Db.State == BuildState.Running;
    public bool IsPaused => Db.State == BuildState.Paused;
    public bool IsFailed => Db.State == BuildState.Failed;
    /// <summary>The bar stays visible from the first click until the database is complete.</summary>
    public bool IsVisible => IsRunning || IsPaused || IsFailed;

    // Paused or stopped: show what is saved, the same figure the next start will show.
    public double Percent => (IsRunning && P is not null ? P.Fraction : Db.DownloadedFraction) * 100;

    public string Text
    {
        get
        {
            var key = IsFailed ? "Download_Bar_Failed" : IsPaused ? "Download_Bar_Paused"
                : Db.IsUpdate ? "Download_Bar_Update" : "Download_Bar_Running";
            return Loc.Instance.Format(key, Entries);
        }
    }

    /// <summary>Passwords downloaded so far: the ones a check can already find.</summary>
    public long Entries => P?.EntriesWritten ?? PartialDatabase.DownloadedEntries(AppPaths.DatabasePath) ?? 0;

    /// <summary>Shown under the password field while the database arrives.</summary>
    public string SearchScopeText => Loc.Instance.Format("Check_SearchScope", Entries);

    /// <summary>One decimal below 10% (0,4% rather than 0%), whole numbers above.</summary>
    public string PercentText => Percent.ToString(Percent < 10 ? "0.#" : "0", Loc.Instance.Culture);

    public string Detail
    {
        get
        {
            var percent = PercentText + "%";
            if (!IsRunning || P?.Remaining is not { } r) return percent;
            var left = r.TotalMinutes < 1 ? Loc.Instance["Download_Remaining_LessThanMinute"]
                : r.TotalHours < 1 ? Loc.Instance.Format("Download_Remaining_Minutes", Math.Ceiling(r.TotalMinutes))
                : Loc.Instance.Format("Download_Remaining_Hours", Math.Floor(r.TotalHours), r.Minutes);
            return Loc.Instance.Format("Download_Bar_Detail", percent, left);
        }
    }

    public string? ErrorText => Db.LastError;

    [RelayCommand]
    private void Pause() => Db.Pause();

    [RelayCommand]
    private void Resume() => _ = Db.StartBuildAsync();

    [RelayCommand]
    private async System.Threading.Tasks.Task CancelAsync()
    {
        await Db.DiscardAsync();
        if (!Db.HasDatabase) _shell.ShowWelcome();
    }
}

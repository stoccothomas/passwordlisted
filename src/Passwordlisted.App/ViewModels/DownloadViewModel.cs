// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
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
    public bool IsPaused => Db.State == BuildState.Paused || (Db.State == BuildState.Idle && Db.HasPartialDownload);
    public bool IsCompleted => Db.State == BuildState.Completed;
    public bool IsFailed => Db.State == BuildState.Failed;
    public bool IsWorking => IsRunning || IsPaused || IsFailed;
    /// <summary>While downloading, passwords can already be checked against the part that has arrived.</summary>
    public bool CanGoBackToCheck => !IsCompleted && (Db.HasDatabase || Db.IsDownloading);
    public string BackToCheckText => Db.HasDatabase ? Loc.Instance["Download_BackToCheck"] : Loc.Instance["Download_TryNow"];

    public double Percent => IsCompleted ? 100 : (P?.Fraction ?? 0) * 100;
    public string PercentText => Percent.ToString("0", Loc.Instance.Culture) + "%";

    public string Title => IsCompleted ? Loc.Instance["Download_Done_Title"]
        : Db.IsUpdate ? Loc.Instance["Download_Update_Title"]
        : Loc.Instance["Download_Title"];

    public string Subtitle => IsCompleted ? Loc.Instance["Download_Done_Text"]
        : IsFailed ? Loc.Instance["Download_Failed_Text"]
        : IsPaused ? Loc.Instance["Download_Paused_Text"]
        : Db.IsUpdate ? Loc.Instance["Download_Update_Text"]
        : Loc.Instance["Download_Text"];

    public string StatusLabel => IsCompleted ? Loc.Instance["Download_Status_Done"]
        : IsFailed ? Loc.Instance["Download_Status_Failed"]
        : IsPaused ? Loc.Instance["Download_Status_Paused"]
        : Loc.Instance["Download_Status_Running"];

    public string DownloadedText
    {
        get
        {
            // Test builds download only part of the buckets: scale the total accordingly.
            var total = DatabaseService.DownloadGigabytes * DatabaseService.BucketsToBuild / PasswordHash.BucketCount;
            var done = (P?.Fraction ?? 0) * total;
            return Loc.Instance.Format("Download_Downloaded_Value", done, total);
        }
    }

    public string FinalSizeText
    {
        get
        {
            var bytes = IsCompleted && Db.Database is { } db ? db.FileLength : P?.EstimatedFinalBytes ?? 0;
            return bytes == 0 ? "…" : Loc.Instance.Format("Download_Size_Value", bytes / 1e9);
        }
    }

    public string RemainingText
    {
        get
        {
            if (IsCompleted) return Loc.Instance["Download_Remaining_None"];
            if (!IsRunning || P?.Remaining is not { } r) return "…";
            return r.TotalMinutes < 1 ? Loc.Instance["Download_Remaining_LessThanMinute"]
                : r.TotalHours < 1 ? Loc.Instance.Format("Download_Remaining_Minutes", Math.Ceiling(r.TotalMinutes))
                : Loc.Instance.Format("Download_Remaining_Hours", Math.Floor(r.TotalHours), r.Minutes);
        }
    }

    public string PasswordsText => P is null ? "…" : Loc.Instance.Format("Download_Passwords_Value", P.EntriesWritten);

    public string? ErrorText => Db.LastError;

    [RelayCommand]
    private void Pause() => Db.Pause();

    [RelayCommand]
    private void Resume() => _ = Db.StartBuildAsync(Db.BuildMinOccurrences > 0 ? Db.BuildMinOccurrences : _shell.Settings.MinOccurrences);

    [RelayCommand]
    private void Cancel()
    {
        Db.Discard();
        if (Db.HasDatabase) _shell.ShowCheck();
        else _shell.ShowWelcome();
    }

    [RelayCommand]
    private void Continue()
    {
        Db.AcknowledgeCompleted();
        _shell.ShowCheck();
    }

    [RelayCommand]
    private void BackToCheck() => _shell.ShowCheck();
}

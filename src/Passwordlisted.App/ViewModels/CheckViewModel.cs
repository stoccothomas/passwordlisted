// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.ComponentModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passwordlisted.App.Services;
using Passwordlisted.Core;

namespace Passwordlisted.App.ViewModels;

public enum CheckState { Idle, Found, NotFound, NotCovered, NotYet, Unavailable }

public partial class CheckViewModel : ViewModelBase
{
    private readonly ShellViewModel _shell;

    public CheckViewModel(ShellViewModel shell)
    {
        _shell = shell;
        Download = new DownloadViewModel(shell);
        shell.Db.PropertyChanged += OnDbChanged;
        shell.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(ShellViewModel.NewRelease)) OnPropertyChanged(nameof(HasNewRelease));
        };
        Loc.Instance.LanguageChanged += () => OnPropertyChanged(string.Empty);
    }

    /// <summary>The download progress bar shown on top of this screen.</summary>
    public DownloadViewModel Download { get; }

    private void OnDbChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(DatabaseService.State) && _shell.Db.State == BuildState.Completed) _shell.Db.AcknowledgeCompleted();
        OnPropertyChanged(nameof(HasDatabase));
        OnPropertyChanged(nameof(DatabaseText));
        OnPropertyChanged(nameof(IsUpdating));
        OnPropertyChanged(nameof(UpdatingText));
        CheckCommand.NotifyCanExecuteChanged();
    }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckCommand))]
    public partial string Password { get; set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsIdle), nameof(IsFound), nameof(IsNotFound), nameof(IsNotCovered), nameof(IsNotYet), nameof(IsUnavailable), nameof(NotYetText), nameof(NotFoundText))]
    public partial CheckState State { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RevealLabel))]
    public partial bool Reveal { get; set; }

    public bool ClearClipboardAfterPaste => _shell.Settings.ClearClipboardAfterPaste;

    public bool IsIdle => State == CheckState.Idle;
    public bool IsFound => State == CheckState.Found;
    public bool IsNotFound => State == CheckState.NotFound;
    public bool IsNotCovered => State == CheckState.NotCovered;
    public bool IsUnavailable => State == CheckState.Unavailable;
    public bool IsNotYet => State == CheckState.NotYet;
    public string NotYetText => Loc.Instance.Format("Check_NotYet_Text", Download.PercentText); // same figure as the bar

    /// <summary>Length of the password last checked: the advice about length is only for short ones.</summary>
    private int _checkedLength;

    public const int RecommendedLength = 15;

    public string NotFoundText => Loc.Instance[_checkedLength >= RecommendedLength ? "Check_NotFound_Text_Long" : "Check_NotFound_Text"];

    public string RevealLabel => Reveal ? Loc.Instance["Check_Hide"] : Loc.Instance["Check_Show"];

    partial void OnPasswordChanged(string value) => State = CheckState.Idle;

    private bool CanCheck() => Password.Length > 0 && _shell.Db.CanCheck;

    [RelayCommand(CanExecute = nameof(CanCheck))]
    private void Check()
    {
        if (!_shell.Db.CanCheck || Password.Length == 0) return;
        try
        {
            _checkedLength = new System.Globalization.StringInfo(Password).LengthInTextElements;
            State = _shell.Db.Check(Password) switch
            {
                LookupResult.Found => CheckState.Found,
                // Until the download is complete, "not found" is never stated as final: the user only
                // learns that it is not in the part downloaded so far. "Found" is final at once.
                LookupResult.NotFound => _shell.Db.IsDownloading ? CheckState.NotYet : CheckState.NotFound,
                LookupResult.NotYetDownloaded => CheckState.NotYet,
                _ => CheckState.NotCovered,
            };
        }
        catch (DatabaseUnavailableException)
        {
            State = CheckState.Unavailable;
        }
    }

    public bool HasNewRelease => _shell.NewRelease is not null;

    [RelayCommand]
    private void OpenNewRelease() => _shell.OpenNewRelease();

    [RelayCommand]
    private void ToggleReveal() => Reveal = !Reveal;

    [RelayCommand]
    private void OpenSettings() => _shell.ShowSettings();

    [RelayCommand]
    private void OpenUpdate()
    {
        if (!_shell.Db.IsDownloading) _shell.OpenUpdateDialog();
    }

    public bool HasDatabase => _shell.Db.HasDatabase && !_shell.Db.IsDownloading;

    public void ClearPassword()
    {
        Password = "";
        Reveal = false;
        State = CheckState.Idle;
    }

    public string DatabaseText
    {
        get
        {
            if (_shell.Db.Database is not { } db) return "";
            // What the check looks at: how many passwords, and whether it is a test or essential database.
            var h = db.Header;
            var edition = !h.IsFullCoverage ? Loc.Instance.Format("Check_DatabaseCount_Test", h.EntryCount)
                : h.MinOccurrences > 1 ? Loc.Instance.Format("Check_DatabaseCount_Essential", h.EntryCount, h.MinOccurrences)
                : Loc.Instance.Format("Check_DatabaseCount", h.EntryCount);
            var date = db.Header.CreatedUtc.ToLocalTime().ToString("d", Loc.Instance.Culture);
            return Loc.Instance.Format("Check_DatabaseInfo", date, edition);
        }
    }

    public bool IsUpdating => _shell.Db.IsDownloading;

    public string UpdatingText => Loc.Instance.Format(_shell.Db.IsUpdate ? "Check_Updating" : "Check_Downloading",
        (int)((_shell.Db.Progress?.Fraction ?? _shell.Db.DownloadedFraction) * 100));
}

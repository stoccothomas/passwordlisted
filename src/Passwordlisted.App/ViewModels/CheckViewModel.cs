// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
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
    [NotifyPropertyChangedFor(nameof(IsIdle), nameof(IsFound), nameof(IsNotFound), nameof(IsNotCovered), nameof(IsNotYet), nameof(IsUnavailable), nameof(NotYetText),
        nameof(IsWeak), nameof(IsFair), nameof(IsStrong), nameof(StrengthVerdict), nameof(StrengthAdvice))]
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

    // Strength, the second purpose of the screen, shown apart from the leak result. While the password is
    // typed: four boxes (as on Kaspersky's password checker) and the predictable pieces (sequences, keyboard
    // runs, repeats, dates). After "Check": whether it is a leaked password with a few changes.
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPassword), nameof(HasUppercase), nameof(HasDigit), nameof(HasSymbol), nameof(IsLongEnough),
        nameof(StrengthPercent), nameof(IsWeak), nameof(IsFair), nameof(IsStrong), nameof(StrengthVerdict), nameof(StrengthAdvice))]
    public partial PasswordStrength Strength { get; private set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StrengthPercent), nameof(IsWeak), nameof(IsFair), nameof(IsStrong), nameof(StrengthVerdict), nameof(StrengthAdvice))]
    public partial PasswordPatterns.Result Patterns { get; private set; }

    /// <summary>A simpler form of the password (without added digits or symbols, or with letters instead of
    /// look-alike symbols) is in the leaked lists. Known only after "Check".</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StrengthPercent), nameof(IsWeak), nameof(IsFair), nameof(IsStrong), nameof(StrengthVerdict), nameof(StrengthAdvice))]
    public partial bool IsBuiltOnLeaked { get; private set; }

    public bool HasPassword => Password.Length > 0;
    public bool HasUppercase => Strength.HasUppercase;
    public bool HasDigit => Strength.HasDigit;
    public bool HasSymbol => Strength.HasSymbol;
    public bool IsLongEnough => Strength.IsLongEnough;
    public string LengthLabel => Loc.Instance.Format("Strength_Length", PasswordStrength.RecommendedLength);

    /// <summary>Predictable pieces only matter when the rest of the password is too short to carry it.</summary>
    private bool HasWeakeningPatterns => Patterns.Kinds != PatternKind.None && Patterns.RemainingLength < PasswordStrength.RecommendedLength;

    public bool IsWeak => IsFound || IsBuiltOnLeaked || Strength.Score <= 1;
    public bool IsFair => !IsWeak && (Strength.Score < 4 || HasWeakeningPatterns);
    public bool IsStrong => !IsWeak && !IsFair;

    public int StrengthPercent => IsWeak ? Math.Min(Strength.Score, 1) * 25 : IsFair ? Math.Min(Strength.Score, 3) * 25 : 100;

    public string StrengthVerdict => Loc.Instance[IsStrong ? "Strength_Strong" : IsFair ? "Strength_Fair" : "Strength_Weak"];

    /// <summary>The lines under the boxes: why it is not strong, or that it has it all.</summary>
    public IReadOnlyList<string> StrengthAdvice
    {
        get
        {
            var lines = new List<string>();
            if (IsFound) lines.Add(Loc.Instance["Strength_Leaked"]);
            else if (IsBuiltOnLeaked) lines.Add(Loc.Instance["Strength_BuiltOnLeaked"]);
            if (HasWeakeningPatterns || IsFound || IsBuiltOnLeaked)
            {
                if (Patterns.Kinds.HasFlag(PatternKind.Sequence)) lines.Add(Loc.Instance["Pattern_Sequence"]);
                if (Patterns.Kinds.HasFlag(PatternKind.Keyboard)) lines.Add(Loc.Instance["Pattern_Keyboard"]);
                if (Patterns.Kinds.HasFlag(PatternKind.Repeat)) lines.Add(Loc.Instance["Pattern_Repeat"]);
                if (Patterns.Kinds.HasFlag(PatternKind.Date)) lines.Add(Loc.Instance["Pattern_Date"]);
            }
            var missing = Strength.Missing;
            if (missing != MissingTrait.None)
            {
                var items = new List<string>();
                if (missing.HasFlag(MissingTrait.Uppercase)) items.Add(Loc.Instance["Missing_Uppercase"]);
                if (missing.HasFlag(MissingTrait.Digit)) items.Add(Loc.Instance["Missing_Digit"]);
                if (missing.HasFlag(MissingTrait.Symbol)) items.Add(Loc.Instance["Missing_Symbol"]);
                if (missing.HasFlag(MissingTrait.Length)) items.Add(Loc.Instance.Format("Missing_Length", PasswordStrength.RecommendedLength));
                var list = items.Count == 1 ? items[0]
                    : string.Join(", ", items.GetRange(0, items.Count - 1)) + Loc.Instance["Missing_LastJoiner"] + items[^1];
                lines.Add(Loc.Instance.Format("Strength_Missing", list));
            }
            if (lines.Count == 0) lines.Add(Loc.Instance["Strength_AllGood"]);
            return lines;
        }
    }

    public string RevealLabel => Reveal ? Loc.Instance["Check_Hide"] : Loc.Instance["Check_Show"];

    partial void OnPasswordChanged(string value)
    {
        State = CheckState.Idle;
        IsBuiltOnLeaked = false;
        Strength = PasswordStrength.Of(value);
        Patterns = PasswordPatterns.Find(value);
    }

    private bool CanCheck() => Password.Length > 0 && _shell.Db.CanCheck;

    [RelayCommand(CanExecute = nameof(CanCheck))]
    private void Check()
    {
        if (!_shell.Db.CanCheck || Password.Length == 0) return;
        try
        {
            State = _shell.Db.Check(Password) switch
            {
                LookupResult.Found => CheckState.Found,
                // Until the download is complete, "not found" is never stated as final: the user only
                // learns that it is not in the part downloaded so far. "Found" is final at once.
                LookupResult.NotFound => _shell.Db.IsDownloading ? CheckState.NotYet : CheckState.NotFound,
                LookupResult.NotYetDownloaded => CheckState.NotYet,
                _ => CheckState.NotCovered,
            };
            // Only a password not in the lists needs this: a few more lookups in the same database, offline.
            if (State == CheckState.NotFound)
                IsBuiltOnLeaked = PasswordPatterns.BaseVariants(Password).Any(v => _shell.Db.Check(v) == LookupResult.Found);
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

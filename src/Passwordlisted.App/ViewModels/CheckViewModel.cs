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

/// <summary>VariantFound: the password as typed is not in the lists, a simpler form of it is (only when asked).</summary>
public enum CheckState { Idle, Found, VariantFound, NotFound, NotCovered, NotYet, Unavailable }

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
    [NotifyPropertyChangedFor(nameof(IsIdle), nameof(IsFound), nameof(IsVariantFound), nameof(VariantFoundTitle), nameof(VariantFoundText), nameof(IsNotFound), nameof(IsNotCovered), nameof(IsNotYet), nameof(IsUnavailable), nameof(NotYetText),
        nameof(StrengthPercent), nameof(IsWeak), nameof(IsFair), nameof(IsStrong), nameof(StrengthVerdict), nameof(StrengthAdvice))]
    public partial CheckState State { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RevealLabel))]
    public partial bool Reveal { get; set; }

    public bool ClearClipboardAfterPaste => _shell.Settings.ClearClipboardAfterPaste;

    /// <summary>Also look for the simpler forms of the password. Remembered in the settings.</summary>
    public bool SearchVariants
    {
        get => _shell.Settings.SearchVariants;
        set
        {
            if (_shell.Settings.SearchVariants == value) return;
            _shell.Settings.SearchVariants = value;
            _shell.Settings.Save();
            OnPropertyChanged();
            _foundVariant = null;
            State = CheckState.Idle; // the last answer was for the other setting
        }
    }

    public bool IsIdle => State == CheckState.Idle;
    public bool IsFound => State == CheckState.Found;
    public bool IsVariantFound => State == CheckState.VariantFound;

    /// <summary>The variant found in the lists, shown in the result. It is part of the password: it is
    /// forgotten as soon as the password changes or is cleared.</summary>
    private string? _foundVariant;
    public string VariantFoundTitle => Loc.Instance.Format("Check_VariantFound_Title", _foundVariant);
    public string VariantFoundText => Loc.Instance.Format("Check_VariantFound_Text", _foundVariant);
    public bool IsNotFound => State == CheckState.NotFound;
    public bool IsNotCovered => State == CheckState.NotCovered;
    public bool IsUnavailable => State == CheckState.Unavailable;
    public bool IsNotYet => State == CheckState.NotYet;
    public string NotYetText => Loc.Instance.Format("Check_NotYet_Text", Download.PercentText); // same figure as the bar

    // Strength, the second purpose of the screen, in two panels apart from the leak result.
    // 2025 rules (NIST SP 800-63B-4, July 2025): length, at least 15 characters once the predictable pieces
    // (sequences, keyboard runs, repeats, dates) are left out, and not leaked, not even with a few changes.
    // 2004 rules (NIST SP 800-63, September 2004, Appendix A), still enforced by many systems: uppercase and lowercase letters, digits, symbols, 8 characters.
    // They are no measure of strength: the panel only says whether such a system will accept the password.
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPassword), nameof(StrengthPercent), nameof(IsWeak), nameof(IsFair), nameof(IsStrong), nameof(StrengthVerdict), nameof(StrengthAdvice),
        nameof(HasUppercase), nameof(HasLowercase), nameof(HasDigit), nameof(HasSymbol), nameof(HasOldRulesLength), nameof(MeetsOldRules), nameof(OldRulesVerdict), nameof(OldRulesAdvice))]
    public partial PasswordStrength Strength { get; private set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsLongEnough), nameof(HasNoPatterns), nameof(StrengthPercent), nameof(IsWeak), nameof(IsFair), nameof(IsStrong), nameof(StrengthVerdict), nameof(StrengthAdvice))]
    public partial PasswordPatterns.Result Patterns { get; private set; }

    /// <summary>A simpler form of the password (without added digits or symbols, or with letters instead of
    /// look-alike symbols) is in the leaked lists. Known only after "Check".</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StrengthPercent), nameof(IsWeak), nameof(IsFair), nameof(IsStrong), nameof(StrengthVerdict), nameof(StrengthAdvice))]
    public partial bool IsBuiltOnLeaked { get; private set; }

    public bool HasPassword => Password.Length > 0;

    // Current rules
    /// <summary>Characters that count: the predictable pieces are left out.</summary>
    private int EffectiveLength => Patterns.RemainingLength;
    public bool IsLongEnough => EffectiveLength >= PasswordStrength.RecommendedLength;
    public bool HasNoPatterns => Patterns.Kinds == PatternKind.None;
    public string LengthLabel => Loc.Instance.Format("Strength_Length", PasswordStrength.RecommendedLength);

    public bool IsWeak => IsFound || IsBuiltOnLeaked || EffectiveLength < PasswordStrength.OldRulesMinLength;
    public bool IsFair => !IsWeak && !IsLongEnough;
    public bool IsStrong => !IsWeak && IsLongEnough;

    /// <summary>The bar follows the length that counts, up to 15 characters.</summary>
    public int StrengthPercent
    {
        get
        {
            var share = Math.Min(EffectiveLength, PasswordStrength.RecommendedLength) * 100 / PasswordStrength.RecommendedLength;
            return IsStrong ? 100 : IsFair ? Math.Clamp(share, 40, 90) : Math.Clamp(share, 8, 30);
        }
    }

    public string StrengthVerdict => Loc.Instance[IsStrong ? "Strength_Strong" : IsFair ? "Strength_Fair" : "Strength_Weak"];

    /// <summary>Why it is not strong, or that it is.</summary>
    public IReadOnlyList<string> StrengthAdvice
    {
        get
        {
            var lines = new List<string>();
            if (IsFound) lines.Add(Loc.Instance["Strength_Leaked"]);
            else if (IsBuiltOnLeaked) lines.Add(Loc.Instance["Strength_BuiltOnLeaked"]);
            if (Patterns.Kinds.HasFlag(PatternKind.Sequence)) lines.Add(Loc.Instance["Pattern_Sequence"]);
            if (Patterns.Kinds.HasFlag(PatternKind.Keyboard)) lines.Add(Loc.Instance["Pattern_Keyboard"]);
            if (Patterns.Kinds.HasFlag(PatternKind.Repeat)) lines.Add(Loc.Instance["Pattern_Repeat"]);
            if (Patterns.Kinds.HasFlag(PatternKind.Date)) lines.Add(Loc.Instance["Pattern_Date"]);
            if (!IsLongEnough)
                lines.Add(HasNoPatterns
                    ? Loc.Instance.Format("Strength_TooShort", Strength.Length, PasswordStrength.RecommendedLength)
                    : Loc.Instance.Format("Strength_TooShortWithoutPatterns", EffectiveLength, PasswordStrength.RecommendedLength));
            if (lines.Count == 0)
                lines.Add(Loc.Instance[IsNotFound ? "Strength_AllGood" : "Strength_AllGoodCheckLeak"]);
            return lines;
        }
    }

    // Old rules
    public bool HasUppercase => Strength.HasUppercase;
    public bool HasLowercase => Strength.HasLowercase;
    public bool HasDigit => Strength.HasDigit;
    public bool HasSymbol => Strength.HasSymbol;
    public bool HasOldRulesLength => Strength.Length >= PasswordStrength.OldRulesMinLength;
    public string OldRulesLengthLabel => Loc.Instance.Format("Strength_Length", PasswordStrength.OldRulesMinLength);
    public bool MeetsOldRules => Strength.MeetsOldRules;
    public string OldRulesVerdict => Loc.Instance[MeetsOldRules ? "OldRules_Accepted" : "OldRules_Missing_Short"];

    public string OldRulesAdvice
    {
        get
        {
            var missing = Strength.MissingForOldRules;
            if (missing == MissingTrait.None) return Loc.Instance["OldRules_AcceptedText"];
            var items = new List<string>();
            if (missing.HasFlag(MissingTrait.Uppercase)) items.Add(Loc.Instance["Missing_Uppercase"]);
            if (missing.HasFlag(MissingTrait.Lowercase)) items.Add(Loc.Instance["Missing_Lowercase"]);
            if (missing.HasFlag(MissingTrait.Digit)) items.Add(Loc.Instance["Missing_Digit"]);
            if (missing.HasFlag(MissingTrait.Symbol)) items.Add(Loc.Instance["Missing_Symbol"]);
            if (missing.HasFlag(MissingTrait.Length)) items.Add(Loc.Instance.Format("Missing_Length", PasswordStrength.OldRulesMinLength));
            var list = items.Count == 1 ? items[0]
                : string.Join(", ", items.GetRange(0, items.Count - 1)) + Loc.Instance["Missing_LastJoiner"] + items[^1];
            return Loc.Instance.Format("OldRules_MissingText", list);
        }
    }

    public string RevealLabel => Reveal ? Loc.Instance["Check_Hide"] : Loc.Instance["Check_Show"];

    partial void OnPasswordChanged(string value)
    {
        _foundVariant = null;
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
            {
                var found = PasswordPatterns.BaseVariants(Password).FirstOrDefault(v => _shell.Db.Check(v) == LookupResult.Found);
                IsBuiltOnLeaked = found is not null;
                if (found is not null && SearchVariants)
                {
                    _foundVariant = found;
                    State = CheckState.VariantFound;
                }
            }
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

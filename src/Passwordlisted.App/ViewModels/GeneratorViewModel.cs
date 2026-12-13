// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passwordlisted.App.Services;
using Passwordlisted.Core;

namespace Passwordlisted.App.ViewModels;

/// <summary>Mixed: every kind of character. NoSymbols: for systems that refuse symbols. Words: easy to remember.</summary>
public enum GeneratedKind { Mixed, NoSymbols, Words }

/// <summary>What the leak check said about the generated passwords.</summary>
/// <summary>NotYet: a download is under way. NotCovered: the database (a partial test one) does not cover these passwords.</summary>
public enum GeneratedLeakState { NotChecked, NotFound, NotYet, NotCovered, Unavailable }

/// <summary>
/// Three passwords at once, one of each kind: the user copies the one the site accepts, without
/// having to know which rules it follows.
/// </summary>
public partial class GeneratorViewModel : ViewModelBase
{
    private readonly ShellViewModel _shell;
    private CancellationTokenSource? _clipboardTimer;

    public GeneratorViewModel(ShellViewModel shell)
    {
        _shell = shell;
        Mixed = new GeneratedPassword(this, GeneratedKind.Mixed);
        NoSymbols = new GeneratedPassword(this, GeneratedKind.NoSymbols);
        Words = new GeneratedPassword(this, GeneratedKind.Words);
        Loc.Instance.LanguageChanged += () => OnPropertyChanged(string.Empty);
        LoadOptions(shell.Settings.Generator ?? new GeneratorSettings()); // missing in a hand-edited file
        _loaded = true;
        GenerateAll();
    }

    private bool _loaded;

    /// <summary>The options as the user left them last time, kept within the limits of the controls.</summary>
    private void LoadOptions(GeneratorSettings o)
    {
        WordCount = Math.Clamp(o.WordCount, MinWords, MaxWords);
        WordLanguageIndex = WordListCodes.ToList().IndexOf(o.WordLanguage) is var w and >= 0 ? w : DefaultWordLanguage();
        Separator = Separators.Contains(o.Separator) ? o.Separator : "-";
        Capitalize = o.Capitalize;
        AddDigit = o.AddDigit;
        MixedLength = Math.Clamp(o.MixedLength, MinLength, MaxLength);
        UseUppercase = o.UseUppercase;
        UseLowercase = o.UseLowercase;
        UseDigits = o.UseDigits;
        UseSymbols = o.UseSymbols;
        Symbols = string.IsNullOrEmpty(o.Symbols) ? PasswordGenerator.Symbols : o.Symbols;
        if (!UseUppercase && !UseLowercase && !UseDigits && !UseSymbols) UseLowercase = true;
        UseHex = o.UseHex;
        MixedExcludeLookAlike = o.MixedExcludeLookAlike;
        NoSymbolsLength = Math.Clamp(o.NoSymbolsLength, MinLength, MaxLength);
        NoSymbolsExcludeLookAlike = o.NoSymbolsExcludeLookAlike;
    }

    /// <summary>Every change of an option is saved at once: it holds next time too.</summary>
    protected override void OnPropertyChanged(System.ComponentModel.PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (!_loaded || e.PropertyName is not (nameof(WordCount) or nameof(WordLanguageIndex) or nameof(Separator) or nameof(Capitalize) or nameof(AddDigit) or
                nameof(MixedLength) or nameof(UseUppercase) or nameof(UseLowercase) or nameof(UseDigits) or nameof(UseSymbols) or nameof(Symbols) or
                nameof(UseHex) or nameof(MixedExcludeLookAlike) or nameof(NoSymbolsLength) or nameof(NoSymbolsExcludeLookAlike)))
            return;
        _shell.Settings.Generator = new GeneratorSettings
        {
            WordCount = WordCount, WordLanguage = WordListCodes[Math.Clamp(WordLanguageIndex, 0, WordListCodes.Count - 1)], Separator = Separator, Capitalize = Capitalize, AddDigit = AddDigit,
            MixedLength = MixedLength, UseUppercase = UseUppercase, UseLowercase = UseLowercase, UseDigits = UseDigits,
            UseSymbols = UseSymbols, Symbols = Symbols, UseHex = UseHex, MixedExcludeLookAlike = MixedExcludeLookAlike,
            NoSymbolsLength = NoSymbolsLength, NoSymbolsExcludeLookAlike = NoSymbolsExcludeLookAlike,
        };
        _shell.Settings.Save();
    }

    public GeneratedPassword Mixed { get; }
    public GeneratedPassword NoSymbols { get; }
    public GeneratedPassword Words { get; }
    private IEnumerable<GeneratedPassword> All => [Mixed, NoSymbols, Words];

    // Options: each password has its own.
    public int MinLength => PasswordStrength.RecommendedLength;
    public int MaxLength => 64;

    // "Works almost everywhere": the options of the usual generators
    [ObservableProperty] public partial int MixedLength { get; set; } = 16;
    [ObservableProperty] public partial bool MixedExcludeLookAlike { get; set; }
    [ObservableProperty] public partial bool UseUppercase { get; set; } = true;
    [ObservableProperty] public partial bool UseLowercase { get; set; } = true;
    [ObservableProperty] public partial bool UseDigits { get; set; } = true;
    [ObservableProperty] public partial bool UseSymbols { get; set; } = true;

    /// <summary>The symbols to draw from, editable: some systems refuse some of them.</summary>
    [ObservableProperty] public partial string Symbols { get; set; } = PasswordGenerator.Symbols;

    partial void OnSymbolsChanged(string value)
    {
        if (UseSymbols) Mixed.Generate();
    }

    /// <summary>Back to the usual symbols.</summary>
    [RelayCommand]
    private void ResetSymbols() => Symbols = PasswordGenerator.Symbols;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(KindsEnabled))]
    public partial bool UseHex { get; set; }

    /// <summary>Hexadecimal is a set of its own: the four kinds do not apply.</summary>
    public bool KindsEnabled => !UseHex;

    partial void OnUseUppercaseChanged(bool value) => KeepOneKind(value);
    partial void OnUseLowercaseChanged(bool value) => KeepOneKind(value);
    partial void OnUseDigitsChanged(bool value) => KeepOneKind(value);
    partial void OnUseSymbolsChanged(bool value) => KeepOneKind(value);
    partial void OnUseHexChanged(bool value) => Mixed.Generate();

    /// <summary>At least one kind must stay on: switching off the last one turns lowercase letters back on.</summary>
    private void KeepOneKind(bool value)
    {
        if (!value && !UseUppercase && !UseLowercase && !UseDigits && !UseSymbols) UseLowercase = true;
        else Mixed.Generate();
    }

    /// <summary>The kinds switched on. Symbols count only if at least one usable symbol is left in the box.</summary>
    private CharacterKinds MixedKinds
    {
        get
        {
            var kinds = (UseUppercase ? CharacterKinds.Uppercase : 0) | (UseLowercase ? CharacterKinds.Lowercase : 0) |
                        (UseDigits ? CharacterKinds.Digits : 0) |
                        (UseSymbols && PasswordGenerator.CleanSymbols(Symbols).Length > 0 ? CharacterKinds.Symbols : 0);
            return kinds == CharacterKinds.None ? CharacterKinds.Lowercase : kinds;
        }
    }

    public int MinWords => 4;
    public int MaxWords => 10;
    [ObservableProperty] public partial int WordCount { get; set; } = 6;
    public IReadOnlyList<string> Separators { get; } = ["-", ".", "_", " "];
    [ObservableProperty] public partial string Separator { get; set; } = "-";
    [ObservableProperty] public partial bool Capitalize { get; set; }
    [ObservableProperty] public partial bool AddDigit { get; set; }

    // "Where symbols are not accepted"
    [ObservableProperty] public partial int NoSymbolsLength { get; set; } = 16;
    [ObservableProperty] public partial bool NoSymbolsExcludeLookAlike { get; set; }

    partial void OnMixedLengthChanged(int value) => Mixed.Generate();
    partial void OnMixedExcludeLookAlikeChanged(bool value) => Mixed.Generate();
    partial void OnNoSymbolsLengthChanged(int value) => NoSymbols.Generate();
    partial void OnNoSymbolsExcludeLookAlikeChanged(bool value) => NoSymbols.Generate();
    partial void OnWordCountChanged(int value) => Words.Generate();
    partial void OnSeparatorChanged(string value) => Words.Generate();
    partial void OnCapitalizeChanged(bool value) => Words.Generate();
    partial void OnAddDigitChanged(bool value) => Words.Generate();

    /// <summary>The languages of the word lists. One for now: more will follow.</summary>
    /// <summary>The word lists in the program, by code.</summary>
    public static IReadOnlyList<string> WordListCodes { get; } = ["it", "en", "sr"];

    public IReadOnlyList<string> WordLanguages => WordListCodes.Select(c => Loc.Instance["Generator_WordList_" + c]).ToArray();

    /// <summary>Index in <see cref="WordLanguages"/>. At first the language of the program, when it has a list.</summary>
    [ObservableProperty] public partial int WordLanguageIndex { get; set; }

    partial void OnWordLanguageIndexChanged(int value)
    {
        if (value >= 0) Words.Generate();
    }

    private static int DefaultWordLanguage() =>
        WordListCodes.ToList().IndexOf(Loc.Instance.CurrentCode.Split('-')[0]) is var i and >= 0 ? i : WordListCodes.ToList().IndexOf("en");

    // Leak check, the same for the three
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsChecked), nameof(LeakText))]
    public partial GeneratedLeakState LeakState { get; private set; }

    public bool IsChecked => LeakState == GeneratedLeakState.NotFound;

    public string LeakText => Loc.Instance[LeakState switch
    {
        GeneratedLeakState.NotFound => "Generator_NotLeaked",
        GeneratedLeakState.NotYet => "Generator_NotYet",
        GeneratedLeakState.NotCovered => "Generator_NotCovered",
        GeneratedLeakState.Unavailable => "Generator_Unavailable",
        _ => "Generator_NoDatabase",
    }];

    [RelayCommand]
    private void GenerateAll()
    {
        foreach (var p in All) p.Generate();
    }

    [RelayCommand]
    private void Back() => _shell.ShowCheck();

    /// <summary>The page that explains the NIST rules in plain words, in the language of the program when it exists.</summary>
    [RelayCommand]
    private void OpenRules(string? anchor)
    {
        var page = Loc.Instance.CurrentCode == "it" ? "regole-password.md" : "password-rules.md";
        UiServices.OpenLink($"{RulesBaseUrl}{page}{(string.IsNullOrEmpty(anchor) ? "" : "#" + anchor)}");
    }

    private const string RulesBaseUrl = "https://github.com/stoccothomas/passwordlisted/blob/main/docs/";

    /// <summary>Window minimized or closing: the passwords on screen are replaced by new ones.</summary>
    public void ClearPassword() => GenerateAll();

    /// <summary>
    /// A new password of this kind, checked against the leaked lists before it is shown. One that is in
    /// the lists, or that holds a predictable piece (a date, a keyboard row), is thrown away and drawn again.
    /// </summary>
    internal (string Password, GeneratedLeakState State) Draw(GeneratedKind kind)
    {
        string candidate = "";
        var state = GeneratedLeakState.NotChecked;
        for (var attempt = 0; attempt < 50; attempt++)
        {
            candidate = kind switch
            {
                GeneratedKind.Words => PasswordGenerator.Words(WordList(WordListCodes[Math.Clamp(WordLanguageIndex, 0, WordListCodes.Count - 1)]), WordCount, Separator, Capitalize, AddDigit),
                GeneratedKind.NoSymbols => PasswordGenerator.Characters(NoSymbolsLength, CharacterKinds.All & ~CharacterKinds.Symbols, NoSymbolsExcludeLookAlike),
                _ when UseHex => PasswordGenerator.Hex(MixedLength),
                _ => PasswordGenerator.Characters(MixedLength, MixedKinds, MixedExcludeLookAlike, Symbols),
            };
            if (PasswordPatterns.Find(candidate).Kinds != PatternKind.None) continue;
            state = Lookup(candidate);
            if (state != GeneratedLeakState.NotChecked || !_shell.Db.CanCheck) break;
        }
        return (candidate, state);
    }

    /// <summary>The line under the three tells the least reassuring answer among them.</summary>
    internal void RefreshLeakState()
    {
        var states = All.Select(p => p.State).ToList();
        LeakState = states.Contains(GeneratedLeakState.NotChecked) ? GeneratedLeakState.NotChecked : states.Max();
    }

    private GeneratedLeakState Lookup(string candidate)
    {
        if (!_shell.Db.CanCheck) return GeneratedLeakState.NotChecked;
        try
        {
            return _shell.Db.Check(candidate) switch
            {
                LookupResult.NotFound => _shell.Db.IsDownloading ? GeneratedLeakState.NotYet : GeneratedLeakState.NotFound,
                LookupResult.Found => GeneratedLeakState.NotChecked, // drawn again
                LookupResult.NotYetDownloaded => GeneratedLeakState.NotYet,
                _ => GeneratedLeakState.NotCovered,
            };
        }
        catch (DatabaseUnavailableException)
        {
            return GeneratedLeakState.Unavailable;
        }
    }

    /// <summary>Copies a password. If the user wants the clipboard wiped after a paste, it is wiped 30 seconds after the copy too.</summary>
    internal async Task CopyAsync(GeneratedPassword copied)
    {
        await UiServices.CopyAsync(copied.Password);
        foreach (var p in All) p.Copied = p == copied;
        if (!_shell.Settings.ClearClipboardAfterPaste) return;
        _clipboardTimer?.Cancel();
        var cts = _clipboardTimer = new CancellationTokenSource();
        _ = Task.Delay(TimeSpan.FromSeconds(30), cts.Token).ContinueWith(t =>
        {
            if (!t.IsCanceled) Dispatcher.UIThread.Post(() => _ = UiServices.ClearClipboardAsync());
        }, TaskScheduler.Default);
    }

    private static readonly Dictionary<string, IReadOnlyList<string>> _words = [];

    /// <summary>The words of the passphrases in one language, one per line, embedded in the program.</summary>
    internal static IReadOnlyList<string> WordList(string code)
    {
        lock (_words)
        {
            if (!_words.TryGetValue(code, out var list)) _words[code] = list = Load(code);
            return list;
        }
    }

    private static IReadOnlyList<string> Load(string code)
    {
        using var stream = typeof(GeneratorViewModel).Assembly.GetManifestResourceStream($"Passwordlisted.App.Words.{code}.txt")!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().ToArray();
    }
}

/// <summary>One of the three passwords on screen.</summary>
public partial class GeneratedPassword(GeneratorViewModel owner, GeneratedKind kind) : ObservableObject
{
    public GeneratedKind Kind => kind;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Meets2025), nameof(Meets2004))]
    public partial string Password { get; private set; } = "";

    /// <summary>NIST SP 800-63B-4 (2025): 15 characters that count, and not in the leaked lists (checked).</summary>
    public bool Meets2025 => State == GeneratedLeakState.NotFound &&
                             PasswordPatterns.Find(Password).RemainingLength >= PasswordStrength.RecommendedLength;

    /// <summary>NIST SP 800-63 (2004): uppercase and lowercase letters, digits and symbols, as the check screen judges them.</summary>
    public bool Meets2004 => PasswordStrength.Of(Password).MeetsOldRules;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CopyLabel))]
    public partial bool Copied { get; set; }

    /// <summary>What a screen reader says for the button: "Copiata" after the copy, as on screen.</summary>
    public string CopyLabel => Loc.Instance[Copied ? "Generator_Copied" : "Generator_Copy"];

    [ObservableProperty] public partial bool ShowOptions { get; set; }
    public GeneratedLeakState State { get; private set; }

    [RelayCommand]
    public void Generate()
    {
        Copied = false;
        var (password, state) = owner.Draw(kind);
        State = state;
        Password = password;
        owner.RefreshLeakState();
    }

    [RelayCommand]
    private Task CopyAsync() => owner.CopyAsync(this);
}

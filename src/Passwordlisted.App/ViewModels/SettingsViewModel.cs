// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.ObjectModel;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passwordlisted.App.Services;
using Passwordlisted.Core;

namespace Passwordlisted.App.ViewModels;

public sealed record LanguageOption(string Code, string Name)
{
    public override string ToString() => Name;
}

public partial class SettingsViewModel : ViewModelBase
{
    public const string SourceUrl = "https://github.com/stoccothomas/passwordlisted";
    public const string TechTeamUrl = "https://www.techteam.it/";
    public const string LicenseUrl = "https://www.gnu.org/licenses/gpl-3.0.html";
    public const string HibpUrl = "https://haveibeenpwned.com/Passwords";

    private readonly ShellViewModel _shell;
    private bool _loading;

    public SettingsViewModel(ShellViewModel shell)
    {
        _shell = shell;
        _loading = true;
        BuildLanguages();
        ClearClipboard = shell.Settings.ClearClipboardAfterPaste;
        CheckAtStartup = shell.Settings.CheckUpdatesAtStartup;
        _loading = false;
        Loc.Instance.LanguageChanged += OnLanguageChanged;
        HasNewRelease = shell.NewRelease is not null;
        if (shell.NewRelease is { } r) ProgramUpdateText = Loc.Instance.Format("Settings_Program_NewVersion", r.Version);
        shell.Db.PropertyChanged += (_, _) => RefreshLocation();
    }

    private void RefreshLocation()
    {
        OnPropertyChanged(nameof(DatabasePath));
        OnPropertyChanged(nameof(DatabaseText));
        OnPropertyChanged(nameof(HasDatabase));
        OnPropertyChanged(nameof(IsDownloading));
        OnPropertyChanged(nameof(IsCustomLocation));
        OnPropertyChanged(nameof(IsCopying));
        OnPropertyChanged(nameof(CopyText));
        OnPropertyChanged(nameof(CopyProgress));
        OnPropertyChanged(nameof(LocationText));
    }

    public ObservableCollection<LanguageOption> Languages { get; } = new();

    [ObservableProperty] public partial LanguageOption? SelectedLanguage { get; set; }
    [ObservableProperty] public partial bool ClearClipboard { get; set; }
    [ObservableProperty] public partial bool CheckAtStartup { get; set; }
    [ObservableProperty] public partial string? Message { get; set; }
    [ObservableProperty] public partial string? LocationMessage { get; set; }
    [ObservableProperty] public partial string? ProgramUpdateText { get; set; }
    [ObservableProperty] public partial bool HasNewRelease { get; set; }
    [ObservableProperty] public partial bool IsCheckingProgram { get; set; }

    public string Version => Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.1.0";
    public string VersionText => Loc.Instance.Format("Settings_Version", Version);

    public string DatabaseText
    {
        get
        {
            if (_shell.Db.IsDownloading)
                return Loc.Instance.Format(_shell.Db.State == BuildState.Paused ? "Settings_DatabasePaused" : "Settings_DatabaseDownloading",
                    _shell.Check.Download.PercentText);
            if (_shell.Db.Database is not { } db) return Loc.Instance["Settings_NoDatabase"];
            var date = db.Header.CreatedUtc.ToLocalTime().ToString("d", Loc.Instance.Culture);
            return Loc.Instance.Format("Settings_DatabaseInfo", date, db.FileLength / 1e9);
        }
    }

    public string DatabasePath => AppPaths.DatabasePath;
    public bool HasDatabase => _shell.Db.HasDatabase;
    public bool IsDownloading => _shell.Db.IsDownloading;
    public bool IsCustomLocation => _shell.Db.IsCustomLocation;
    public bool IsCopying => _shell.Db.IsBusyCopying;
    /// <summary>"Copying the database… 42%" while an import, export or move runs.</summary>
    public double CopyProgress => _shell.Db.CopyProgress;
    public string CopyText => Loc.Instance.Format("Copy_Progress", (int)(_shell.Db.CopyProgress * 100));
    public string LocationText => IsCustomLocation ? Loc.Instance["Settings_Location_Custom"] : Loc.Instance["Settings_Location_Local"];

    private void BuildLanguages()
    {
        // Clearing the list empties the ComboBox. The rebuilt options are equal records ("English" stays
        // "English"), so setting the same value again would raise no change and the box would stay empty:
        // go through null first.
        SelectedLanguage = null;
        Languages.Clear();
        Languages.Add(new LanguageOption("", Loc.Instance["Settings_LanguageSystem"]));
        foreach (var l in Loc.Instance.Available) Languages.Add(new LanguageOption(l.Code, l.NativeName));
        SelectedLanguage = Languages.FirstOrDefault(l => l.Code.Equals(_shell.Settings.Language, System.StringComparison.OrdinalIgnoreCase)) ?? Languages[0];
    }

    private void OnLanguageChanged()
    {
        _loading = true;
        BuildLanguages();
        _loading = false;
        OnPropertyChanged(string.Empty);
    }

    partial void OnSelectedLanguageChanged(LanguageOption? value)
    {
        if (_loading || value is null) return;
        _shell.Settings.Language = value.Code;
        _shell.Settings.Save();
        Loc.Instance.SetLanguage(value.Code);
    }

    partial void OnClearClipboardChanged(bool value)
    {
        if (_loading) return;
        _shell.Settings.ClearClipboardAfterPaste = value;
        _shell.Settings.Save();
    }

    partial void OnCheckAtStartupChanged(bool value)
    {
        if (_loading) return;
        _shell.Settings.CheckUpdatesAtStartup = value;
        _shell.Settings.Save();
    }

    [RelayCommand]
    private void Back()
    {
        // Back to the work screen whenever passwords can be checked, also during a download.
        if (_shell.Db.CanCheck) _shell.ShowCheck();
        else _shell.ShowWelcome();
    }

    [RelayCommand] private void CheckUpdates() => _shell.OpenUpdateDialog();

    [RelayCommand] private void Redownload() => _shell.StartDownload();

    [RelayCommand]
    private async Task ImportAsync()
    {
        Message = null;
        var path = await UiServices.PickDatabaseToOpenAsync();
        if (path is null) return;
        var check = await _shell.Db.ImportAsync(path);
        Message = check.Ok ? Loc.Instance["Import_Done"] : DatabaseService.ProblemText(check);
        OnPropertyChanged(nameof(DatabaseText));
    }

    [RelayCommand]
    private async Task ExportAsync()
    {
        Message = null;
        if (!_shell.Db.HasDatabase) return;
        var path = await UiServices.PickDatabaseToSaveAsync();
        if (path is null) return;
        var check = await _shell.Db.ExportAsync(path);
        Message = check.Ok ? Loc.Instance["Export_Done"] : DatabaseService.ProblemText(check);
    }

    [RelayCommand]
    private async Task CheckProgramUpdateAsync()
    {
        IsCheckingProgram = true;
        ProgramUpdateText = Loc.Instance["Settings_Program_Checking"];
        try
        {
            using var cts = new System.Threading.CancellationTokenSource(System.TimeSpan.FromSeconds(30));
            var release = await AppUpdateService.GetNewerReleaseAsync(cts.Token);
            _shell.NewRelease = release;
            HasNewRelease = release is not null;
            ProgramUpdateText = release is null
                ? Loc.Instance.Format("Settings_Program_UpToDate", AppUpdateService.CurrentVersion)
                : Loc.Instance.Format("Settings_Program_NewVersion", release.Version);
        }
        catch (System.Exception)
        {
            ProgramUpdateText = Loc.Instance["Settings_Program_Failed"];
        }
        finally
        {
            IsCheckingProgram = false;
        }
    }

    [RelayCommand] private void OpenNewRelease() => _shell.OpenNewRelease();

    [RelayCommand]
    private async Task UseNetworkDatabaseAsync()
    {
        LocationMessage = null;
        var path = await UiServices.PickDatabaseToOpenAsync("Picker_UseExisting");
        if (path is null) return;
        var check = _shell.Db.UseExistingDatabase(path, _shell.Settings);
        LocationMessage = check.Ok ? Loc.Instance["Settings_Location_Using"] : DatabaseService.ProblemText(check);
    }

    [RelayCommand]
    private async Task MoveToFolderAsync()
    {
        LocationMessage = null;
        var folder = await UiServices.PickFolderAsync();
        if (folder is null) return;
        var check = await _shell.Db.MoveDatabaseToFolderAsync(folder, _shell.Settings);
        LocationMessage = check.Ok ? Loc.Instance["Settings_Location_Moved"] : DatabaseService.ProblemText(check);
    }

    [RelayCommand]
    private void UseLocalDatabase()
    {
        _shell.Db.UseLocalDatabase(_shell.Settings);
        LocationMessage = _shell.Db.HasDatabase ? null : Loc.Instance["Settings_Location_LocalMissing"];
    }

    [RelayCommand] private void OpenSource() => UiServices.OpenLink(SourceUrl);
    [RelayCommand] private void OpenTechTeam() => UiServices.OpenLink(TechTeamUrl);
    [RelayCommand] private void OpenLicense() => UiServices.OpenLink(LicenseUrl);
    [RelayCommand] private void OpenHibp() => UiServices.OpenLink(HibpUrl);
}

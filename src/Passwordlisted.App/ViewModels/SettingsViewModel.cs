// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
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
        EssentialEdition = shell.Settings.MinOccurrences > 1;
        _loading = false;
        Loc.Instance.LanguageChanged += OnLanguageChanged;
    }

    public ObservableCollection<LanguageOption> Languages { get; } = new();

    [ObservableProperty] public partial LanguageOption? SelectedLanguage { get; set; }
    [ObservableProperty] public partial bool ClearClipboard { get; set; }
    [ObservableProperty] public partial bool CheckAtStartup { get; set; }
    [ObservableProperty] public partial bool EssentialEdition { get; set; }
    [ObservableProperty] public partial string? Message { get; set; }

    public string Version => Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.1.0";
    public string VersionText => Loc.Instance.Format("Settings_Version", Version);

    public string DatabaseText
    {
        get
        {
            if (_shell.Db.Database is not { } db) return Loc.Instance["Settings_NoDatabase"];
            var date = db.Header.CreatedUtc.ToLocalTime().ToString("d", Loc.Instance.Culture);
            return Loc.Instance.Format("Settings_DatabaseInfo", date, db.FileLength / 1e9);
        }
    }

    public string DatabasePath => AppPaths.DatabasePath;
    public bool HasDatabase => _shell.Db.HasDatabase;

    private void BuildLanguages()
    {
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

    partial void OnEssentialEditionChanged(bool value)
    {
        if (_loading) return;
        _shell.Settings.MinOccurrences = value ? DatabaseService.EssentialMinOccurrences : 1;
        _shell.Settings.Save();
    }

    [RelayCommand] private void Back() => _shell.ShowCheck();

    [RelayCommand] private void CheckUpdates() => _shell.OpenUpdateDialog();

    [RelayCommand] private void Redownload() => _shell.StartDownload(_shell.Settings.MinOccurrences);

    [RelayCommand]
    private async Task ImportAsync()
    {
        Message = null;
        var path = await UiServices.PickDatabaseToOpenAsync();
        if (path is null) return;
        var error = await _shell.Db.ImportAsync(path);
        Message = error is null ? Loc.Instance["Import_Done"] : Loc.Instance["Import_Invalid"];
        OnPropertyChanged(nameof(DatabaseText));
    }

    [RelayCommand]
    private async Task ExportAsync()
    {
        Message = null;
        if (!_shell.Db.HasDatabase) return;
        var path = await UiServices.PickDatabaseToSaveAsync();
        if (path is null) return;
        await _shell.Db.ExportAsync(path);
        Message = Loc.Instance["Export_Done"];
    }

    [RelayCommand] private void OpenSource() => UiServices.OpenLink(SourceUrl);
    [RelayCommand] private void OpenTechTeam() => UiServices.OpenLink(TechTeamUrl);
    [RelayCommand] private void OpenLicense() => UiServices.OpenLink(LicenseUrl);
    [RelayCommand] private void OpenHibp() => UiServices.OpenLink(HibpUrl);
}

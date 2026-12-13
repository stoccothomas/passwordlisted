// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passwordlisted.App.Services;

namespace Passwordlisted.App.ViewModels;

public partial class WelcomeViewModel : ViewModelBase
{
    private readonly ShellViewModel _shell;

    public WelcomeViewModel(ShellViewModel shell)
    {
        _shell = shell;
        Loc.Instance.LanguageChanged += Refresh;
        shell.Db.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(DatabaseService.IsBusyCopying) or nameof(DatabaseService.CopyProgress))
            {
                OnPropertyChanged(nameof(IsCopying));
                OnPropertyChanged(nameof(CopyProgress));
                OnPropertyChanged(nameof(CopyText));
            }
        };
    }

    [ObservableProperty] public partial string? Error { get; set; }

    /// <summary>The language can be chosen right away, before reading anything else.</summary>
    public IReadOnlyList<LanguageInfo> Languages => Loc.Instance.Available;

    public LanguageInfo? SelectedLanguage
    {
        get => Languages.FirstOrDefault(l => l.Code.Equals(Loc.Instance.CurrentCode, StringComparison.OrdinalIgnoreCase));
        set
        {
            if (value is null || value.Code.Equals(Loc.Instance.CurrentCode, StringComparison.OrdinalIgnoreCase)) return;
            _shell.Settings.Language = value.Code;
            _shell.Settings.Save();
            Loc.Instance.SetLanguage(value.Code);
        }
    }

    public bool HasPartial => _shell.Db.HasPartialDownload;

    /// <summary>A database from 0.3 or earlier is on disk: say why it has to be downloaded again.</summary>
    public bool HasOutdatedDatabase => _shell.Db.HasOutdatedDatabase;

    public string DownloadButtonText => HasPartial ? Loc.Instance["Welcome_Resume"] : Loc.Instance["Welcome_Download"];
    public string Step1Text => Loc.Instance.Format("Welcome_Step1_Text", DatabaseService.DownloadGigabytes);

    private void Refresh()
    {
        OnPropertyChanged(nameof(SelectedLanguage));
        OnPropertyChanged(nameof(DownloadButtonText));
        OnPropertyChanged(nameof(Step1Text));
    }

    /// <summary>The app offers only the complete database; the essential one is only in the command line.</summary>
    [RelayCommand]
    private void Download() => _shell.StartDownload();

    [RelayCommand]
    private async Task ImportAsync()
    {
        Error = null;
        var path = await UiServices.PickDatabaseToOpenAsync();
        if (path is null) return;
        var check = await _shell.Db.ImportAsync(path);
        if (check.Ok) _shell.ShowCheck();
        else Error = DatabaseService.ProblemText(check);
    }

    /// <summary>On a new computer the database may already be in a network share: use it from there, no copy.</summary>
    [RelayCommand]
    private async Task UseNetworkDatabaseAsync()
    {
        Error = null;
        var path = await UiServices.PickDatabaseToOpenAsync("Picker_UseExisting");
        if (path is null) return;
        var check = _shell.Db.UseExistingDatabase(path, _shell.Settings);
        if (check.Ok) _shell.ShowCheck();
        else Error = DatabaseService.ProblemText(check);
    }

    public bool IsCopying => _shell.Db.IsBusyCopying;
    public double CopyProgress => _shell.Db.CopyProgress;
    public string CopyText => Loc.Instance.Format("Copy_Progress", (int)(_shell.Db.CopyProgress * 100));
}

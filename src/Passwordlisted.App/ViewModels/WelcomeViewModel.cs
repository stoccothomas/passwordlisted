// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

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
        IsEssential = shell.Settings.MinOccurrences > 1;
        Loc.Instance.LanguageChanged += Refresh;
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsFull))]
    public partial bool IsEssential { get; set; }

    [ObservableProperty] public partial string? Error { get; set; }

    public bool IsFull
    {
        get => !IsEssential;
        set => IsEssential = !value;
    }

    public bool HasPartial => _shell.Db.HasPartialDownload;

    public string DownloadButtonText => HasPartial ? Loc.Instance["Welcome_Resume"] : Loc.Instance["Welcome_Download"];
    public string FullSize => Loc.Instance.Format("Edition_Size", DatabaseService.FullEditionGigabytes);
    public string EssentialSize => Loc.Instance.Format("Edition_Size", DatabaseService.EssentialEditionGigabytes);
    public string Step1Text => Loc.Instance.Format("Welcome_Step1_Text", DatabaseService.DownloadGigabytes);

    private void Refresh()
    {
        OnPropertyChanged(nameof(DownloadButtonText));
        OnPropertyChanged(nameof(FullSize));
        OnPropertyChanged(nameof(EssentialSize));
        OnPropertyChanged(nameof(Step1Text));
    }

    [RelayCommand]
    private void Download() =>
        _shell.StartDownload(IsEssential ? DatabaseService.EssentialMinOccurrences : 1);

    [RelayCommand]
    private async Task ImportAsync()
    {
        Error = null;
        var path = await UiServices.PickDatabaseToOpenAsync();
        if (path is null) return;
        var error = await _shell.Db.ImportAsync(path);
        if (error is null) _shell.ShowCheck();
        else Error = Loc.Instance["Import_Invalid"];
    }
}

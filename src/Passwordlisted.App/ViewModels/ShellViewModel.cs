// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using Passwordlisted.App.Services;

namespace Passwordlisted.App.ViewModels;

public partial class ShellViewModel : ViewModelBase
{
    public AppSettings Settings { get; }
    public DatabaseService Db => DatabaseService.Instance;

    [ObservableProperty] public partial ViewModelBase CurrentPage { get; set; }
    [ObservableProperty] public partial UpdateDialogViewModel? Dialog { get; set; }
    /// <summary>A newer program version, when the user looked for one (or enabled the startup check).</summary>
    [ObservableProperty] public partial AppRelease? NewRelease { get; set; }

    private CheckViewModel? _check;
    private GeneratorViewModel? _generator;

    public ShellViewModel()
    {
        Settings = AppSettings.Load();
        Loc.Instance.SetLanguage(Settings.Language);
        Db.Initialize();
        CurrentPage = Db.HasDatabase || Db.IsDownloading ? Check : new WelcomeViewModel(this);
    }

    public CheckViewModel Check => _check ??= new CheckViewModel(this);

    public void ShowWelcome() => CurrentPage = new WelcomeViewModel(this);
    public void ShowCheck() => CurrentPage = Check;
    public void ShowSettings() => CurrentPage = new SettingsViewModel(this);
    public void ShowGenerator() => CurrentPage = _generator ??= new GeneratorViewModel(this);

    /// <summary>The app always downloads the complete database. The essential one (fewer passwords) is only in the command line.</summary>
    public void StartDownload()
    {
        // No separate download screen: the work screen opens at once, with a progress bar on top.
        ShowCheck();
        _ = Db.StartBuildAsync();
    }

    public void OpenUpdateDialog(bool? alreadyKnownAvailable = null) =>
        Dialog = new UpdateDialogViewModel(this, alreadyKnownAvailable);

    public void CloseDialog()
    {
        Dialog?.Cancel();
        Dialog = null;
    }

    /// <summary>Runs once the window is shown. Uses the network only if the user enabled it.</summary>
    public async Task OnStartedAsync()
    {
        if (!Settings.CheckUpdatesAtStartup) return;
        try
        {
            using var cts = new CancellationTokenSource(System.TimeSpan.FromSeconds(30));
            NewRelease = await AppUpdateService.GetNewerReleaseAsync(cts.Token);
        }
        catch (System.Exception)
        {
            // Offline or blocked: stay quiet, the user did not ask right now.
        }
        if (!Db.HasDatabase || Db.State == BuildState.Running) return;
        try
        {
            using var cts = new CancellationTokenSource(System.TimeSpan.FromSeconds(30));
            if (await Db.CheckForUpdateAsync(cts.Token) && Dialog is null) OpenUpdateDialog(true);
        }
        catch (System.Exception)
        {
        }
    }

    /// <summary>Wipes anything sensitive held in memory by the pages (window minimized or closing).</summary>
    public void ClearSensitive()
    {
        _check?.ClearPassword();
        _generator?.ClearPassword();
    }

    public void OpenNewRelease() => UiServices.OpenLink(NewRelease?.Url ?? AppUpdateService.ReleasesPage);
}

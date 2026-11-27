// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passwordlisted.App.Services;

namespace Passwordlisted.App.ViewModels;

public enum UpdateDialogState { Checking, Available, UpToDate, Failed }

public partial class UpdateDialogViewModel : ViewModelBase
{
    private readonly ShellViewModel _shell;
    private readonly CancellationTokenSource _cts = new();

    public UpdateDialogViewModel(ShellViewModel shell, bool? alreadyKnownAvailable)
    {
        _shell = shell;
        if (alreadyKnownAvailable is true) State = UpdateDialogState.Available;
        else _ = RunCheckAsync();
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsChecking), nameof(IsAvailable), nameof(IsUpToDate), nameof(IsFailed), nameof(ShowClose), nameof(Title), nameof(Text))]
    public partial UpdateDialogState State { get; set; }

    public bool IsChecking => State == UpdateDialogState.Checking;
    public bool IsAvailable => State == UpdateDialogState.Available;
    public bool IsUpToDate => State == UpdateDialogState.UpToDate;
    public bool IsFailed => State == UpdateDialogState.Failed;
    public bool ShowClose => IsUpToDate || IsFailed;

    public string Title => Loc.Instance[State switch
    {
        UpdateDialogState.Checking => "Update_Checking_Title",
        UpdateDialogState.Available => "Update_Available_Title",
        UpdateDialogState.UpToDate => "Update_UpToDate_Title",
        _ => "Update_Failed_Title",
    }];

    public string Text => State switch
    {
        UpdateDialogState.Checking => Loc.Instance["Update_Checking_Text"],
        UpdateDialogState.Available => Loc.Instance.Format("Update_Available_Text", DatabaseService.DownloadGigabytes),
        UpdateDialogState.UpToDate => Loc.Instance["Update_UpToDate_Text"],
        _ => Loc.Instance["Update_Failed_Text"],
    };

    public string CurrentDate => _shell.Db.Database?.Header.CreatedUtc.ToLocalTime().ToString("d", Loc.Instance.Culture) ?? "";

    private async Task RunCheckAsync()
    {
        State = UpdateDialogState.Checking;
        try
        {
            var available = await _shell.Db.CheckForUpdateAsync(_cts.Token);
            State = available ? UpdateDialogState.Available : UpdateDialogState.UpToDate;
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
            State = UpdateDialogState.Failed;
        }
    }

    [RelayCommand]
    private Task Retry() => RunCheckAsync();

    [RelayCommand]
    private void UpdateNow()
    {
        var min = _shell.Db.Database?.Header.MinOccurrences ?? _shell.Settings.MinOccurrences;
        _shell.CloseDialog();
        _shell.StartDownload(min);
    }

    [RelayCommand]
    private void Close() => _shell.CloseDialog();

    public void Cancel() => _cts.Cancel();
}

// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.Threading;
using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Passwordlisted.App.Services;
using Passwordlisted.App.ViewModels;

namespace Passwordlisted.App.Views;

public partial class CheckView : UserControl
{
    private CancellationTokenSource? _clipboardTimer;

    public CheckView()
    {
        InitializeComponent();
        PasswordBox.PastingFromClipboard += OnPaste;
    }

    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        PasswordBox.Focus();
    }

    /// <summary>A pasted password stays in the clipboard: wipe it after 30 seconds if the user wants.</summary>
    private void OnPaste(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not CheckViewModel { ClearClipboardAfterPaste: true }) return;
        _clipboardTimer?.Cancel();
        var cts = _clipboardTimer = new CancellationTokenSource();
        _ = Task.Delay(TimeSpan.FromSeconds(30), cts.Token).ContinueWith(t =>
        {
            if (!t.IsCanceled) Dispatcher.UIThread.Post(() => _ = UiServices.ClearClipboardAsync());
        }, TaskScheduler.Default);
    }
}

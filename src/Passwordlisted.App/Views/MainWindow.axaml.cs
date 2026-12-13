// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using Avalonia;
using Avalonia.Controls;
using Passwordlisted.App.Services;
using Passwordlisted.App.ViewModels;

namespace Passwordlisted.App.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        UiServices.TopLevel = this;
        Opened += async (_, _) =>
        {
            if (DataContext is ShellViewModel vm) await vm.OnStartedAsync();
        };
        Closing += (_, _) => (DataContext as ShellViewModel)?.ClearSensitive();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        // Minimized: nobody is looking at the password any more, wipe it.
        if (change.Property == WindowStateProperty && WindowState == WindowState.Minimized)
            (DataContext as ShellViewModel)?.ClearSensitive();
    }
}

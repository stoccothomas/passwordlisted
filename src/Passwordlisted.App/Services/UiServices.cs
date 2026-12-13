// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Platform.Storage;

namespace Passwordlisted.App.Services;

/// <summary>Small bridge from view models to the window: file pickers, links, clipboard.</summary>
public static class UiServices
{
    public static TopLevel? TopLevel { get; set; }

    private static FilePickerFileType DatabaseType => new(Loc.Instance["FileType_Database"]) { Patterns = ["*.pwld"] };

    public static async Task<string?> PickDatabaseToOpenAsync(string titleKey = "Picker_Import")
    {
        if (TopLevel?.StorageProvider is not { CanOpen: true } sp) return null;
        var files = await sp.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = Loc.Instance[titleKey],
            AllowMultiple = false,
            FileTypeFilter = [DatabaseType],
        });
        return files.FirstOrDefault()?.TryGetLocalPath();
    }

    public static async Task<string?> PickDatabaseToSaveAsync()
    {
        if (TopLevel?.StorageProvider is not { CanSave: true } sp) return null;
        var file = await sp.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = Loc.Instance["Picker_Export"],
            SuggestedFileName = "passwords.pwld",
            DefaultExtension = "pwld",
            FileTypeChoices = [DatabaseType],
        });
        return file?.TryGetLocalPath();
    }

    public static async Task<string?> PickFolderAsync()
    {
        if (TopLevel?.StorageProvider is not { CanPickFolder: true } sp) return null;
        var folders = await sp.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = Loc.Instance["Picker_Folder"],
            AllowMultiple = false,
        });
        return folders.FirstOrDefault()?.TryGetLocalPath();
    }

    public static void OpenLink(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
        }
    }

    public static async Task CopyAsync(string text)
    {
        if (TopLevel?.Clipboard is { } clipboard)
        {
            try { await clipboard.SetTextAsync(text); } catch (Exception) { /* clipboard owned by another app */ }
        }
    }

    public static async Task ClearClipboardAsync()
    {
        if (TopLevel?.Clipboard is { } clipboard)
        {
            try { await clipboard.ClearAsync(); } catch (Exception) { /* clipboard owned by another app */ }
        }
    }
}

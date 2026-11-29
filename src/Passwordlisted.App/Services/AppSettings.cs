// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.IO;
using System.Text.Json;
using Passwordlisted.Core;

namespace Passwordlisted.App.Services;

/// <summary>User preferences. No password, hash or check history is ever stored.</summary>
public sealed class AppSettings
{
    /// <summary>Empty = follow the operating system.</summary>
    public string Language { get; set; } = "";
    public bool ClearClipboardAfterPaste { get; set; } = true;
    public bool CheckUpdatesAtStartup { get; set; }
    /// <summary>The check also looks for simpler forms of the password (without added digits or symbols, letters
    /// instead of look-alike symbols). Off by default: the answer is about the password as typed.</summary>
    public bool SearchVariants { get; set; }
    /// <summary>Edition chosen for the next download: 1 = every leaked password, 10 = seen at least 10 times.</summary>
    public int MinOccurrences { get; set; } = 1;
    /// <summary>Database file in another place, for example a network share. Empty = this computer's data folder.</summary>
    public string DatabasePath { get; set; } = "";

    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(AppPaths.SettingsPath))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(AppPaths.SettingsPath)) ?? new AppSettings();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
        }
        return new AppSettings();
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(AppPaths.DataDirectory);
            var tmp = AppPaths.SettingsPath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
            File.Move(tmp, AppPaths.SettingsPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}

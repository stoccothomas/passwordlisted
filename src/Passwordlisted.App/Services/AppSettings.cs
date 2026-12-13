// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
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
    /// <summary>Edition chosen for the next download: 1 = every leaked password, 10 = seen at least 10 times.</summary>
    public int MinOccurrences { get; set; } = 1;
    /// <summary>Database file in another place, for example a network share. Empty = this computer's data folder.</summary>
    public string DatabasePath { get; set; } = "";
    /// <summary>The options of the password generator, as the user left them. Never a generated password.</summary>
    public GeneratorSettings Generator { get; set; } = new();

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

/// <summary>The options of the three generated passwords.</summary>
public sealed class GeneratorSettings
{
    public int WordCount { get; set; } = 6;
    /// <summary>Language of the words. Empty = the language of the program, when it has a list.</summary>
    public string WordLanguage { get; set; } = "";
    public string Separator { get; set; } = "-";
    public bool Capitalize { get; set; }
    public bool AddDigit { get; set; }

    public int MixedLength { get; set; } = 16;
    public bool UseUppercase { get; set; } = true;
    public bool UseLowercase { get; set; } = true;
    public bool UseDigits { get; set; } = true;
    public bool UseSymbols { get; set; } = true;
    public string Symbols { get; set; } = PasswordGenerator.Symbols;
    public bool UseHex { get; set; }
    public bool MixedExcludeLookAlike { get; set; }

    public int NoSymbolsLength { get; set; } = 16;
    public bool NoSymbolsExcludeLookAlike { get; set; }
}

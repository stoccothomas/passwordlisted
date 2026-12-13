// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json;

namespace Passwordlisted.Core;

/// <summary>
/// Where the app and the command line keep their data. Both use the same settings and database.
/// The database can live elsewhere, for example in a network share used by several computers:
/// PASSWORDLISTED_DB, then the "DatabasePath" setting, then the default folder.
/// </summary>
public static class AppPaths
{
    private static string? _databasePath;

    /// <summary>Override with the PASSWORDLISTED_DATA environment variable.</summary>
    public static string DataDirectory { get; } = Environment.GetEnvironmentVariable("PASSWORDLISTED_DATA")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Passwordlisted");

    public static string SettingsPath => Path.Combine(DataDirectory, "settings.json");
    public static string DefaultDatabasePath => Path.Combine(DataDirectory, "passwords.pwld");

    public static string DatabasePath => _databasePath ??= Resolve();

    public static bool IsCustomDatabasePath => !string.Equals(
        Path.GetFullPath(DatabasePath), Path.GetFullPath(DefaultDatabasePath), StringComparison.OrdinalIgnoreCase);

    /// <summary>Used by the app when the user picks another location (null = back to the default).</summary>
    public static void SetDatabasePath(string? path) => _databasePath = string.IsNullOrWhiteSpace(path) ? DefaultDatabasePath : path;

    private static string Resolve()
    {
        if (Environment.GetEnvironmentVariable("PASSWORDLISTED_DB") is { Length: > 0 } env) return env;
        try
        {
            if (File.Exists(SettingsPath))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(SettingsPath));
                if (doc.RootElement.TryGetProperty("DatabasePath", out var p) && p.GetString() is { Length: > 0 } configured)
                    return configured;
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
        }
        return DefaultDatabasePath;
    }
}

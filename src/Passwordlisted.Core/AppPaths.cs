// Passwordlisted - offline password leak checker
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Passwordlisted.Core;

/// <summary>Where the app and the command line keep their data. Both use the same database.</summary>
public static class AppPaths
{
    /// <summary>Override with the PASSWORDLISTED_DATA environment variable.</summary>
    public static string DataDirectory { get; } = Environment.GetEnvironmentVariable("PASSWORDLISTED_DATA")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Passwordlisted");

    public static string DatabasePath => Path.Combine(DataDirectory, "passwords.pwld");
    public static string SettingsPath => Path.Combine(DataDirectory, "settings.json");
}

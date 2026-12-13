// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Passwordlisted.App.Services;

public sealed record AppRelease(Version Version, string Url);

/// <summary>
/// Looks for a newer version of the program among the GitHub releases. It only tells the user and
/// lets the browser download the file for this system: the program never replaces itself, because an unsigned self-updater
/// would let anyone who controls the download swap in a modified program.
/// </summary>
public static class AppUpdateService
{
    public const string LatestReleaseApi = "https://api.github.com/repos/stoccothomas/passwordlisted/releases/latest";
    public const string ReleasesPage = "https://github.com/stoccothomas/passwordlisted/releases";

    public static Version CurrentVersion { get; } =
        Assembly.GetExecutingAssembly().GetName().Version is { } v ? new Version(v.Major, v.Minor, Math.Max(0, v.Build)) : new Version(0, 1, 0);

    /// <summary>Name of the release file for this system (see packaging/package.sh).</summary>
    public static string PackageForThisSystem =>
        OperatingSystem.IsWindows() ? "Passwordlisted-Windows.exe"
        : OperatingSystem.IsMacOS() ? (RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "Passwordlisted-macOS-AppleSilicon.zip" : "Passwordlisted-macOS-Intel.zip")
        : "Passwordlisted-Linux.tar.gz";

    /// <summary>The latest release if it is newer than this program, otherwise null.</summary>
    public static async Task<AppRelease?> GetNewerReleaseAsync(CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Passwordlisted", CurrentVersion.ToString()));
        http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        using var response = await http.GetAsync(LatestReleaseApi, ct);
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound) return null; // no release published yet
        response.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        var tag = doc.RootElement.GetProperty("tag_name").GetString() ?? "";
        var url = doc.RootElement.TryGetProperty("html_url", out var u) ? u.GetString() ?? ReleasesPage : ReleasesPage;
        // "Download it" downloads the file for this system; the release page only if it is missing.
        if (doc.RootElement.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
        {
            foreach (var asset in assets.EnumerateArray())
            {
                if (asset.TryGetProperty("name", out var n) && n.GetString() == PackageForThisSystem &&
                    asset.TryGetProperty("browser_download_url", out var d) && d.GetString() is { Length: > 0 } direct)
                    url = direct;
            }
        }
        if (!Version.TryParse(tag.TrimStart('v', 'V'), out var latest)) return null;
        latest = new Version(latest.Major, latest.Minor, Math.Max(0, latest.Build));
        return latest > CurrentVersion ? new AppRelease(latest, url) : null;
    }
}

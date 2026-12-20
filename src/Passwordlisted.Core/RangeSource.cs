// Passwordlisted - offline password leak checker
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Net;

namespace Passwordlisted.Core;

/// <summary>Where the hash ranges come from. Only used to build or update the database.</summary>
public interface IRangeSource
{
    /// <summary>
    /// Returns the sorted, de-duplicated fingerprints of one bucket, keeping only hashes seen at least
    /// <paramref name="minOccurrences"/> times, and the bytes received.
    /// </summary>
    Task<(uint[] Fingerprints, long Bytes)> GetBucketAsync(int prefix, int minOccurrences, CancellationToken ct);
}

/// <summary>
/// Pwned Passwords range API by Have I Been Pwned (https://haveibeenpwned.com/Passwords),
/// data licensed CC BY 4.0, NTLM hashes. Only the 5-character prefix of a hash bucket is ever sent:
/// never a password, never a full hash.
/// </summary>
public sealed class PwnedPasswordsRangeSource : IRangeSource, IDisposable
{
    public const string BaseUrl = "https://api.pwnedpasswords.com/range/";

    /// <summary>The NTLM range of a bucket: the same passwords as the SHA-1 ranges, hashed as Windows does.</summary>
    public static string RangeUrl(int prefix) => BaseUrl + PasswordHash.FormatPrefix(prefix) + "?mode=ntlm";
    private readonly HttpClient _http;
    private readonly bool _ownsClient;

    /// <param name="userAgent">How the program that asks names itself, as Have I Been Pwned requires ("Name/1.0 (+site)").</param>
    public PwnedPasswordsRangeSource(HttpClient? http = null, string? userAgent = null)
    {
        _ownsClient = http is null;
        _http = http ?? CreateClient(userAgent);
    }

    public static HttpClient CreateClient(string? userAgent = null)
    {
        var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            MaxConnectionsPerServer = 64,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(userAgent ?? "Passwordlisted/0.1 (+https://github.com/stoccothomas/passwordlisted)");
        return client;
    }

    public async Task<(uint[] Fingerprints, long Bytes)> GetBucketAsync(int prefix, int minOccurrences, CancellationToken ct)
    {
        var url = RangeUrl(prefix);
        Exception? last = null;
        for (var attempt = 0; attempt < 6; attempt++)
        {
            try
            {
                using var response = await _http.GetAsync(url, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);
                if ((int)response.StatusCode == 429 || (int)response.StatusCode >= 500)
                {
                    last = new HttpRequestException($"HTTP {(int)response.StatusCode}");
                }
                else
                {
                    response.EnsureSuccessStatusCode();
                    var body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    var wire = response.Content.Headers.ContentLength ?? body.Length;
                    return (RangeParser.Parse(body, minOccurrences), wire);
                }
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
            {
                last = ex;
            }
            await Task.Delay(TimeSpan.FromMilliseconds(500 * Math.Pow(2, attempt)), ct).ConfigureAwait(false);
        }
        throw new HttpRequestException($"Range {PasswordHash.FormatPrefix(prefix)} failed after retries", last);
    }

    public void Dispose()
    {
        if (_ownsClient) _http.Dispose();
    }
}

public static class RangeParser
{
    /// <summary>
    /// Parses a range response ("SUFFIX:COUNT" per line). Lines with count 0 are padding and skipped,
    /// as are hashes seen fewer than <paramref name="minOccurrences"/> times.
    /// Returns sorted, de-duplicated 32-bit fingerprints.
    /// </summary>
    public static uint[] Parse(string body, int minOccurrences = 1)
    {
        var list = new List<uint>(1200);
        foreach (var raw in body.AsSpan().EnumerateLines())
        {
            var line = raw.Trim();
            if (line.IsEmpty) continue;
            var colon = line.IndexOf(':');
            if (colon < 8) throw new FormatException("Malformed range line");
            if (!long.TryParse(line[(colon + 1)..], out var count)) throw new FormatException("Malformed count");
            if (count < 1 || count < minOccurrences) continue;
            list.Add(PasswordHash.FingerprintFromSuffix(line[..colon]));
        }
        list.Sort();
        var write = 0;
        for (var i = 0; i < list.Count; i++)
        {
            if (write == 0 || list[i] != list[write - 1]) list[write++] = list[i];
        }
        return list.GetRange(0, write).ToArray();
    }
}

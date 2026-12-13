// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json;
using Passwordlisted.Core;

/// <summary>
/// The audit-ntlm command: checks the NT hashes of the accounts of an Active Directory, offline.
/// The hashes are read from standard input and never printed or written anywhere: an NT hash can be
/// used to sign in as the account (pass-the-hash), so it is as secret as the password.
/// </summary>
internal static class Auditor
{
    private const int ExitClean = 0, ExitLeaked = 1, ExitError = 2, ExitNotCovered = 3;

    public static int Run(LeakDatabase db, IEnumerable<string> lines, TextWriter output, TextWriter log, bool json, bool quiet)
    {
        var entries = AccountAudit.Run(db, lines);
        int Count(AccountResult result) => entries.Count(e => e.Result == result);

        if (!quiet)
        {
            foreach (var e in entries)
            {
                var account = e.Account.Length > 0 ? e.Account : $"line {e.LineNumber}";
                var result = e.Result switch
                {
                    AccountResult.Leaked => "leaked",
                    AccountResult.NotFound => "not-found",
                    AccountResult.EmptyPassword => "empty",
                    AccountResult.NoHash => "no-hash",
                    AccountResult.Invalid => "invalid",
                    _ => "not-covered",
                };
                if (e.Result == AccountResult.Invalid)
                    log.WriteLine($"passwordlisted: line {e.LineNumber} is not an account with an NT hash, not checked");
                output.WriteLine(json
                    ? JsonSerializer.Serialize(new { account, result, samePasswordGroup = e.SamePasswordGroup })
                    : e.SamePasswordGroup is { } group ? $"{account}\t{result}\tsame-password-{group}" : $"{account}\t{result}");
            }
            output.Flush();

            var invalid = Count(AccountResult.Invalid);
            var notCovered = Count(AccountResult.NotCovered);
            log.WriteLine($"passwordlisted: {entries.Count - invalid} accounts: {Count(AccountResult.Leaked)} leaked, " +
                          $"{Count(AccountResult.EmptyPassword)} with an empty password, {Count(AccountResult.NotFound)} not found, " +
                          $"{Count(AccountResult.NoHash)} without a hash" +
                          (notCovered > 0 ? $", {notCovered} not covered by this database" : "") +
                          (invalid > 0 ? $". Lines not read: {invalid}" : ""));
            var sharing = entries.Count(e => e.SamePasswordGroup is not null);
            if (sharing > 0)
                log.WriteLine($"passwordlisted: {sharing} accounts share their password with another one " +
                              $"(groups: {entries.Max(e => e.SamePasswordGroup ?? 0)})");
        }
        return Count(AccountResult.Leaked) + Count(AccountResult.EmptyPassword) > 0 ? ExitLeaked
            : Count(AccountResult.Invalid) > 0 ? ExitError
            : Count(AccountResult.NotCovered) > 0 ? ExitNotCovered
            : ExitClean;
    }
}

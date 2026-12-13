// Passwordlisted - offline password leak checker
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;

namespace Passwordlisted.Core;

public enum AccountHashKind
{
    /// <summary>The line carries an NT hash.</summary>
    Hash,
    /// <summary>The account has no NT hash ("NO NT-HASH..." in a pwdump file, or nothing after the name).</summary>
    NoHash,
    /// <summary>The line is not in one of the known formats.</summary>
    Invalid,
}

/// <summary>
/// One line of a list of NT hashes exported from Active Directory. Formats read (the names are the
/// export formats of DSInternals):
/// <code>
/// name:rid:LM-hash:NT-hash:::    PWDump
/// name:NT-hash                   HashcatNT
/// name:$NT$NT-hash               JohnNT
/// NT-hash                        NTHash
/// </code>
/// The NT hash is the NTLM hash the database is made of, so it is looked up as it is: the password
/// behind it is never known.
/// </summary>
public readonly record struct AccountHash(AccountHashKind Kind, string Account, UInt128 Hash)
{
    /// <summary>NT hash of the empty password.</summary>
    public static readonly UInt128 EmptyPassword = UInt128.Parse("31D6CFE0D16AE931B73C59D7E0C089C0", System.Globalization.NumberStyles.HexNumber);

    public bool IsEmptyPassword => Kind == AccountHashKind.Hash && Hash == EmptyPassword;

    public static AccountHash Parse(string line)
    {
        ArgumentNullException.ThrowIfNull(line);
        var parts = line.Trim().Split(':');
        string account, field;
        switch (parts.Length)
        {
            case 1: account = ""; field = parts[0]; break;
            case 2: account = parts[0]; field = parts[1]; break;
            case >= 4: account = parts[0]; field = parts[3]; break;
            default: return new AccountHash(AccountHashKind.Invalid, parts[0], default);
        }
        if (field.StartsWith("$NT$", StringComparison.OrdinalIgnoreCase)) field = field[4..];
        if (account.Length > 0 && (field.Length == 0 || field.StartsWith("NO ", StringComparison.OrdinalIgnoreCase)))
            return new AccountHash(AccountHashKind.NoHash, account, default);

        Span<byte> hash = stackalloc byte[16];
        if (field.Length != 32 || Convert.FromHexString(field, hash, out _, out _) != System.Buffers.OperationStatus.Done)
            return new AccountHash(AccountHashKind.Invalid, account, default);
        var value = BinaryPrimitives.ReadUInt128BigEndian(hash);
        hash.Clear();
        return new AccountHash(AccountHashKind.Hash, account, value);
    }

    public PasswordHash ToPasswordHash()
    {
        Span<byte> hash = stackalloc byte[16];
        BinaryPrimitives.WriteUInt128BigEndian(hash, Hash);
        var result = PasswordHash.FromHash(hash);
        hash.Clear();
        return result;
    }
}

public enum AccountResult
{
    /// <summary>The password of the account is in the leaked lists.</summary>
    Leaked,
    NotFound,
    /// <summary>The account has an empty password.</summary>
    EmptyPassword,
    /// <summary>The account has no NT hash to check.</summary>
    NoHash,
    /// <summary>The line could not be read, nothing was checked.</summary>
    Invalid,
    /// <summary>Partial test database: the hash falls outside the part it covers.</summary>
    NotCovered,
}

/// <summary>
/// The answer for one account. <paramref name="SamePasswordGroup"/> is a number, from 1, shared by
/// the accounts that have the same hash and therefore the same password; null when no other account has it.
/// </summary>
public readonly record struct AccountAuditEntry(int LineNumber, string Account, AccountResult Result, int? SamePasswordGroup);

/// <summary>
/// Checks the NT hashes of the accounts of an Active Directory against the database, offline.
/// Nothing is written anywhere and the entries returned do not contain the hashes.
/// </summary>
public static class AccountAudit
{
    /// <summary>Checks a list of accounts, one per line (see <see cref="AccountHash"/>). Blank lines are skipped.</summary>
    public static List<AccountAuditEntry> Run(LeakDatabase db, IEnumerable<string> lines)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(lines);
        var read = new List<(int LineNumber, AccountHash Line, AccountResult Result)>();
        var uses = new Dictionary<UInt128, int>();
        var lineNumber = 0;
        foreach (var text in lines)
        {
            lineNumber++;
            if (string.IsNullOrWhiteSpace(text)) continue; // PowerShell adds blank lines around the list
            var line = AccountHash.Parse(text);
            var result = line.Kind switch
            {
                AccountHashKind.Invalid => AccountResult.Invalid,
                AccountHashKind.NoHash => AccountResult.NoHash,
                _ when line.IsEmptyPassword => AccountResult.EmptyPassword,
                _ => db.Check(line.ToPasswordHash()) switch
                {
                    LookupResult.Found => AccountResult.Leaked,
                    LookupResult.NotFound => AccountResult.NotFound,
                    _ => AccountResult.NotCovered,
                },
            };
            if (line.Kind == AccountHashKind.Hash) uses[line.Hash] = uses.GetValueOrDefault(line.Hash) + 1;
            read.Add((lineNumber, line, result));
        }

        var groups = new Dictionary<UInt128, int>();
        var entries = new List<AccountAuditEntry>(read.Count);
        foreach (var (number, line, result) in read)
        {
            int? group = null;
            if (line.Kind == AccountHashKind.Hash && uses[line.Hash] > 1)
            {
                if (!groups.TryGetValue(line.Hash, out var g)) groups[line.Hash] = g = groups.Count + 1;
                group = g;
            }
            entries.Add(new AccountAuditEntry(number, line.Account, result, group));
        }
        return entries;
    }
}

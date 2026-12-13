<img src="src/Passwordlisted.App/Assets/passwordlisted.svg" width="96" alt="Passwordlisted logo: password dots and an unplugged plug">

# Passwordlisted

**Offline password leak checker.** Find out whether a password is in the lists of stolen passwords,
without sending it to anyone.

Passwordlisted downloads the [Pwned Passwords](https://haveibeenpwned.com/Passwords) database by
Have I Been Pwned once, compresses it on your computer, and from then on checks passwords
**entirely offline**. Unplug the network and it still works: that is the whole point.

*Original project by TECH.TEAM Informatica - Stocco Thomas.*

## Why

*From the author, Stocco Thomas:*

> The people behind Have I Been Pwned have done wonderful work. But typing a password into a
> website to check it teaches the world a bad lesson.
>
> When it comes to security, we have to learn to trust no one.
>
> That is why I decided to build Passwordlisted. It is a simple program that does everything
> locally: your password never leaves your computer. In exchange it asks for a little time to set
> up and some disk space for the password archive (I did my best to make it compact).
>
> You can use it from the desktop interface, or from the command line to automate checks on your
> passwords.
>
> I made it open source so that you have full control over what the application does. And free,
> because security should not be a privilege of the few.

*Italiano:* [README.it.md](README.it.md)

## Features

- Desktop app for Windows, macOS and Linux ([Avalonia](https://avaloniaui.net/), .NET 10).
- Strength check in the app, apart from the leak check and live while you type, in two panels:
  - **2025 rules** ([NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), July 2025):
    weak, fair or strong by length, at least 15 characters once sequences (abcd, 123), keyboard
    runs (qwerty), repeats and dates are left out. A leaked password is weak, and so is one
    whose simple form has leaked (`Password2024!` and `P@ssw0rd` become `Password`);
  - **2004 rules** ([NIST SP 800-63](https://csrc.nist.gov/pubs/sp/800/63/upd1/final), September 2004,
    Appendix A), still enforced by many systems: uppercase and lowercase letters, numbers, symbols, 8 characters. Not a measure of strength: only whether such a system will accept it.
- When the password as typed is not in the lists, the app also looks up its simple form
  (`Password2024!` and `P@ssw0rd` become `Password`) and says whether it is in the lists. For a pattern
  of your own, use the [advanced search](#advanced-search).
- Password generator in the app: three new passwords at once, one per situation, each checked
  against the leaked lists before it is shown. Random words, easy to remember (Italian, English or
  Serbian lists); letters, digits and symbols, with the symbols you choose; letters and digits only,
  for systems that refuse symbols. Each one shows the NIST rules it meets; a click on the tick opens
  [the rules in plain words](docs/password-rules.md). The options are kept for the next time, the
  passwords never.
- Command line for scripts (`passwordlisted check`), sharing the same database.
- Advanced search (`passwordlisted-search`, a separate program): every password that fits a
  pattern, such as `juventus\d*` (juventus followed by up to 5 digits), tried offline. See
  [Advanced search](#advanced-search).
- Check of an Active Directory domain (`passwordlisted audit-ntlm`): which accounts have a leaked
  password, without knowing any password. See [Active Directory](#active-directory).
- Two editions of the database:
  - **Complete**: every leaked password, about 2 billion, about **5.9 GB** on disk;
  - **Essential**: passwords seen at least 10 times, about **1.5 GB**. Command line only (`passwordlisted download --essential`); the app downloads the complete one.
  Both need about **34 GB** of download, once.
- Resumable download: pause, close, continue later. An update deletes the old database first, so it never needs space for two copies.
- Updates only when you ask. "Check for updates at startup" is off by default.
- Export the database to a USB drive and import it on a computer that never goes online.
- Database in a network share: one computer downloads and updates it in a shared folder, the
  others read it from there. The file is opened only for the moment of each check, so the
  computer that updates it is never blocked by the others.
- Looks for new versions of the program on GitHub when you ask (or at startup, if you enable it)
  and opens the download page. It never replaces itself: an unsigned self-updater would let anyone
  who controls the download swap in a modified program.
- No password, hash or history is ever stored. The password field is wiped when the window is
  minimized, and a pasted password is removed from the clipboard after 30 seconds.
- Interface in English, Italian and Serbian; more languages are one JSON file each (`src/Passwordlisted.App/Lang`).

## Command line

```sh
echo 'Rovigo2024!' | passwordlisted check          # prints "leaked" or "not-found"
passwordlisted check --json < passwords.txt        # one JSON object per line
passwordlisted audit-ntlm < accounts.txt           # accounts of an Active Directory, see below
read -rs PW; printf '%s\n' "$PW" | passwordlisted check --quiet && echo "not leaked"
passwordlisted status
passwordlisted download [--essential]
passwordlisted update-check
passwordlisted version --check                     # looks for a newer release, never installs it
```

Passwords are read from standard input, never from arguments (arguments end up in shell history).
Output: one line per input line, in the same order (`leaked`, `not-found`, `empty` for a blank line).
The command line needs the complete database: while it is still downloading, it says so and exits with `2`.
On Windows cmd, write `echo Rovigo2024!| passwordlisted check`: no quotes and no space before `|`, or cmd passes them on.
Input is UTF-8, with or without a byte order mark, or UTF-16 with a byte order mark (PowerShell 5 `>`).
A line that is not valid UTF-8 (for example a Windows-1252 file) is reported as `invalid-utf8` and not checked:
its hash would not match the one Have I Been Pwned computed. With PowerShell 5, set
`$OutputEncoding = [Text.UTF8Encoding]::new()` before piping, otherwise accented letters reach the program as `?`.

Exit codes: `0` none leaked, `1` at least one leaked, `2` error (including lines not checked), `3` not covered by a partial database.
When several apply, the first in this order wins: `1`, `2`, `3`. A file with one leaked password and one line not checked exits with `1`.

## Advanced search

Do you make variants of the same password: `juventus1`, `juventus2024!`, `Juventus99`? Then
checking one is not enough, attackers try them all. `passwordlisted-search`, a separate program
in the command line packages, tries every password that fits a pattern and lists those already
in the leaked lists. Offline, on the same database.

1. Open a terminal (on Windows: PowerShell or Command Prompt) in the folder of the program.
2. Type `passwordlisted-search` and press Enter (on Windows: `.\passwordlisted-search.exe`).
3. Type the pattern: it is not shown on screen. Press Enter.
4. The program tells how many passwords that is and how long it will take. Answer `y` to start.
5. It lists the ones in the leaked lists. Change every password you built that way.

The pattern is typed at the prompt and never written on the command line: it holds part of
your password, and the command line ends up in the shell history.

**Recipes.** Replace `juventus` with your word.

| Pattern | Means | Passwords tried |
|---|---|---:|
| `juventus\d*` | juventus followed by 0 to 5 digits: juventus, juventus7, juventus2024 | 111,111 |
| `juventus\d{2}` | juventus followed by exactly 2 digits | 100 |
| `juventus[0-9!@#$]*` | juventus followed by up to 5 characters among digits and `! @ # $` | 579,195 |
| `juventus.{0,3}` | juventus followed by up to 3 characters of any kind | 866,496 |
| `[jJ]uventus\d*` | as the first one, with a lowercase or uppercase j | 222,222 |
| `juventus(19\|20)\d\d` | juventus followed by a year from 1900 to 2099 | 200 |
| `\d{0,2}juventus\d*` | up to 2 digits before and up to 5 after | 12,333,321 |
| `(juve\|juventus)\d*` | either word, followed by up to 5 digits | 222,222 |
| `juventus!?` | juventus or juventus! | 2 |

The characters `. * + ? ( ) [ ] { } | ^ $ \` have a special meaning. To use one of them as it is,
put `\` before it: `juventus\.it`.

On the complete database 111,111 passwords take about 2 seconds and 12 million about 17
(8 cores, local SSD). The limit is 25 million passwords per search.

**The pattern in full.** It is a regular expression that describes a finite list of passwords:
classes `[abc]`, `[a-z]`, `[^...]`, `\d`, `\w`, `\s` (space), `\D`, `\W`, `\S`; `.` for any printable
ASCII character, space included; groups `( )` and `(?: )`; alternatives `a|b`; quantifiers `?`,
`{n}`, `{m,n}`. Quantifiers without an upper limit get one: `*` is `{0,5}`, `+` is `{1,5}`, `{m,}`
is `{m,5}`. Not supported: lookarounds, backreferences, anchors other than `^` at the start and `$`
at the end.

**False matches.** Each password is looked up as `passwordlisted check` does, and like every lookup
a match can be false, about once every 2 million passwords tried. The summary says how many to
expect: about 6 in a search of 12 million. Offline they cannot be told apart from the real ones.

In scripts the pattern comes from standard input and the search starts without asking:

```sh
echo 'juventus\d*' | passwordlisted-search          # macOS, Linux
echo juventus\d*| passwordlisted-search             # Windows cmd
echo 'juventus\d*' | passwordlisted-search --count  # only how many passwords
```

Options as in `passwordlisted`: `--db FILE`, `--json`, `--quiet`; also `--count` and `--yes` (start
without asking). Exit codes as for `check`: `0` nothing found, `1` at least one found, `2` error,
`3` not covered by a partial database. `passwordlisted-search --help` shows all of this.

## Active Directory

`passwordlisted audit-ntlm` tells which accounts of a domain have a password that is in the leaked
lists, without knowing any password. For each account Active Directory keeps the NT hash of the
password, which is the NTLM hash the database is made of: the command looks the hashes up as they are.

It is a job for the administrator of the domain, with the consent of whoever owns it. An NT hash is
as secret as the password: it is enough to sign in as the account (pass-the-hash). Work on an
administration computer, keep the exported file only for the time of the check and never send it
anywhere. Passwordlisted reads the hashes from standard input, works offline, and never prints or
stores them.

1. **Get the database** on the computer where you run the check: `passwordlisted download`, or a
   copy made elsewhere (`--db FILE`, a network share, the app's Export and Import).
2. **Export the accounts.** [DSInternals](https://github.com/MichaelGrafnetter/DSInternals), an open
   source PowerShell module, reads them from a domain controller by replication. It needs an
   account allowed to replicate the secret data of the domain (the *Replicating Directory Changes
   All* right), normally a Domain Admin.

   ```powershell
   Install-Module DSInternals
   Get-ADReplAccount -All -Server DC1 -ExportFormat HashcatNT |
       Where-Object SamAccountType -eq User |
       Where-Object Enabled -eq $true |
       Out-File accounts.txt -Encoding ascii
   ```

   The file has one line per account, `name:NT-hash`. Computer accounts are left out: Windows
   gives them long random passwords.
3. **Check.**

   ```powershell
   Get-Content accounts.txt | .\passwordlisted.exe audit-ntlm
   ```

   ```text
   Administrator   not-found
   mario.rossi     leaked          same-password-1
   anna.bianchi    leaked          same-password-1
   svc.backup      empty
   luca.verdi      not-found
   ```

4. **Delete the export**: `Remove-Item accounts.txt`.

| Result | Meaning |
|---|---|
| `leaked` | The password is in the leaked lists: have it changed. |
| `not-found` | The password is not in the lists. It says nothing else about how strong it is. |
| `empty` | The account has an empty password. |
| `no-hash` | The account has no NT hash, so there is nothing to check. |
| `invalid` | The line is not in a known format and was not checked. |
| `same-password-1`, `-2`... | Accounts with the same number have the same password. |

Output is `name`, a tab, the result and, for accounts that share a password, a tab and the group.
`--json` prints one object per account, `--quiet` only sets the exit code: `0` no account leaked,
`1` at least one leaked or with an empty password, `2` error (including lines not read).
A summary goes to standard error. Besides `HashcatNT` the command reads the DSInternals formats
`PWDump`, `JohnNT` and `NTHash` (the hash alone: accounts are then called `line 1`, `line 2`...).

Two limits to know:

- A password with accented or non-Latin letters can come out `not-found` even though it is in the
  lists: see [Passwords with accented or non-Latin letters](#passwords-with-accented-or-non-latin-letters).
- As for every check, about 1 hash in 2 million that is not in the lists is reported as leaked.

## Library

The engine is a separate .NET library, `Passwordlisted.Core.dll`, with no user interface and no
external dependencies. The app and the command line are built on it, and so can your program:

```csharp
using Passwordlisted.Core;

using var db = LeakDatabase.Open(AppPaths.DatabasePath);
if (db.Check(password) == LookupResult.Found)
{
    // the password is in the leaked lists
}
```

`DatabaseBuilder` downloads or updates a database, `UpdateChecker` looks for new data,
`AccountAudit` checks the NT hashes of the accounts of an Active Directory.
The library is licensed GPLv3 like the rest of the project: a program that includes it must be
released under the GPL too.

## How it works

1. **Download.** The 2^20 hash ranges of the Pwned Passwords API are downloaded in parallel. Only
   5-character hash prefixes are ever sent, never a password or a full hash.
2. **Compress.** The database uses the NTLM hashes of the passwords, the hash Windows and Active
   Directory store. For each hash the first 20 bits select a bucket, the next 32 bits are kept as a
   fingerprint. Each bucket's sorted fingerprints are stored as Rice-coded gaps: about 22.5 bits per
   password instead of 128, with no loss compared to the 32-bit fingerprints.
3. **Check.** The password is hashed locally, one bucket (about 5 KB) is read and decoded.
   The chance that a password not in the lists is reported as leaked is about 1 in 2 million
   for each hash looked up.
4. **Update.** Pwned Passwords has no version number: Passwordlisted compares a random sample of
   buckets with the online data and offers a new download if they differ.

The file format is documented in `src/Passwordlisted.Core/DatabaseFormat.cs`.

Up to version 0.3 the database used SHA-1 hashes. Have I Been Pwned publishes the same passwords in
both formats; version 0.4 moved to NTLM so that one database can also serve to check the hashes of an
Active Directory. A database made by 0.3 is not readable by 0.4 and must be downloaded again: the app
says so and offers the download.

### Passwords with accented or non-Latin letters

Have I Been Pwned publishes the same passwords as SHA-1 and as NTLM hashes. Comparing the two lists
on `rockyou.txt` (29 November 2026), we saw that most passwords with characters outside ASCII are in
the NTLM list under a hash that is not the one Windows computes for them. It is the NTLM hash of the
text obtained by reading the UTF-8 bytes of the password as Windows-1252: `kuddüs198485` is listed
as `81B18336E12676FC38DAD6277E2B43BC`, the hash of `kuddÃ¼s198485`, and not as
`1D1EC1CEBA98E91DF2ED534CDF8F447F`. The SHA-1 list has the SHA-1 of the password as typed.

`rockyou.txt` has 14,314 lines of valid UTF-8 with such characters, all of them in the SHA-1 list.
In the NTLM list 1,754 are under their own hash and 12,560 only under the other one.

- **When you type the password** (the app, `passwordlisted check`, `LeakDatabase.Check(string)`),
  Passwordlisted looks up both hashes. On `rockyou.txt` it finds all 14,314, as the SHA-1 database
  of version 0.3 did.
- **When only the hash is known** (`passwordlisted audit-ntlm`, `LeakDatabase.Check(PasswordHash)`),
  the second hash cannot be computed. An account whose password has accented or non-Latin letters
  can be reported as `not-found` although the password is in the lists. This holds for any tool
  that compares the hashes of an Active Directory with the Pwned Passwords NTLM list. Passwords
  made only of ASCII characters are not affected.

## Verification

`passwordlisted verify` checks the offline database against the online Have I Been Pwned API,
hash by hash (only 5-character hash prefixes are sent). Results on 29 November 2026,
complete database (2,072,956,703 passwords, 5.87 GB), every line of `rockyou.txt`:

| | rockyou.txt (14,344,172 lines) | 100,000 random strings |
|---|---:|---:|
| In the Have I Been Pwned NTLM list | 14,326,246 | 0 |
| Found offline | 14,326,246 (100%) | 0 |
| Missed offline | **0** | **0** |
| False positives | 0 | 0 |

The other 218 lines of `rockyou.txt` are not valid UTF-8, so they have no NTLM hash and are skipped.

```sh
passwordlisted verify --wordlist rockyou.txt --sample all --random 100000
```

`verify` proves that the database holds the NTLM list, nothing less and nothing more.
`passwordlisted check` goes one step further for the
[passwords with accented or non-Latin letters](#passwords-with-accented-or-non-latin-letters):
on the same file it reports 14,338,805 lines as leaked, 12,560 more. They are the same lines the
SHA-1 database of version 0.3 found. The 5,365 lines it reports as not found are absent from the
SHA-1 list too: nearly all are long strings (28 characters or more) or have leading or trailing spaces.

## Build

```sh
dotnet test                                   # engine tests, no network
dotnet run --project src/Passwordlisted.App   # desktop app
dotnet run --project src/Passwordlisted.Cli -- --help
```

For development, `PASSWORDLISTED_DEV_BUCKETS=8192` downloads only the first 8 192 buckets (about
50 MB) and `PASSWORDLISTED_DATA=/some/folder` keeps the data away from your real database.
`tools/Passwordlisted.Screenshots` renders every screen to PNG without opening a window.

## Support

Passwordlisted is made by TECH.TEAM Informatica - Stocco Thomas. TECH.TEAM Informatica gives the official paid support in Italy and manages the partners who give support in their countries.

## Licence

GNU GPL v3 or later, with an additional attribution term (section 7b): see `LICENSE` and
`LICENSE-ADDITIONAL-TERMS.md`. In short: use it, study it, change it, share it, as long as the code
stays open and *"Original project by TECH.TEAM Informatica - Stocco Thomas"* stays visible.

Password data: [Pwned Passwords](https://haveibeenpwned.com/Passwords) by Have I Been Pwned,
licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Word lists of the generator: English, the [EFF large wordlist](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt)
(CC BY 3.0); Italian, from the [diceware](https://github.com/ulif/diceware) Italian list (CC BY 4.0) filtered
with [Morph-it!](https://docs.sslmit.unibo.it/doku.php?id=resources:morph-it); Serbian, from
[srLex 1.3](http://hdl.handle.net/11356/1233) (CC BY-SA 4.0). Details in
[src/Passwordlisted.App/Words/README.md](src/Passwordlisted.App/Words/README.md).

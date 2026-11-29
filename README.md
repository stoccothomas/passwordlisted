<img src="src/Passwordlisted.App/Assets/passwordlisted.svg" width="96" alt="Passwordlisted logo: password dots and an unplugged plug">

# Passwordlisted

**Offline password leak checker.** Find out whether a password is in the lists of stolen passwords,
without sending it to anyone.

Passwordlisted downloads the [Pwned Passwords](https://haveibeenpwned.com/Passwords) database by
Have I Been Pwned once, compresses it on your computer, and from then on checks passwords
**entirely offline**. Unplug the network and it still works: that is the whole point.

*Original project by Stocco Thomas, TECH.TEAM Informatica.*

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
- Command line for scripts (`passwordlisted check`), sharing the same database.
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

`DatabaseBuilder` downloads or updates a database, `UpdateChecker` looks for new data.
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
   The chance that a password not in the lists is reported as leaked is about 1 in 2 million.
4. **Update.** Pwned Passwords has no version number: Passwordlisted compares a random sample of
   buckets with the online data and offers a new download if they differ.

The file format is documented in `src/Passwordlisted.Core/DatabaseFormat.cs`.

Up to version 0.3 the database used SHA-1 hashes. Have I Been Pwned publishes the same passwords in
both formats; version 0.4 moved to NTLM so that one database can also serve to check the hashes of an
Active Directory. A database made by 0.3 is not readable by 0.4 and must be downloaded again: the app
says so and offers the download.

## Verification

`passwordlisted verify` checks the offline database against the online Have I Been Pwned API,
password by password (only 5-character hash prefixes are sent). Results on 28 November 2026,
complete database (2,069,121,872 passwords, 5.86 GB), every line of `rockyou.txt`:

| | rockyou.txt (14,344,390 lines) | 100,000 random strings |
|---|---:|---:|
| In Have I Been Pwned | 14,339,020 | 0 |
| Found offline | 14,339,020 (100%) | 0 |
| Missed offline | **0** | **0** |
| False positives | 0 | 0 |

The 5,370 rockyou lines that Have I Been Pwned does not list are mostly long strings
(28 to 39 characters) and lines with leading or trailing spaces: they are absent from the source,
and Passwordlisted correctly reports them as not found.

```sh
passwordlisted verify --wordlist rockyou.txt --sample all --random 100000
```

## Build

```sh
dotnet test                                   # engine tests, no network
dotnet run --project src/Passwordlisted.App   # desktop app
dotnet run --project src/Passwordlisted.Cli -- --help
```

For development, `PASSWORDLISTED_DEV_BUCKETS=8192` downloads only the first 8 192 buckets (about
50 MB) and `PASSWORDLISTED_DATA=/some/folder` keeps the data away from your real database.
`tools/Passwordlisted.Screenshots` renders every screen to PNG without opening a window.

## Licence

GNU GPL v3 or later, with an additional attribution term (section 7b): see `LICENSE` and
`LICENSE-ADDITIONAL-TERMS.md`. In short: use it, study it, change it, share it, as long as the code
stays open and *"Original project by Stocco Thomas, TECH.TEAM Informatica"* stays visible.

Password data: [Pwned Passwords](https://haveibeenpwned.com/Passwords) by Have I Been Pwned,
licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

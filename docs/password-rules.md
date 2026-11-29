# The NIST password rules, in plain words

[Italiano](regole-password.md)

NIST is the United States agency that writes technical standards. Its password guidelines are the reference for anyone who designs a sign-in system, in the United States and elsewhere. Passwordlisted shows a green tick when a password meets the NIST rules of 2025 or those of 2004.

<a id="nist-2025"></a>
## NIST 2025: length is what counts

These are today's rules, published in July 2025 (document SP 800-63B-4). In short:

- **at least 15 characters** when the password is the only protection of the account. 8 are enough when a second step is also needed, such as a code on the phone;
- **no obligation to use uppercase letters, digits or symbols**. Systems must not ask for them;
- **the password must not be in the lists** of stolen or too common passwords. If it is, the system must refuse it and say why;
- **no change on a fixed schedule**. A password is changed only when there is reason to think it was stolen;
- **password managers and copy and paste must be allowed**.

The reason is simple. A password like `Pa$$w0rd2024!` looks complicated, but attackers try exactly these changes first. Six random words, such as `lantern-gravel-pocket-velvet-summit-teapot`, are much harder to guess and easier to remember.

**In Passwordlisted the "NIST 2025" tick means** that the password has at least 15 characters once the predictable pieces are left out (sequences like `1234`, keyboard rows like `qwerty`, dates, repeats), and that it is not in the lists of leaked passwords.

<a id="nist-2004"></a>
## NIST 2004: the rules many systems still ask for

These are the rules of twenty years ago (SP 800-63, September 2004), withdrawn by NIST long since. Many programs and websites still enforce them:

- **at least 8 characters**;
- **at least one uppercase letter, one lowercase letter, one digit and one symbol**.

A password that meets them is not necessarily safe: `Summer2024!` meets them all and is among the first that attackers try. They only tell whether an old system will accept it.

**In Passwordlisted the "NIST 2004" tick means** that the password has at least 8 characters, with uppercase and lowercase letters, digits and symbols.

## For the details

The [technical page](password-rules-technical.md) lists the exact requirements of both documents with their section numbers. It also explains how Passwordlisted checks them.

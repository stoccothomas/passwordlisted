# The NIST password rules: technical details

[Plain version](password-rules.md) · [Italiano](regole-password-tecnica.md)

This page lists the requirements of the two NIST documents Passwordlisted refers to, and explains how the program checks them. SHALL, SHOULD and SHALL NOT have the precise meaning the NIST documents give them.

<a id="nist-2025"></a>
## NIST SP 800-63B-4 (July 2025)

*Digital Identity Guidelines: Authentication and Authenticator Management*, section 3.1.1 *Passwords*. Text: [pages.nist.gov/800-63-4/sp800-63b.html](https://pages.nist.gov/800-63-4/sp800-63b.html), PDF: [NIST.SP.800-63b-4.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-63b-4.pdf).

Passwords are either chosen by the user or assigned at random by the service provider (3.1.1.1). The requirements for those who verify them (3.1.1.2, *Password Verifiers*):

| Requirement | Level |
|---|---|
| At least 15 characters for a password used as the only authentication factor. At least 8 when it is part of multi-factor authentication | SHALL |
| A maximum length of at least 64 characters allowed | SHOULD |
| Accept all printing ASCII characters and the space. Accept Unicode characters too, each code point counted as one character | SHOULD |
| Other composition rules, such as requiring mixtures of character types | SHALL NOT |
| Periodic changes. A change must however be forced when there is evidence of compromise | SHALL NOT |
| Password hints, security questions | SHALL NOT |
| Comparison with a blocklist of commonly used, expected or compromised passwords. The entire password is compared, not its parts. A listed password is refused, with the reason | SHALL |
| Guidance to help the user choose a strong password, above all after a refusal, to discourage trivial changes of a listed password | SHALL |
| Allow password managers and autofill | SHALL |
| Allow pasting | SHOULD |
| Offer to display the password while it is typed | SHOULD |

Appendix A (*Strength of Passwords*) explains why composition rules help little: users meet them in predictable ways, such as `Password1!`, and attackers know it.

### How Passwordlisted checks it

The "NIST 2025" tick appears when both conditions hold:

1. **Length.** At least 15 characters remain once the predictable pieces are left out: sequences (3 consecutive digits or 4 consecutive letters), rows of QWERTY, QWERTZ and AZERTY keyboards, repeats, the years from 1940 to 2039 and dates. Characters are counted as the user sees them: an emoji counts as one. This is stricter than NIST, which counts the characters without leaving any out.
2. **Blocklist.** The entire password was looked up in the Pwned Passwords database of Have I Been Pwned (over two billion leaked passwords), on the computer, without sending it anywhere. It is not in the list.

NIST also notes that an excessively large blocklist can frustrate users looking for a memorable password. Passwordlisted refuses nothing: it tells whether a password has leaked, and the choice stays with the user.

Passwordlisted looks up the simpler forms of the password too: without digits or symbols added at the start or the end, in lowercase, with letters instead of look-alike symbols (`@` for `a`). NIST does not ask for it, but it asks to discourage trivial changes of a listed password: when a simpler form has leaked, the program says so.

In the generator the tick appears only after the lookup in the list. Without a database, a password cannot be said to comply.

<a id="nist-2004"></a>
## NIST SP 800-63 version 1.0.1 (September 2004)

*Electronic Authentication Guideline*, appendix A *Estimating Password Entropy and Strength*. PDF: [nistspecialpublication800-63ver1.0.1.pdf](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-63ver1.0.1.pdf). NIST withdrew the document in April 2006 and has replaced it several times since. Many systems still enforce its rules.

For passwords chosen by the user, appendix A.2 describes two tools:

1. a **dictionary test** with at least 50,000 words, refusing common words and their simple transformations. It is not needed for passwords of 16 characters or more;
2. **composition rules**, requiring lowercase letters, uppercase letters and non-alphabetic symbols (digits included).

The example of appendix A.3 describes the system found everywhere today: at least 8 characters, with at least one uppercase letter, one lowercase letter, one number and one special character, plus a dictionary check.

### How Passwordlisted checks it

The "NIST 2004" tick appears when the password has at least 8 characters, at least one uppercase letter, one lowercase letter, one digit and one symbol. Any character that is not a letter or a digit counts as a symbol: punctuation, spaces, emoji. This is the form of the A.3 example, the one systems actually ask for.

The tick only says that a system with those rules will accept the password. It does not say that the password is strong.

## The password generator

Passwords are drawn with the operating system's cryptographic generator (.NET `RandomNumberGenerator`). A password holding predictable pieces, or found in the leaked lists, is thrown away and drawn again.

Passwords of characters hold at least one character of each kind chosen. Those lacking one are thrown away, so every acceptable password is equally likely.

Passwords of words use lists of thousands of words without accents, in Italian, English and Serbian. Sources and licences are in the [README of the lists](../src/Passwordlisted.App/Words/README.md). Six words drawn at random give from about 69 to 77 bits, depending on the language.

# Le regole NIST per le password: dettagli tecnici

[Versione semplice](regole-password.md) · [English](password-rules-technical.md)

Questa pagina riporta i requisiti dei due documenti NIST citati da Passwordlisted e spiega come il programma li controlla. I testi originali sono in inglese. Le parole SHALL (obbligatorio), SHOULD (raccomandato) e SHALL NOT (vietato) hanno nei documenti NIST un significato preciso, per questo restano in inglese.

<a id="nist-2025"></a>
## NIST SP 800-63B-4 (luglio 2025)

*Digital Identity Guidelines: Authentication and Authenticator Management*, sezione 3.1.1 *Passwords*. Testo: [pages.nist.gov/800-63-4/sp800-63b.html](https://pages.nist.gov/800-63-4/sp800-63b.html), PDF: [NIST.SP.800-63b-4.pdf](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-63b-4.pdf).

Le password possono essere scelte dall'utente o assegnate a caso dal fornitore del servizio (3.1.1.1). I requisiti per chi le verifica (3.1.1.2, *Password Verifiers*):

| Requisito | Livello |
|---|---|
| Almeno 15 caratteri per una password usata come unico fattore di autenticazione. Almeno 8 se fa parte di un'autenticazione a più fattori | SHALL |
| Lunghezza massima consentita di almeno 64 caratteri | SHOULD |
| Accettare tutti i caratteri ASCII stampabili e lo spazio. Accettare anche i caratteri Unicode, ognuno contato come un carattere | SHOULD |
| Altre regole di composizione, come l'obbligo di mescolare tipi di caratteri | SHALL NOT |
| Cambio periodico obbligatorio. Il cambio va però imposto se ci sono prove che la password sia compromessa | SHALL NOT |
| Suggerimenti per ricordare la password, domande di sicurezza | SHALL NOT |
| Confronto con una lista di password comuni, prevedibili o compromesse (*blocklist*). Si confronta la password intera, non le sue parti. Se è nella lista va rifiutata, spiegando il motivo | SHALL |
| Aiutare l'utente a scegliere una password robusta, soprattutto dopo un rifiuto, per scoraggiare le modifiche banali di una password della lista | SHALL |
| Permettere i gestori di password e il riempimento automatico | SHALL |
| Permettere di incollare la password | SHOULD |
| Offrire di mostrare la password mentre si scrive | SHOULD |

L'appendice A (*Strength of Passwords*) spiega perché le regole di composizione servono poco: gli utenti le soddisfano in modi prevedibili, come `Password1!`. Chi attacca lo sa.

### Come la controlla Passwordlisted

La spunta "NIST 2025" compare quando valgono tutte e due queste condizioni:

1. **Lunghezza.** Restano almeno 15 caratteri dopo aver tolto le parti prevedibili. Sono le sequenze (3 cifre o 4 lettere consecutive), le file di tasti delle tastiere QWERTY, QWERTZ e AZERTY, le ripetizioni, gli anni dal 1940 al 2039 e le date. I caratteri sono contati come li vede l'utente: un'emoji conta uno. È più severo del NIST, che conta i caratteri senza togliere niente.
2. **Lista delle password compromesse.** La password intera è stata cercata nel database Pwned Passwords di Have I Been Pwned (oltre due miliardi di password trapelate), sul computer, senza mandarla in rete. Non è nella lista.

Il NIST osserva anche che una lista troppo grande può frustrare chi cerca una password facile da ricordare. Passwordlisted non rifiuta niente: dice se una password è già trapelata. La scelta resta all'utente.

Passwordlisted cerca anche le forme semplici della password: senza numeri o simboli aggiunti all'inizio o alla fine, in minuscolo, con le lettere al posto dei simboli simili (`@` per `a`). Il NIST non lo chiede, ma raccomanda di scoraggiare le modifiche banali di una password della lista: se una forma semplice è trapelata, il programma lo dice.

Nel generatore la spunta compare solo dopo la ricerca nella lista. Senza database, la password non può dirsi conforme.

<a id="nist-2004"></a>
## NIST SP 800-63 versione 1.0.1 (settembre 2004)

*Electronic Authentication Guideline*, appendice A *Estimating Password Entropy and Strength*. PDF: [nistspecialpublication800-63ver1.0.1.pdf](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-63ver1.0.1.pdf). Il documento è stato ritirato dal NIST nell'aprile 2006 e sostituito più volte. Molti sistemi applicano ancora le sue regole.

Per le password scelte dall'utente, l'appendice A.2 descrive due strumenti:

1. un **test con un dizionario** di almeno 50.000 parole, che rifiuta le parole comuni e le loro trasformazioni semplici. Non serve per le password di 16 caratteri o più;
2. le **regole di composizione**, che chiedono lettere minuscole, lettere maiuscole e simboli non alfabetici (cifre comprese).

L'esempio dell'appendice A.3 descrive il sistema che oggi si incontra ovunque: almeno 8 caratteri, con almeno una maiuscola, una minuscola, un numero e un carattere speciale, più il controllo con un dizionario.

### Come la controlla Passwordlisted

La spunta "NIST 2004" compare quando la password ha almeno 8 caratteri, almeno una lettera maiuscola, una minuscola, una cifra e un simbolo. Conta come simbolo ogni carattere che non sia una lettera o una cifra: punteggiatura, spazi, emoji. È la forma dell'esempio A.3, quella che i sistemi chiedono davvero.

Questa spunta dice solo che un sistema con quelle regole accetterà la password. Non dice che sia robusta.

## Il generatore di password

Le password vengono estratte con il generatore crittografico del sistema operativo (`RandomNumberGenerator` di .NET). Una password che contiene parti prevedibili, o che è nelle liste trapelate, viene scartata ed estratta di nuovo.

Le password di caratteri contengono almeno un carattere di ogni tipo scelto. Quelle che non ne hanno uno vengono scartate, così tutte le password accettabili hanno la stessa probabilità.

Le password di parole usano liste di migliaia di parole senza accenti, in italiano, inglese e serbo. Le fonti e le licenze sono nel [README delle liste](../src/Passwordlisted.App/Words/README.md). Sei parole estratte a caso danno da circa 69 a 77 bit, secondo la lingua.

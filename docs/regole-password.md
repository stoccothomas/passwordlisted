# Le regole NIST per le password, spiegate semplici

[English](password-rules.md)

Il NIST è l'ente degli Stati Uniti che scrive gli standard tecnici. Le sue linee guida sulle password sono il riferimento per chi progetta un sistema di accesso, anche fuori dagli Stati Uniti. Passwordlisted mostra una spunta verde quando una password rispetta le regole NIST del 2025 o quelle del 2004.

<a id="nist-2025"></a>
## NIST 2025: conta la lunghezza

Sono le regole di oggi, pubblicate nel luglio 2025 (documento SP 800-63B-4). In breve:

- **almeno 15 caratteri** se la password è l'unica protezione dell'account. Ne bastano 8 se serve anche un secondo passaggio, come un codice sul telefono;
- **nessun obbligo di maiuscole, numeri o simboli**. Il sistema non li deve chiedere;
- **la password non deve essere nelle liste** di password rubate o troppo comuni. Se c'è, il sistema la deve rifiutare e spiegare perché;
- **niente cambio a scadenza fissa**. La password si cambia solo se c'è il sospetto che sia stata rubata;
- **i gestori di password e il copia e incolla devono essere permessi**.

Il motivo è semplice. Una password come `Pa$$w0rd2024!` sembra complicata, ma chi attacca prova per prime proprio queste trasformazioni. Sei parole a caso, come `lanterna-sabbia-orologio-verde-faro-pane`, sono molto più difficili da indovinare e si ricordano meglio.

**In Passwordlisted la spunta "NIST 2025" vuol dire** che la password ha almeno 15 caratteri senza contare le parti prevedibili (sequenze come `1234`, file di tasti come `qwerty`, date, ripetizioni) e che non è nelle liste di password trapelate.

<a id="nist-2004"></a>
## NIST 2004: le regole che molti sistemi chiedono ancora

Sono le regole di vent'anni fa (SP 800-63, settembre 2004), ritirate da tempo dal NIST. Molti programmi e siti però le applicano ancora:

- **almeno 8 caratteri**;
- **almeno una maiuscola, una minuscola, un numero e un simbolo**.

Una password che le rispetta non è per forza sicura: `Estate2024!` le rispetta tutte ed è fra le prime che chi attacca prova. Servono solo a sapere se un sistema vecchio la accetterà.

**In Passwordlisted la spunta "NIST 2004" vuol dire** che la password ha almeno 8 caratteri, con maiuscole, minuscole, numeri e simboli.

## Per chi vuole i dettagli

La [pagina tecnica](regole-password-tecnica.md) riporta i requisiti esatti dei due documenti con i numeri delle sezioni. Spiega anche come Passwordlisted li controlla.

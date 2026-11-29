<img src="src/Passwordlisted.App/Assets/passwordlisted.svg" width="96" alt="Logo di Passwordlisted: i puntini di una password e una spina staccata">

# Passwordlisted

**Controllo offline delle password trapelate.** Scopri se una password è nelle liste di password
rubate, senza mandarla a nessuno.

*Progetto originale di Stocco Thomas, TECH.TEAM Informatica.*

## Perché

Chi ha fatto Have I Been Pwned ha fatto un lavoro meraviglioso. Però inserire una password su un
sito web per controllarla è un pessimo insegnamento per il mondo.

Quando si parla di sicurezza bisogna imparare a non fidarsi di nessuno.

Per questo ho deciso di sviluppare Passwordlisted. È un semplice programma che fa tutto in locale:
la password non lascia mai il tuo computer. In cambio chiede un po' di tempo per l'installazione
e un po' di spazio su disco per l'archivio delle password (ho fatto del mio meglio per compattarlo).

Potete usarlo dall'interfaccia grafica oppure dalla riga di comando, per automatizzare i controlli
sulle vostre password.

L'ho voluto open source perché possiate avere il pieno controllo di quello che fa l'applicazione.
Gratuito perché la sicurezza non deve essere appannaggio di pochi.

*Stocco Thomas*

## In breve

- Programma per Windows, macOS e Linux, con interfaccia in inglese, italiano e serbo.
- Controllo della robustezza mentre scrivi la password, separato da quello delle liste rubate, in due riquadri:
  - **regole 2025** ([NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), luglio 2025):
    debole, discreta o robusta in base alla lunghezza, almeno 15 caratteri senza contare sequenze
    (abcd, 123), tasti vicini (qwerty), ripetizioni e date. Una password trapelata è debole, anche
    con qualche ritocco (`Password2024!`, `P@ssw0rd`): le varianti si cercano nello stesso database;
  - **regole 2004** ([NIST SP 800-63](https://csrc.nist.gov/pubs/sp/800/63/upd1/final), settembre 2004,
    appendice A), chieste ancora da molti sistemi: maiuscole, minuscole, numeri, simboli,
    8 caratteri. Non misurano la robustezza: dicono solo se quei sistemi la accetteranno.
- Riga di comando per gli script: `echo 'Rovigo2024!' | passwordlisted check`.
- Database di [Pwned Passwords](https://haveibeenpwned.com/Passwords) (Have I Been Pwned, licenza
  CC BY 4.0) scaricato una volta e compresso: circa 5,9 GB in versione completa, 1,5 GB in
  versione essenziale. Il download è di circa 34 GB, una volta sola.
- Dalla versione 0.4 il database usa le impronte NTLM, le stesse che conservano Windows e Active
  Directory. Il database scaricato con la 0.3 va scaricato di nuovo.
- Controllo di un dominio Active Directory dalla riga di comando: quali account hanno una password
  trapelata, senza conoscere nessuna password. Vedi [Controllo di Active Directory](#controllo-di-active-directory).
- Internet solo quando lo chiedi tu: primo download e aggiornamenti.
- Database anche in una cartella di rete: un computer lo scarica e lo aggiorna, gli altri lo
  leggono da lì.
- Controllo delle nuove versioni del programma su GitHub, su richiesta.
- Software libero, licenza GPLv3 con obbligo di attribuzione.

## Controllo di Active Directory

`passwordlisted audit-ntlm` dice quali account di un dominio hanno una password presente nelle liste
di password rubate, senza conoscere nessuna password. Per ogni account Active Directory conserva
l'impronta NT della password, cioè la stessa impronta NTLM di cui è fatto il database: il comando
cerca le impronte così come sono.

È un lavoro da amministratore del dominio, con il consenso di chi ne è responsabile. Un'impronta NT
va protetta come la password: basta per entrare al posto dell'utente (pass-the-hash). Lavora su un
computer di amministrazione, tieni il file esportato solo per il tempo del controllo. Non spedirlo a
nessuno. Passwordlisted legge le impronte dallo standard input e lavora offline. Non le stampa e non
le salva.

1. **Procurati il database** sul computer del controllo: `passwordlisted download`, oppure una copia
   fatta altrove (`--db FILE`, una cartella di rete, Esporta e Importa dell'app).
2. **Esporta gli account.** [DSInternals](https://github.com/MichaelGrafnetter/DSInternals), un modulo
   PowerShell open source, li legge da un domain controller con la replica. Serve un account con il
   permesso di replicare i dati segreti del dominio (*Replicating Directory Changes All*), di norma
   un Domain Admin.

   ```powershell
   Install-Module DSInternals
   Get-ADReplAccount -All -Server DC1 -ExportFormat HashcatNT |
       Where-Object SamAccountType -eq User |
       Where-Object Enabled -eq $true |
       Out-File accounts.txt -Encoding ascii
   ```

   Il file ha una riga per account, `nome:impronta-NT`. Gli account dei computer restano fuori:
   Windows assegna loro password lunghe e casuali.
3. **Controlla.**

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

4. **Cancella il file esportato**: `Remove-Item accounts.txt`.

| Risultato | Significato |
|---|---|
| `leaked` | La password è nelle liste: va fatta cambiare. |
| `not-found` | La password non è nelle liste. Sulla sua robustezza non dice altro. |
| `empty` | L'account ha la password vuota. |
| `no-hash` | L'account non ha un'impronta NT, quindi non c'è niente da controllare. |
| `invalid` | La riga ha un formato sconosciuto e non è stata controllata. |
| `same-password-1`, `-2`... | Gli account con lo stesso numero hanno la stessa password. |

Codici di uscita: `0` nessun account con password trapelata, `1` almeno un account con password
trapelata o vuota, `2` errore. Con `--json` esce un oggetto per account, con `--quiet` solo il codice
di uscita.

Due limiti da conoscere:

- Una password con lettere accentate o non latine può risultare `not-found` anche se è nelle liste.
  Nell'elenco NTLM di Have I Been Pwned molte di queste password compaiono con un'impronta diversa
  da quella calcolata da Windows. Quando la password viene scritta (app e comando `check`)
  Passwordlisted cerca tutte e due le impronte e la trova. Quando si conosce solo l'impronta, come
  qui, la seconda è impossibile da calcolare. Vale per qualsiasi programma che confronti le impronte
  di Active Directory con quell'elenco. Le password di soli caratteri ASCII sono controllate per
  intero. I numeri sono nel [README inglese](README.md#passwords-with-accented-or-non-latin-letters).
- Come in ogni controllo, circa un'impronta su 2 milioni che non è nelle liste viene segnalata come
  trapelata.

Documentazione completa in inglese: [README.md](README.md).

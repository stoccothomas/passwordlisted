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
- Riga di comando per gli script: `echo 'Rovigo2024!' | passwordlisted check`.
- Database di [Pwned Passwords](https://haveibeenpwned.com/Passwords) (Have I Been Pwned, licenza
  CC BY 4.0) scaricato una volta e compresso: circa 5,9 GB in versione completa, 1,5 GB in
  versione essenziale. Il download è di circa 34 GB, una volta sola.
- Dalla versione 0.4 il database usa le impronte NTLM, le stesse che conservano Windows e Active
  Directory. Il database scaricato con la 0.3 va scaricato di nuovo.
- Internet solo quando lo chiedi tu: primo download e aggiornamenti.
- Database anche in una cartella di rete: un computer lo scarica e lo aggiorna, gli altri lo
  leggono da lì.
- Controllo delle nuove versioni del programma su GitHub, su richiesta.
- Software libero, licenza GPLv3 con obbligo di attribuzione.

Documentazione completa in inglese: [README.md](README.md).

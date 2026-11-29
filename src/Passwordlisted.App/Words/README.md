# Word lists of the password generator

One word per line, lowercase ASCII letters only: no accents, no hyphens, so that a password of words
can be typed on any keyboard.

## en.txt

The EFF large wordlist for passphrases (7776 words), by Joseph Bonneau for the Electronic Frontier
Foundation, 2016: https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt. Licensed under the
Creative Commons Attribution 3.0 License (https://creativecommons.org/licenses/by/3.0/us/).
Changes: the dice numbers are removed, and the four words with a hyphen (drop-down, felt-tip,
t-shirt, yo-yo) left out.

## it.txt

Built for Passwordlisted from the Italian wordlist of the diceware project
(https://github.com/ulif/diceware, `wordlist_it.txt`, by victordargallo, Creative Commons Attribution
4.0 License, https://creativecommons.org/licenses/by/4.0/). Only nouns and adjectives are kept: verb
forms (hard to remember) and proper names are left out, using the Morph-it! lexicon of Marco Baroni
and Eros Zanchetta (https://docs.sslmit.unibo.it/doku.php?id=resources:morph-it, Creative Commons
Attribution ShareAlike 2.0 and LGPL) to tell them apart. Offensive, vulgar and gloomy words are then
removed by hand. 3060 words remain: six of them, drawn at random, give about 69 bits.

This file is distributed under the Creative Commons Attribution 4.0 License, as the list it comes from.

## sr.txt

Built for Passwordlisted from srLex 1.3, the inflectional lexicon of Serbian by Nikola Ljubešić
(CLARIN.SI, http://hdl.handle.net/11356/1233, Creative Commons Attribution-ShareAlike 4.0 License,
https://creativecommons.org/licenses/by-sa/4.0/). Kept: common nouns in the nominative singular and
adjectives in their base form, written in the Latin alphabet without č, ć, š, ž, đ, 4 to 8 letters,
the most frequent first; proper names left out. Offensive, vulgar and gloomy words, brands and English
words are then removed by hand. 3924 words remain: six of them give about 71 bits.

This file is distributed under the Creative Commons Attribution-ShareAlike 4.0 License, as srLex.

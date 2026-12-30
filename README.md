# Strona Dobra

Darmowe aplikacje i wtyczki do WordPressa, które tworzą programiści [Strony Dobra](https://stronadobra.pl).

Kod jest otwarty. Możesz go przeglądać, używać i zmieniać na zasadach licencji GPL (szczegóły niżej).

## Projekty

| Projekt | Co to jest | Stan |
|---|---|---|
| [**Kontrolki bezpieczeństwa**](strona-dobra-kontrolki-bezpieczenstwa) | Wtyczka do WordPressa, która zapala na kokpicie czerwone i żółte lampki, gdy na stronie zmieni się coś ważnego dla bezpieczeństwa | Wersja 1.8.1 ([pobierz](https://github.com/jaro46/Strona-Dobra-Official/releases/download/kontrolki-bezpieczenstwa-v1.8.1/strona-dobra-kontrolki-bezpieczenstwa-1.8.1.zip)), w recenzji w katalogu wtyczek WordPress.org |

Każda aplikacja ma w tym repozytorium własny folder i własny opis.

### Kontrolki bezpieczeństwa

![Kontrolki bezpieczeństwa: lampki ostrzegawcze dla WordPressa, opisane prostym językiem](strona-dobra-kontrolki-bezpieczenstwa/.wordpress-org/banner-1544x500-pl_PL.png)

Po włamaniu na stronę WordPress zwykle niczego od razu nie widać. Włamywacz po cichu zakłada sobie konto administratora, dodaje hasło aplikacji albo podrzuca plik, który WordPress uruchamia sam. Strona działa jak dawniej, a ktoś obcy ma do niej klucze.

Kontrolki pilnują właśnie takich śladów i pokazują je jak kontrolki w samochodzie:

- 🔴 **czerwona**: sprawdź od razu,
- 🟡 **żółta**: potwierdź raz albo przejrzyj,
- 🟢 **zielona**: wszystko w porządku.

Każda lampka ma opis prostym językiem: co się stało, kiedy, kogo dotyczy i co zrobić. Lampkę, którą sprawdzisz, oznaczasz jako sprawdzoną. Zapali się znowu dopiero wtedy, gdy coś się zmieni.

**Co sprawdzają:**

- konta administratorów, także ukryte przed listą użytkowników,
- hasła aplikacji, także utworzone skryptem z pominięciem panelu,
- pliki, które WordPress uruchamia sam (`mu-plugins` i drop-iny),
- ważne ustawienia zmienione w bazie bez śladu w logach,
- podejrzany kod we wpisach, komentarzach i ustawieniach,
- obce tabele, wyzwalacze i zadania w bazie danych.

Jeśli na stronie są **WP Activity Log** albo **Wordfence**, Kontrolki pokazują też logowania z nowych adresów, zmiany ról, wtyczek i motywów oraz problemy znalezione przez skaner. Organizacje zarejestrowane w [moje.cert.pl](https://moje.cert.pl/) mogą też zobaczyć wyniki skanów CERT Polska. To połączenie jest domyślnie wyłączone.

Wtyczka jest po angielsku, a polskie tłumaczenie jest w osobnej paczce (niżej). Wymaga WordPressa 6.5 lub nowszego i PHP 7.4 lub nowszego.

[![Pobierz wersję 1.8.1](https://img.shields.io/badge/Pobierz-wersja_1.8.1-2ea44f?style=for-the-badge)](https://github.com/jaro46/Strona-Dobra-Official/releases/download/kontrolki-bezpieczenstwa-v1.8.1/strona-dobra-kontrolki-bezpieczenstwa-1.8.1.zip)

Plik zip wgrywa się w WordPressie: Wtyczki → Dodaj nową → Wyślij wtyczkę na serwer. Opis wydania i sumy kontrolne znajdziesz na [stronie wydania](https://github.com/jaro46/Strona-Dobra-Official/releases/tag/kontrolki-bezpieczenstwa-v1.8.1).

**Polskie tłumaczenie:** pobierz [kontrolki-tlumaczenie-pl-1.8.1.zip](https://github.com/jaro46/Strona-Dobra-Official/releases/download/kontrolki-bezpieczenstwa-v1.8.1/kontrolki-tlumaczenie-pl-1.8.1.zip) i rozpakuj go na serwerze do folderu `wp-content/languages/plugins/`. Gdy wtyczka trafi do katalogu WordPress.org, WordPress będzie instalował tłumaczenie sam. Plik źródłowy tłumaczenia jest w folderze [`translations`](translations).

Kod i pełny opis są w folderze [`strona-dobra-kontrolki-bezpieczenstwa`](strona-dobra-kontrolki-bezpieczenstwa).

## Jak piszemy nasze aplikacje

- **Prostym językiem.** Piszemy dla ludzi, którzy prowadzą strony, ale nie są informatykami.
- **Tylko dla uprawnionych.** Panele bezpieczeństwa widzą wyłącznie administratorzy strony.
- **Dane zostają na stronie.** Nic nie wysyłamy na zewnątrz bez wyraźnego opisu i bez świadomego włączenia.
- **Bez sekretów w kodzie.** Klucze i tokeny trzymamy w pliku `wp-config.php` na serwerze, nigdy w repozytorium ani w bazie danych.

## Błędy i pomysły

Błąd albo pomysł zgłoś w zakładce [Issues](../../issues).

**Lukę bezpieczeństwa zgłoś prywatnie, nie w Issues.** Użyj przycisku **Report a vulnerability** w zakładce [Security](../../security). Dopóki luka nie jest naprawiona, jej publiczny opis może pomóc włamywaczom.

## Licencja

Kod jest udostępniony na licencji **GNU General Public License w wersji 2 lub nowszej** (GPL-2.0-or-later). Pełny tekst jest w pliku [LICENSE](LICENSE). Tej samej licencji używa WordPress.

W skrócie: możesz używać kodu za darmo, zmieniać go i udostępniać dalej. Jeśli udostępniasz innym zmienioną wersję, ona też musi być na licencji GPL.

---

## In English

Free, open-source apps and WordPress plugins made by the [Strona Dobra](https://stronadobra.pl) team. The first project is **Kontrolki bezpieczeństwa** ("security indicators"). It is a plain-language security dashboard for WordPress. It shows red and yellow warning lights for the quiet changes an attacker leaves behind, such as hidden administrator accounts, new application passwords and auto-loaded files. The plugin is in English with a Polish translation included. Licensed under GPL-2.0-or-later. [Download version 1.8.1](https://github.com/jaro46/Strona-Dobra-Official/releases/download/kontrolki-bezpieczenstwa-v1.8.1/strona-dobra-kontrolki-bezpieczenstwa-1.8.1.zip) (see the [release page](https://github.com/jaro46/Strona-Dobra-Official/releases/tag/kontrolki-bezpieczenstwa-v1.8.1) for the checksums). A Polish translation pack is attached to the same release.

Please report security vulnerabilities privately via **Security → Report a vulnerability**, not in public issues.

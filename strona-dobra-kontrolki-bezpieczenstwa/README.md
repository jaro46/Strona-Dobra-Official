# Strona Dobra – Kontrolki bezpieczeństwa

Darmowa wtyczka do WordPressa, która pokazuje na kokpicie **czerwone i żółte lampki**, gdy na stronie dzieje się coś ważnego dla bezpieczeństwa. Prostym językiem – dla osób, które prowadzą stronę, ale nie są specjalistami od bezpieczeństwa.

## Po co?

Po włamaniu na stronę WordPress zwykle niczego od razu nie widać. Włamywacz po cichu zakłada sobie konto administratora, dodaje hasło aplikacji albo podrzuca plik, który WordPress uruchamia sam. Strona działa jak dawniej, a ktoś obcy ma do niej klucze.

Kontrolki pilnują właśnie takich śladów i pokazują je jak kontrolki w samochodzie:

- **czerwona** – sprawdź od razu,
- **żółta** – potwierdź raz albo przejrzyj,
- **zielona** – wszystko w porządku.

Każda lampka ma opis po ludzku: co się stało, kiedy, kogo dotyczy i co zrobić. Gdy coś sprawdzisz, klikasz „Sprawdzone” – lampka gaśnie i zapali się znowu dopiero wtedy, gdy coś się zmieni. Można też zaznaczyć kilka lampek z listy i oznaczyć je razem.

## Co sprawdzają

**Bez żadnych innych wtyczek:**

- **konta administratorów** – prosto z bazy danych, także te ukryte przed listą użytkowników w panelu;
- **hasła aplikacji** – także te utworzone skryptem, z pominięciem panelu. Zmiana zwykłego hasła ich nie wyłącza, więc łatwo o nich zapomnieć. Osobna lampka zapala się, gdy hasło aplikacji należy do konta administratora;
- **konta o nazwach jak w znanym ataku** (np. `imie.nazwisko27@losowa-domena`);
- **pliki, które WordPress uruchamia sam** (folder `mu-plugins` i tzw. drop-iny) – nowe, zmienione i takie, które zakładają konta albo hasła aplikacji;
- **ważne ustawienia** zmienione w bazie bez śladu w logach (adres strony, e-mail administratora, domyślna rola nowych kont, rejestracja);
- **podejrzany kod** we wpisach, komentarzach i ustawieniach;
- **obce elementy w bazie danych** – tabele, wyzwalacze i zadania, których WordPress nie używa.

**Z innymi wtyczkami, jeśli je masz:**

- **WP Activity Log** – nieudane i udane logowania (także z nowych adresów), nowe konta, zmiany ról, wtyczek i ustawień;
- **Wordfence** – problemy znalezione przez jego skaner i udane logowania z adresów, które wcześniej blokował.

**Z CERT Polska, jeśli połączysz:**

- **wyniki skanowania strony z zewnątrz** z [moje.cert.pl](https://moje.cert.pl/) – np. przestarzałe wtyczki albo pliki widoczne dla wszystkich;
- **wycieki haseł** z adresami e-mail w Twojej domenie;
- **data ostatniego skanowania** – w liście „Stan zabezpieczeń” na kokpicie.

## Skąd ten pomysł

W grudniu 2026 r. włamywacze przejmowali w ten sposób strony klientów jednego z polskich hostingów. Wgrywali na kilka sekund plik do folderu `mu-plugins`, który zakładał konto w rodzaju `imie.nazwisko27@…` z hasłem aplikacji „WordPress Mobile App”, a potem plik znikał. Strony działały normalnie, a włamywacz miał do nich podwójny dostęp.

Kontrolki wyłapują to, co po takim ataku zostaje: nowe konto i nowe hasło aplikacji. Pilnują też folderu `mu-plugins` na wypadek, gdyby podrzucony plik został na dłużej.

## Alarm, gdy ktoś wyłączy wtyczkę

Wyłączona albo usunięta wtyczka sama już nikogo nie zawiadomi. Dlatego Kontrolki mają specjalny adres dla zewnętrznego monitora – na przykład darmowego [UptimeRobot](https://uptimerobot.com/), który co 5 minut sprawdza, czy na stronie jest wybrane słowo.

Adres odpowiada jednym słowem: `KONTROLKI-OK`, gdy wszystko w porządku, albo `KONTROLKI-ALARM`. Dostaniesz maila, gdy:

- zapali się czerwona lampka,
- ważna część sprawdzania się nie uda albo wyniki mają więcej niż 3 godziny,
- strona przestanie działać na HTTPS albo ktoś wyłączy zaporę Wordfence,
- ktoś wyłączy albo usunie wtyczkę,
- strona przestanie działać.

**Jak to włączyć:**

1. W WordPressie: **Ustawienia → Kontrolki**, zaznacz „Monitor z zewnątrz” i zapisz. Pojawi się adres – skopiuj go.
2. W UptimeRobot dodaj monitor typu **Keyword** (słowo kluczowe), wklej adres, wpisz słowo `KONTROLKI-OK` i ustaw powiadomienie, gdy tego słowa zabraknie.

Adres działa tylko z tajnym kluczem, więc nie publikuj go. W każdej chwili możesz wygenerować nowy klucz – stary adres przestanie wtedy działać. Wyłączenie monitora usuwa klucz, a ponowne włączenie tworzy nowy adres (trzeba go wtedy wkleić w UptimeRobot). Jeśli monitor potrafi wysyłać własne nagłówki, klucz można podać w nagłówku `X-Kontrolki-Key` – wtedy nie trafia do logów serwera. Domyślnie ta funkcja jest wyłączona.

## Połączenie z CERT Polska

Organizacje (np. szkoły, urzędy, firmy, stowarzyszenia) mogą za darmo zarejestrować swoją domenę w [moje.cert.pl](https://moje.cert.pl/) – serwisie CERT Polska. CERT co jakiś czas skanuje wtedy stronę z zewnątrz i sprawdza, czy adresy z domeny nie pojawiły się w wyciekach haseł. Kontrolki mogą pokazywać te wyniki razem z innymi lampkami:

- **wysokie** zgłoszenia ze skanowania – czerwona lampka,
- **średnie** zgłoszenia i nowe wycieki haseł – żółta lampka,
- **niskie** – tylko na liście na stronie wtyczki,
- data ostatniego skanowania – w liście „Stan zabezpieczeń” na kokpicie.

Zgłoszenie oznaczone w moje.cert.pl jako ignorowane nie zapala lampki. Lampka gaśnie sama, gdy CERT przestanie zgłaszać problem.

**Jak to włączyć:**

1. W moje.cert.pl utwórz token API (**Twoje tokeny API**).
2. W pliku `wp-config.php` na serwerze, nad linijką „That's all, stop editing” (po polsku: „To wszystko, zakończ edycję”), dopisz:
   ```php
   define( 'KONTROLKI_CERT_TOKEN', 'tu-wklej-token' );
   ```
3. W WordPressie: **Ustawienia → Kontrolki**, zaznacz „CERT Polska” i zapisz. Wtyczka sama znajdzie organizację po adresie strony.

Tokenu celowo nie wpisuje się w panelu. Dzięki temu nie trafia do bazy danych ani do jej kopii, a ktoś, kto przejmie konto w panelu, nie zobaczy go ani nie podmieni. (Kto może uruchamiać kod na serwerze, nadal może go odczytać.)

Wtyczka łączy się tylko z moje.cert.pl, tylko do odczytu: co 6 godzin (po nieudanej próbie – po 2 godzinach), po zapisaniu ustawień CERT i po kliknięciu „Pobierz teraz”. Jedno pobieranie trwa najwyżej ok. 45 sekund. Wysyła tam tylko token, nazwę domeny i identyfikator organizacji. Z wycieków bierze tylko ich liczbę i datę – nigdy adresów e-mail ani haseł. [Regulamin moje.cert.pl](https://moje.cert.pl/terms/) · [polityka prywatności](https://moje.cert.pl/privacy-policy/).

## Bezpieczeństwo i prywatność

- Lampki widzą **tylko administratorzy**. Inni użytkownicy nie widzą ani zakładki, ani widżetu.
- Wtyczka **tylko czyta** treści, konta, inne wtyczki i pliki – niczego w nich nie zmienia. Zapisuje wyłącznie własne dane w swoich opcjach: ustawienia, to, co oznaczysz jako sprawdzone, historię wysłanych maili, wyniki ostatniej kontroli bazy (z krótkimi fragmentami znalezionego kodu), dane z CERT i krótką pamięć podręczną. Stare wpisy same znikają (historia maili po 60 dniach, „sprawdzone” zdarzenia z logów po 400 dniach), a usunięcie wtyczki kasuje wszystko.
- **Domyślnie nie łączy się z żadnym zewnętrznym serwerem** i nie wysyła danych poza stronę. Wyjątki to e-maile na adres z ustawień (można je wyłączyć) i połączenie z CERT Polska – tylko jeśli sam je włączysz.
- **Maile są domyślnie krótkie**: co się zapaliło i kiedy, z linkiem do strony wtyczki – bez adresów IP, nazw kont i fragmentów kodu. Szczegóły można włączyć w ustawieniach. Gdy ktoś zmieni adres do powiadomień, poprzedni adres dostaje o tym krótką wiadomość.
- Gdy część sprawdzania się nie uda, wtyczka pokazuje ostatnie dobre wyniki, pisze o problemie na górze strony i **nie pokazuje „wszystko spokojnie”**.
- **Kod jest otwarty** (licencja GPL) – każdy może sprawdzić, co dokładnie robi.

## Czego Kontrolki nie robią

Nie blokują ataków i niczego same nie naprawiają ani nie usuwają. Pokazują, co się zmieniło, i podpowiadają, co zrobić – decyzja zawsze należy do Ciebie.

Nie zastępują zapory (np. Wordfence), aktualizacji ani kopii zapasowych. Działają razem z nimi.

## Instalacja

1. Pobierz plik `strona-dobra-kontrolki-bezpieczenstwa.zip` z zakładki **Releases** (po prawej stronie tego repozytorium).
2. W WordPressie: **Wtyczki → Dodaj nową → Wyślij wtyczkę na serwer**, wybierz plik, zainstaluj i włącz.
3. Lampki pojawią się na kokpicie razem z krótką listą „Stan zabezpieczeń” (HTTPS, Wordfence, edytor plików w panelu), a szczegóły i ustawienia w **Ustawienia → Kontrolki**.
4. Na początku część lampek będzie żółta – to obecne konta administratorów, hasła aplikacji i pliki do jednorazowego potwierdzenia. Jeśli je znasz, kliknij „Sprawdzone”.

**Wymagania:** WordPress 6.5 lub nowszy, PHP 7.4 lub nowszy.

**Język:** wtyczka jest napisana po angielsku. Tłumaczenia, także polskie, powstają w [translate.wordpress.org](https://translate.wordpress.org/), a WordPress sam je instaluje. Gdy strona jest ustawiona na język polski, strona wtyczki, widżet i e-maile są wtedy po polsku.

## Najczęstsze pytania

**Czy potrzebuję WP Activity Log albo Wordfence?**
Nie. Bez nich działa kontrola bazy danych, haseł aplikacji i plików. Z WP Activity Log widać dodatkowo logowania i zmiany w panelu, a z Wordfence – wyniki jego skanera.

**Czy działa w sieci witryn (Multisite)?**
Jeszcze nie. W sieci konta i dziennik WP Activity Log są wspólne dla wszystkich witryn, więc administrator jednej mógłby zobaczyć dane innych. W sieci wtyczka nic nie robi i tylko o tym informuje.

**Czy to coś kosztuje?**
Nie. Wtyczka jest darmowa i otwarta.

**Lampka świeci na czerwono, a to byłem ja. Co zrobić?**
Kliknij „Sprawdzone”. Lampka zgaśnie i zapali się znowu dopiero wtedy, gdy coś się zmieni.

**Dlaczego hasło aplikacji na koncie administratora świeci na żółto?**
Kto pozna takie hasło, ma pełną władzę nad stroną – bez zwykłego hasła i bez logowania dwuetapowego. Bezpieczniej założyć dla aplikacji osobne konto z mniejszą rolą, np. Redaktor. Instrukcja jest w szczegółach lampki.

**Czy jeśli kod jest publiczny, włamywacz nie nauczy się go omijać?**
Kontrolki nie opierają się na tajemnicy, tylko na pilnowaniu skutków włamania: nowych kont, haseł aplikacji, plików i ustawień. Tak samo działają inne otwarte wtyczki bezpieczeństwa, np. Wordfence. Żadna wtyczka nie daje stuprocentowej pewności – kto ma pełny dostęp do serwera, może zmienić każdą z nich. Dlatego warto podpiąć zewnętrzny monitor: zawiadomi Cię, gdy ktoś wyłączy albo usunie wtyczkę.

## Licencja

GPL-2.0-or-later. Możesz używać, zmieniać i udostępniać dalej na tych samych zasadach.

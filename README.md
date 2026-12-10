# ScriptScanner

Lokalny prototyp do pasywnej analizy potencjalnie szkodliwych skryptów
PowerShell, JavaScript i Bash. Program traktuje wejście wyłącznie jako dane:
nie uruchamia skryptu, nie importuje go i nie przekazuje jego treści do powłoki.

Projekt realizuje wymagania z dokumentu `Informatyka_sledcza.pdf` i obejmuje:

- rozpoznawanie języka po rozszerzeniu, shebangu i cechach treści,
- SHA-256, SHA-1 i MD5 niezmienionego pliku źródłowego,
- sygnatury YARA, reguły strukturalne Semgrep, diagnostykę ShellCheck
  oraz analizę AST w Esprimie i PowerShell Parser API,
- detekcję Base64, sekwencji `\xNN` / `\uNNNN`, konkatenacji i długich linii,
- pasywną defuskację obsługiwanych literałów,
- ekstrakcję i normalizację URL, domen oraz adresów IPv4,
- sprawdzenie IOC z rozróżnieniem połączenia, żądania URL, DNS, zezwolenia,
  blokady i samej wzmianki w logu,
- dowody wywołania skryptu według pełnej ścieżki albo SHA-256 skryptu,
- opcjonalny, jednorazowy odczyt dostępnej historii Windows/Linux,
- lokalne znaczniki UTC i opcjonalny NTP,
- jawnie opcjonalne zapytania VirusTotal API v3 lub URLhaus,
- szczegółowy raport terminalowy oraz wersjonowane pliki JSON i PDF,
- automatyczne rozbrajanie URL, domen i IP we wszystkich raportach.

## Wymagania

- Python 3.11 lub nowszy,
- pakiet `static-analysis` dla YARA, Semgrep i Esprimy oraz lokalne
  `shellcheck` i `pwsh` (lub Windows PowerShell) dla pełnego zestawu,
- sieć nie jest potrzebna do podstawowej analizy.

## Struktura kodu

Kod jest celowo spłaszczony. Wszystkie moduły produkcyjne znajdują się
bezpośrednio w `src/`; nie ma dodatkowego katalogu pakietu:

```text
src/
├── main.py        # główny punkt uruchomienia analizatora
├── pipeline.py
├── reporting.py
├── rules.py
└── ...
```

## Szybki start

Na Windows x64, jeśli działa już polecenie `py`, uruchom z CMD
`install.cmd`. Instalator dodaje zależności do Pythona wybranego przez
`py`, a w razie potrzeby pobiera ShellCheck i dodaje go do `PATH`
użytkownika. Następnie otwórz nowe okno CMD i uruchom
`py src/main.py examples/engine_check.sh`.

Instalacja:

```powershell
python -m pip install '.[static-analysis]'
scriptscanner .\examples\benign.js
```

Uruchomienie bez instalacji:

```powershell
python .\src\main.py .\examples\benign.js
```

Domyślnie program pokazuje wynik i postęp w terminalu. Trwały zapis raportów
włącza się przez `--mode raport`. Każdy zapis
trafia do osobnej wersji w katalogu `raport`:

```text
raport/
└── benign-javascript__2026-11-15_14-30-00-123_UTC__sha256-82c35902/
    ├── raport.json
    ├── raport.pdf
    ├── evidence.bin     # dokładne bajty analizowanego pliku
    ├── SHA256SUMS      # sumy wszystkich pozostałych plików tej analizy
    └── deobfuscated.txt  # tylko gdy wykonano przekształcenia
```

Przykłady trybów:

```cmd
python src\main.py examples\benign.js
python src\main.py examples\benign.js --mode raport
python src\main.py examples\benign.js --mode raport --type pdf
python src\main.py examples\benign.js --mode raport --type json
```

- bez `--mode` - terminal, bez trwałego zapisu raportów,
- `--mode raport` - terminal oraz JSON i PDF,
- `--mode raport --type pdf` - terminal oraz PDF,
- `--mode raport --type json` - terminal oraz JSON,
- `--type all` - jawny odpowiednik domyślnego zestawu JSON i PDF w trybie raportu.

Opcja `--type` jest poprawna wyłącznie razem z `--mode raport`.

Każdy tryb zapisu raportu tworzy kopię dowodową i manifest. W katalogu
wynikowym można sprawdzić pliki poleceniem `sha256sum -c SHA256SUMS` lub
porównać wartości z wynikiem `Get-FileHash -Algorithm SHA256` w PowerShell.
`evidence.bin` może zawierać szkodliwy kod i surowe IOC. Kopia po defuskacji
służy do odczytu. Analizator rozbraja w niej IOC, upraszcza literały i usuwa
zbędne końcowe odstępy. Na całej długości pliku szuka samodzielnych bloków
martwego kodu, w tym wielowierszowych. Przykładowe warunki to
`false || (2 === 3)` w JavaScript, `$false -or (2 -eq 3)` w PowerShell
i `[[ 2 -eq 3 && 1 != 0 ]]` w Bash.

Uproszczenie obejmuje bloki puste lub z samymi wyrażeniami liczbowymi w
JavaScript i PowerShell oraz bloki z pojedynczym `:` w Bash. Zachowuje podział
na linie, pomija alternatywne gałęzie i omija komentarze oraz rozpoznane
literały wielowierszowe. Przy niejednoznacznej składni zakres porządkowania
może się skończyć wcześniej.

Porządkowanie obejmuje także pętle, których treść jest pomijana już przy
pierwszym sprawdzeniu warunku. Przykłady to `while (false) { 42; }` i
`for (let i = 0; i < 0; i++) { 42; }` w JavaScript oraz
`for (; $false; $i++) { 42 }` w PowerShell. Bash obsługuje również
`until [[ 1 -eq 1 ]]; do :; done` i `for item in; do :; done`.
Porządkowanie zachowuje inicjalizacje wywołujące polecenie lub przypisujące
wartość istniejącej zmiennej.

W JavaScript opcjonalna Esprima pozwala pomijać w kopii do odczytu
nieużywane deklaracje funkcji wewnątrz innych funkcji oraz prywatne
deklaracje modułów. Eksporty, callbacki i przypadki z dynamicznym
`eval` pozostają w kopii. Raport nadal uwzględnia wskaźniki i detekcje
z treści pominiętych funkcji.

Próbka `examples/dead_code_across_file.js` zawiera pętle o zerowej
liczbie iteracji i nieużywane funkcje lokalne obok działających części
raportu magazynowego. W JSON wpisy `dead-code` oraz `unused-function`
podają numery linii uproszczeń. Krótki komentarz ScriptScanner pojawia się
w pierwszej linii usuniętego bloku, pętli lub funkcji w `deobfuscated.txt`.
Podaje numer lub zakres linii w oryginalnym skrypcie.

Pierwsza strona PDF pokazuje liczbę detekcji, detekcji wysokich lub
krytycznych i IOC. Przy detekcjach widać poziom ważności. Sekcja IOC pokazuje
typ i rozbrojoną wartość każdego wskaźnika. Dłuższe sekcje mają nagłówek
kontynuacji na kolejnych stronach A4.

Po aktualizacji kodu uruchom analizę ponownie i otwórz raport ze ścieżki
wypisanej w terminalu. Każdy przebieg tworzy nowy katalog wynikowy. Jeśli
korzystasz z polecenia `scriptscanner` zainstalowanego przez `pip`, po
aktualizacji repozytorium zainstaluj pakiet ponownie lub uruchom
`python src/main.py` bezpośrednio z repozytorium.

## Własne reguły

Użyj `--rules zasady.json` w dowolnym trybie. Plik UTF-8 zawiera tablicę
do 32 reguł i może mieć do 64 KiB. Każda reguła szuka tekstu literalnego
bez rozróżniania wielkości liter, zarówno w oryginale, jak i w kopii po
defuskacji. Identyfikator zaczyna się od `CUSTOM-` i zawiera wielkie litery,
cyfry lub łączniki. Ważność to `low`, `medium`, `high` albo `critical`.

```json
[
  {
    "id": "CUSTOM-MARKER",
    "title": "Znacznik projektu",
    "description": "Wykrywa tekst wymagający weryfikacji.",
    "severity": "medium",
    "languages": ["javascript", "powershell", "bash"],
    "literal": "REVIEW_MARKER"
  }
]
```

## Silniki analizy statycznej

Zainstaluj pakiet w środowisku wirtualnym, z którego uruchamiasz analizator.
ShellCheck i PowerShell instalujesz osobno, jeśli brakuje ich w `PATH`.
Na Windows ShellCheck jest dostępny przez `winget install --id koalaman.shellcheck`,
a na Ubuntu przez `sudo apt-get install shellcheck`. PowerShell Parser API jest
częścią PowerShell i działa przez `pwsh` lub `powershell.exe`.

| Silnik | Język wejścia | Wynik |
|---|---|---|
| YARA | PowerShell, JavaScript, Bash | Dopasowania sygnatur bajtowych na poziomie pliku |
| Semgrep | JavaScript, Bash | Dopasowania lokalnych reguł składniowych |
| ShellCheck | Bash | Diagnostyka składni i ryzykownych praktyk |
| Esprima | JavaScript | Detekcje wywołań dynamicznych i rozpoznawanie nieużywanych deklaracji w AST |
| PowerShell Parser API | PowerShell | Detekcje dynamicznych poleceń i tworzenia `ScriptBlock` w AST |

Silniki uruchamiają się automatycznie dla właściwego języka. Analizują
oryginał i kopię po defuskacji, gdy powstała. Instalacja podstawowa
(`python -m pip install .`) nadal pozwala używać wbudowanych reguł.
Sekcja **Status narzędzi analizy** podaje stan każdego przebiegu, również
przy braku narzędzia, błędzie lub częściowej analizie. JSON 1.3 udostępnia
te informacje jako `engine_runs`.

Silniki korzystają z lokalnych reguł bez pobierania konfiguracji w trakcie
skanu. Pliki robocze pod `--output` są usuwane po przebiegu. Esprima może
zgłosić częściową analizę przy nowszej składni JavaScript, a parser
PowerShell pomija tekst z możliwymi dyrektywami odczytu zasobów.

### Sprawdzenie silników na próbkach

Po instalacji silników przekaż pliki analizatorowi:

```powershell
python src/main.py examples/engine_check.js
python src/main.py examples/engine_check.sh
python src/main.py examples/engine_check.ps1
```

W sekcji **Status narzędzi analizy** każdy silnik przypisany do pliku
powinien mieć stan `ZAKONCZONO`. Gdy powstanie kopia po defuskacji,
jej statusy pojawiają się pod podpisem **Kopia po defuskacji**. W sekcji **Detekcje**
sprawdź poniższe identyfikatory. Próbki zawierają funkcje bez wywołań
oraz komentarze dobrane do sygnatur YARA.

| Próbka | Oczekiwane identyfikatory |
|---|---|
| `engine_check.js` | `YARA-JS-001`, `SEMGREP-JS-001`, `ESPRIMA-JS-001` |
| `engine_check.sh` | `YARA-SH-001`, `SEMGREP-SH-001`, `SC2086` |
| `engine_check.ps1` | `YARA-PS-001`, `PSAST-001`, `PSAST-002` |

Przykład kontrolny `examples/benign.js` pozwala zobaczyć zakończony
przebieg bez dopasowań. Zapis JSON włączysz parametrami
`--mode raport --type json`. Pole `engine_runs` zawiera stany silników,
a `findings` zawiera identyfikatory reguł.

## Korelacja z logiem

Log może być tekstem, CSV, JSONL, XML zdarzeń Windows albo surowym logiem
Linux Audit. Pliki obsługują UTF-8 oraz UTF-16 z BOM. Analizator nie łączy się
z adresem znalezionym w logu.

```powershell
scriptscanner .\sample.ps1 --connection-log .\dns.log --connection-log .\proxy.csv
```

Domyślne limity to 5 MB dla skryptu, 10 MB i 100 000 wierszy dla jednego logu.

Raport oddziela zdarzenie połączenia (`TAK`), żądanie URL, blokadę, zezwolenie,
DNS oraz samą wzmiankę. Dopasowanie hosta adresu URL jest oznaczone jako
`TYLKO HOST URL`, nigdy jako potwierdzenie użycia całego URL.
`NIE WYKRYTO` oznacza brak dowodu w rozpoznanych zdarzeniach danego rodzaju.
`NIE SPRAWDZONO` oznacza brak odpowiednich danych, np. niedostępny lub pusty
dziennik, wyłączony audyt albo sam tekst bez zdarzeń sieciowych.
Brak dowodu nie oznacza, że zdarzenia nigdy nie było.

## Historia własnego komputera i uruchomienia skryptu

```cmd
python src\main.py examples\benign.js --system-history --mode raport
python src\main.py examples\benign.js --system-history --history-hours 168 --history-max-events 5000 --mode raport
```

Windows: odczyt Sysmon (1, 3, 22) i Security (4688, 5156, 5157) przez
`wevtutil`. Linux: `journalctl` oraz bieżący `/var/log/audit/audit.log`.
Odczyt dotyczy domyślnie ostatnich 24 godzin i maksymalnie 1000 wpisów na
dziennik; raport podaje zakres oraz ograniczenia. Logowanie musiało być
włączone wcześniej. Niektóre źródła wymagają administratora/roota; brak dostępu
jest odnotowany bez przerywania analizy. Program nie włącza audytu.

Dowody uruchomienia można też dostarczyć jako plik:

```cmd
python src\main.py sample.ps1 --execution-log zdarzenia.xml --mode raport
```

Potwierdzenie wywołania wymaga zdarzenia utworzenia procesu i dokładnej ścieżki
argumentu skryptu (z katalogiem roboczym dla ścieżek względnych) albo jawnego
SHA-256 **skryptu** w obsługiwanym formacie JSONL. Sama nazwa, historia powłoki,
zdarzenie PowerShell 4104 i hash interpretera nie wystarczają. Dowód wywołania
nie dowodzi ukończenia skryptu; sama ścieżka nie potwierdza jego dawnej treści.

Przeniesiony plik może mieć inną ścieżkę niż w logach. Do takiej analizy służy
`--original-script-path`. Bezpieczna demonstracja na syntetycznych dowodach:

```cmd
python src\main.py examples\suspicious_obfuscated.ps1 --connection-log examples\history_demo.jsonl --original-script-path C:\demo\suspicious_obfuscated.ps1 --mode raport
```

Ten przykład pokazuje wywołanie skryptu, połączenie do IP i zablokowaną próbę
do URL. To dane demonstracyjne, nie historia Twojego komputera. Powiązanie
sieci z wywołaniem skryptu wymaga zgodnego hosta i `ProcessGuid`; sam PID lub
wspólny adres nie są podstawą takiego przypisania.

Dokładne znaczenie statusów opisuje
[docs/CONNECTION_CORRELATION.md](docs/CONNECTION_CORRELATION.md).

Wszystkie obserwable w terminalu i plikach są rozbrojone, na przykład
`hxxps://bad[.]example/a`, `192[.]0[.]2[.]10` i `bad[.]example`. Parser logów
rozpoznaje taką postać wyłącznie wewnętrznie na potrzeby porównania.

## Funkcje sieciowe

Funkcje sieciowe są zablokowane, dopóki nie zostanie podana jawna flaga.
Klucz API jest pobierany ze zmiennej środowiskowej, a nie z argumentu procesu.

```powershell
$env:INFA_SLED_API_KEY = "..."
scriptscanner .\sample.js `
  --enable-network `
  --ntp-server time.example.org `
  --reputation virustotal
```

Alternatywnie użyj `--reputation urlhaus`. Do dostawcy trafiają wyłącznie
wykryte IOC, nigdy plik lub pełna treść skryptu. Zapytanie IOC może jednak
ujawnić dostawcy dane wrażliwe; szczegóły opisuje `docs/SECURITY.md`.

## Najważniejsze opcje CLI

```text
--mode terminal|raport         (domyślnie: terminal)
--type json|pdf|all            (tylko z --mode raport)
--output PATH                  (domyślnie: raport)
--max-file-size BYTES
--connection-log PATH          (można powtórzyć)
--execution-log PATH           (można powtórzyć)
--system-history               (jednorazowy odczyt Windows/Linux)
--history-hours N              (domyślnie 24; zakres 1–8760)
--history-max-events N         (domyślnie 1000; zakres 1–10000)
--original-script-path PATH    (pełna ścieżka skryptu na maszynie z logów)
--enable-network
--ntp-server HOST
--reputation virustotal|urlhaus
--api-key-env NAZWA_ZMIENNEJ
--timeout SEKUNDY
```

Pełna pomoc jest dostępna przez `scriptscanner --help`.

## Demonstracja obfuskacji i historii połączeń

Repozytorium zawiera bezpieczne próbki tekstowe PowerShell, JavaScript i Bash z
Base64, sekwencjami hex, konkatenacją oraz podejrzanymi nazwami. Nie uruchamiaj
ich jako skryptów - podawaj je wyłącznie analizatorowi z właściwym logiem:

```cmd
python src\main.py examples\suspicious_obfuscated.ps1 --connection-log examples\connection_history.log --mode raport
python src\main.py examples\suspicious_obfuscated.js --connection-log examples\connection_history_javascript.log --mode raport
python src\main.py examples\suspicious_obfuscated.sh --connection-log examples\connection_history_bash.log --mode raport
```

Oczekiwany rezultat obejmuje detekcje podejrzanych konstrukcji, trzy sygnały
obfuskacji, IOC z oryginalnej i przekształconej treści oraz dokładne i hostowe
dopasowania do logu. Blokady są prezentowane jako zablokowane próby, a zezwolenia jako
dozwolone próby. Dowód dotyczący IP hosta URL nie potwierdza samego URL.
Trzeci adres w logu jest wpisem kontrolnym i nie powinien zostać dopasowany.

## Testy

```powershell
python -m unittest discover -s tests -t . -v
python -m compileall -q src tests
```

Każda funkcja produkcyjna ma test bezpośredni lub test przepływu, a krytyczne
granice wejścia mają przypadki błędne. Szczegółowa mapa znajduje się w
`docs/TESTING.md`.

## Ograniczenia prototypu

- To narzędzie wspomagające analizę, nie antywirus i nie sandbox dynamiczny.
- Brak detekcji nie oznacza, że skrypt jest bezpieczny.
- Analiza obejmuje deterministyczne reguły tekstowe oraz ograniczony zestaw
  reguł i diagnostyk poszczególnych silników.
- Defuskacja celowo obsługuje ograniczone, jednoznaczne transformacje i nigdy
  nie interpretuje uzyskanego kodu.
- Odczyt systemu wymaga `--system-history`. Nie odtwarza usuniętych logów,
  nie odzyskuje zdarzeń sprzed włączenia audytu i nie gwarantuje pełnej historii.
- Linux: obsługiwane są wychodzące wpisy UFW, Audit EXECVE (x86-64, i386,
  aarch64) oraz XML Sysmon w `MESSAGE` dziennika. Samo journald nie zapewnia
  rejestracji wszystkich połączeń ani wszystkich uruchomień.

Architekturę, infrastrukturę, model zagrożeń i pokrycie wymagań opisano w
katalogu `docs/`.

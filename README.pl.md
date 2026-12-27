# LogHunt Lab

**Języki:** [English](README.md) | Polski

LogHunt Lab to lekka, działająca lokalnie aplikacja desktopowa do nauki analizy logów i wyszukiwania śladów cyberataków. Uczniowie oraz początkujący administratorzy systemów muszą ćwiczyć analizę logów SSH, serwerów WWW i zapory sieciowej, ale pełne systemy SIEM bywają zbyt złożone i wymagające dla komputera początkującego użytkownika. LogHunt Lab łączy realistyczne dane treningowe, prowadzone zadania dochodzeniowe i podstawowe narzędzia analityczne w jednej aplikacji.

## Dla kogo jest aplikacja?

Aplikacja jest przeznaczona dla uczniów i początkujących osób uczących się administracji Linuksem, pracy w SOC oraz umiejętności Blue Team. To narzędzie edukacyjne, a nie zamiennik produkcyjnego systemu SIEM ani platformy reagowania na incydenty.

## Funkcje

- Generowanie powtarzalnych, syntetycznych scenariuszy: atak brute force na SSH, skanowanie portów UFW, atak na serwer nginx, podejrzana aktywność `sudo` i błędy zadań `cron`.
- Importowanie i analizowanie obsługiwanych logów `auth.log`/SSH, nginx access oraz UFW.
- Wyszukiwanie wczytanych logów i wyróżnianie zdarzeń dopasowanych przez reguły wykrywania; duże logi są stronicowane, a wyszukiwanie ma krótkie opóźnienie, aby interfejs pozostał responsywny.
- Tworzenie, edytowanie, wyszukiwanie, filtrowanie, importowanie i eksportowanie reguł wykrywania opartych na wyrażeniach regularnych.
- 14 zadań dochodzeniowych o rosnącym poziomie trudności w pięciu scenariuszach; na podstawie zaimportowanych logów dostępne są również zadania, dla których znaleziono dowody. Po odpowiedzi aplikacja pokazuje wyjaśnienie i odnośniki do konkretnych wierszy logu.
- Wykresy statystyk zdarzeń i dopasowań oraz ciemny i jasny motyw.
- Regulację rozmiaru tekstu od 80% do 160%; ustawienie jest zapisywane lokalnie.
- Zapisywanie pełnych dochodzeń, ponowne otwieranie zapisanych zdarzeń i dopasowań w aplikacji oraz eksport wyników do CSV, JSON, Markdown lub drukowalnego PDF.
- Opcjonalne powiadomienia systemu Linux o wykryciu dopasowań o krytycznym poziomie ważności.

## Prezentacja i zrzuty ekranu

Poniżej znajduje się krótka, zapętlona prezentacja aplikacji. Kliknij ją, aby otworzyć GIF w pełnym rozmiarze. Dalej znajdziesz zrzuty ekranu głównych kart.

<p align="center">
  <a href="docs/demo.gif"><img src="docs/demo.gif" alt="Zapętlona prezentacja aplikacji LogHunt Lab" width="900"></a><br>
  <sub>LogHunt Lab w działaniu · Kliknij podgląd, aby zobaczyć animację w pełnym rozmiarze</sub>
</p>

<table>
  <tr>
    <td><strong>Logs</strong><br><a href="docs/screenshots/logs.png"><img src="docs/screenshots/logs.png" alt="Karta Log Explorer" width="480"></a></td>
    <td><strong>Detection Rules</strong><br><a href="docs/screenshots/detection-rules.png"><img src="docs/screenshots/detection-rules.png" alt="Karta Detection Rules" width="480"></a></td>
  </tr>
  <tr>
    <td><strong>Quests</strong><br><a href="docs/screenshots/quests.png"><img src="docs/screenshots/quests.png" alt="Karta Investigation Quests" width="480"></a></td>
    <td><strong>Analytics &amp; Report</strong><br><a href="docs/screenshots/analytics-report.png"><img src="docs/screenshots/analytics-report.png" alt="Karta Analytics and Report" width="480"></a></td>
  </tr>
  <tr>
    <td><strong>Saved Investigations</strong><br><a href="docs/screenshots/saved-investigations.png"><img src="docs/screenshots/saved-investigations.png" alt="Karta Saved Investigations" width="480"></a></td>
    <td></td>
  </tr>
</table>

## Jak działają zadania

Wybierz wygenerowany scenariusz albo zaimportuj obsługiwany log. Zadanie jest dostępne tylko wtedy, gdy wczytane dane zawierają dowody potrzebne do udzielenia odpowiedzi. Po wysłaniu odpowiedzi aplikacja od razu pokazuje informację zwrotną, krótkie wyjaśnienie i odwołania do numerów wierszy w oryginalnym logu. Czternaście zadań ma poziomy Beginner, Intermediate i Advanced; dotyczą nieudanych i udanych logowań SSH, aktywności `sudo`, skanowania portów UFW, podejrzanych żądań WWW oraz błędów `cron`. Zaimportowane logi udostępniają tylko zadania, dla których parser potrafi znaleźć wystarczające dowody. Postęp i liczba prób są zerowane przy ponownym uruchomieniu aplikacji.

## Przykładowe reguły wykrywania

Dodaj je w karcie **Detection Rules**. Wzorce są wyrażeniami regularnymi wyszukiwanymi w surowym wierszu logu. Podczas tworzenia reguły wybierz podany typ logu i poziom ważności.

| Przykład reguły | Typ logu | Wzorzec regex | Co wykrywa |
| --- | --- | --- | --- |
| Nieudane logowania SSH | `auth` | `Failed password for .* from \S+ port \d+ ssh2` | Nieudaną autoryzację SSH hasłem |
| Zablokowane próby UFW | `ufw` | `\[UFW BLOCK\].*SRC=\S+.*DPT=\d+` | Zablokowany ruch z adresem źródłowym i portem docelowym |
| Podejrzane próby WWW | `nginx` | `(?:UNION(?:%20|\s)+SELECT|/\.\./|%27.*OR)` | Typowe ślady SQL injection i path traversal |
| Wrażliwe polecenie sudo | `auth` | `sudo:.*COMMAND=.*/etc/shadow` | Polecenie sudo odwołujące się do pliku haseł shadow |
| Błąd wyjścia zadania cron | `auth` | `CROND\[.*\].*(?:CMDOUT|No space left on device)` | Wyjście polecenia cron lub brak miejsca na dysku |

To przykłady edukacyjne, a nie gotowe reguły produkcyjne. Dopasuj wyrażenia do formatu logów i środowiska, które analizujesz.

## Jak projekt realizuje wymagania zadania?

- **Konkretny problem:** Początkujący potrzebują praktycznego sposobu nauki analizy logów bez instalowania i konfigurowania pełnego systemu SIEM.
- **Użytkownicy:** Uczniowie i początkujący administratorzy Linuksa poznający podstawy SOC i Blue Team.
- **Korzyść:** Można ćwiczyć offline na wygenerowanych lub zaimportowanych logach, otrzymywać informację zwrotną popartą dowodami i wracać do zapisanych dochodzeń bez serwera ani konta w chmurze.
- **Podstawowe wymagania aplikacji:** Interfejs umożliwia importowanie i analizowanie logów, pełne zarządzanie regułami wykrywania (CRUD), zarządzanie zapisanymi dochodzeniami, walidację danych oraz trwały zapis w lokalnej bazie SQLite.
- **Dodatkowe funkcje:** Wykresy analityczne, eksport raportów, ciemny i jasny motyw, opcjonalne powiadomienia oraz automatyczne testy.

Aplikacja służy do nauki. Generowane logi są syntetyczne, a wyników analizy nie należy traktować jako produkcyjnych alertów bezpieczeństwa.

## Znane ograniczenia

- Analiza działa offline i obsługuje opisane formaty `auth.log`/SSH, nginx access oraz UFW; nie importuje Windows Event Logs ani dowolnych formatów producentów.
- Wpisy `cron` zwykle nie zawierają sieciowego adresu źródłowego, dlatego liczba **Source IPs** może wynosić `0` dla zbioru zawierającego wyłącznie logi cron.
- Powiadomienia w Linuksie wymagają opcjonalnego programu `notify-send`; nie są dostępne w kompilacji dla Windows.
- Okna dialogowe CustomTkinter mogą być przycięte na wyjątkowo wąskich ekranach. Główne okno ma minimalną szerokość 1000 pikseli i zmienia układ elementów nagłówka przy zmniejszeniu szerokości.

## Technologie

- Python 3
- CustomTkinter — interfejs desktopowy
- SQLite (`sqlite3`) — lokalne ustawienia, reguły, dochodzenia i postępy w zadaniach
- Matplotlib — wykresy analityczne
- Pytest — testy automatyczne

## Instalacja i uruchomienie

### 1. Windows 10 lub 11

Zainstaluj Python 3.12, pobierz lub sklonuj projekt i otwórz PowerShell w katalogu projektu. Aby uruchomić aplikację z kodu źródłowego:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python main.py
```

Aby zamiast tego zbudować i uruchomić samodzielny plik wykonywalny:

```powershell
.\build_windows.ps1
.\dist\LogHuntLab.exe
```

Skrypt tworzy odizolowane środowisko `.venv-build` i plik `dist\LogHuntLab.exe`. Można też pobrać artefakt `LogHuntLab-windows` z workflow **Build Windows executable** w GitHub Actions repozytorium. Plik wykonywalny należy budować w systemie Windows i nie jest on podpisany. Baza danych Windows znajduje się w `%APPDATA%\LogHunt Lab\loghunt.db`.

### 2. Linux (Fedora i inne dystrybucje)

Za pomocą menedżera pakietów swojej dystrybucji zainstaluj Python 3, pip, obsługę środowisk wirtualnych oraz Tkinter. Przykłady:

```bash
# Fedora
sudo dnf install python3 python3-pip python3-tkinter

# Ubuntu lub Debian
sudo apt update
sudo apt install python3 python3-pip python3-venv python3-tk

# Arch Linux
sudo pacman -S python python-pip tk
```

W innych dystrybucjach zainstaluj odpowiedniki pakietów Python, pip, venv i Tk/Tkinter; ich nazwy mogą się różnić. Następnie w katalogu projektu utwórz środowisko wirtualne, zainstaluj zależności aplikacji i ją uruchom:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python main.py
```

Aplikacja w razie potrzeby utworzy lokalną bazę SQLite w `data/loghunt.db`. Nowe dochodzenia są zapisywane wraz ze zdarzeniami i dopasowaniami reguł, dzięki czemu można je ponownie otworzyć na karcie **Saved Investigations**; starsze wpisy pozostają dostępne jako podsumowania. Powiadomienia w Linuksie są opcjonalne i wymagają programu `notify-send` (na przykład pakietu `libnotify` w Fedorze); nie są dostępne w kompilacji dla Windows.

## Uruchamianie testów

Aktywuj środowisko wirtualne, a następnie uruchom w katalogu projektu:

```bash
pytest
```

## Struktura projektu

```text
.
├── data/                       # Lokalna baza SQLite (tworzona w razie potrzeby)
├── docs/                       # Zrzuty ekranu i krótka prezentacja aplikacji
│   ├── demo.gif
│   └── screenshots/
├── .github/workflows/          # Workflow budujący aplikację Windows
├── build_windows.ps1           # Skrypt budujący plik Windows
├── main.py                     # Punkt wejścia aplikacji
├── requirements.txt            # Zależności Pythona
├── requirements-build.txt      # Zależności do pakowania Windows
├── src/
│   ├── charts.py               # Wykresy analityczne Matplotlib
│   ├── db.py                   # Inicjalizacja SQLite i ustawienia
│   ├── exporter.py             # Eksport CSV, JSON, Markdown i PDF
│   ├── generator.py            # Generowanie syntetycznych logów
│   ├── gui.py                  # Interfejs desktopowy CustomTkinter
│   ├── models.py               # Modele danych i walidacja
│   ├── notifier.py             # Opcjonalne powiadomienia Linux
│   ├── parsers.py              # Parsowanie logów, reguły i statystyki
│   ├── quests.py               # Wbudowane zadania dochodzeniowe
│   └── repository.py           # Zapis reguł i dochodzeń
└── tests/                      # Zestaw testów Pytest
```
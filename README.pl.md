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
- Zapisywanie pełnych dochodzeń, ponowne otwieranie zapisanych zdarzeń i dopasowań w aplikacji oraz eksport wyników do CSV, JSON, Markdown lub drukowalnego PDF.
- Opcjonalne powiadomienia systemu Linux o wykryciu dopasowań o krytycznym poziomie ważności.

## Jak projekt realizuje wymagania zadania?

- **Konkretny problem:** Początkujący potrzebują praktycznego sposobu nauki analizy logów bez instalowania i konfigurowania pełnego systemu SIEM.
- **Użytkownicy:** Uczniowie i początkujący administratorzy Linuksa poznający podstawy SOC i Blue Team.
- **Korzyść:** Można ćwiczyć offline na wygenerowanych lub zaimportowanych logach, otrzymywać informację zwrotną popartą dowodami i wracać do zapisanych dochodzeń bez serwera ani konta w chmurze.
- **Podstawowe wymagania aplikacji:** Interfejs umożliwia importowanie i analizowanie logów, pełne zarządzanie regułami wykrywania (CRUD), zarządzanie zapisanymi dochodzeniami, walidację danych oraz trwały zapis w lokalnej bazie SQLite.
- **Dodatkowe funkcje:** Wykresy analityczne, eksport raportów, ciemny i jasny motyw, opcjonalne powiadomienia oraz automatyczne testy.

Aplikacja służy do nauki. Generowane logi są syntetyczne, a wyników analizy nie należy traktować jako produkcyjnych alertów bezpieczeństwa.

## Technologie

- Python 3
- CustomTkinter — interfejs desktopowy
- SQLite (`sqlite3`) — lokalne ustawienia, reguły, dochodzenia i postępy w zadaniach
- Matplotlib — wykresy analityczne
- Pytest — testy automatyczne

## Instalacja i uruchomienie w Fedorze

Jeśli Python i Tkinter nie są jeszcze zainstalowane, doinstaluj je:

```bash
sudo dnf install python3 python3-pip python3-tkinter
```

W katalogu projektu utwórz i aktywuj środowisko wirtualne, zainstaluj zależności i uruchom aplikację:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python main.py
```

Aplikacja w razie potrzeby utworzy lokalną bazę SQLite w `data/loghunt.db`. Nowe dochodzenia są zapisywane wraz ze zdarzeniami i dopasowaniami reguł, dzięki czemu można je ponownie otworzyć na karcie **Saved Investigations**; starsze wpisy pozostają dostępne jako podsumowania. Powiadomienia systemowe są opcjonalne i wymagają programu `notify-send` (w Fedorze dostępnego w pakiecie `libnotify`).

## Budowanie pliku wykonywalnego Windows

W systemie Windows 10 lub 11 zainstaluj Python 3.12, otwórz PowerShell w katalogu projektu i uruchom:

```powershell
.\build_windows.ps1
```

Skrypt utworzy odizolowane środowisko `.venv-build` i zbuduje pojedynczy plik `dist\LogHuntLab.exe`. Aplikacja zapisuje bazę SQLite w `%APPDATA%\LogHunt Lab\loghunt.db`; Linux nadal używa `data/loghunt.db`. Plik wykonywalny należy budować w systemie Windows.

Można też uruchomić workflow **Build Windows executable** w karcie GitHub Actions repozytorium. Po zakończeniu pobierz artefakt `LogHuntLab-windows`. Plik wykonywalny nie jest podpisany, a opcjonalne powiadomienia systemowe są obecnie dostępne tylko w Linuksie.

## Uruchamianie testów

Aktywuj środowisko wirtualne, a następnie uruchom w katalogu projektu:

```bash
pytest
```

## Struktura projektu

```text
.
├── data/                       # Lokalna baza SQLite (tworzona w razie potrzeby)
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
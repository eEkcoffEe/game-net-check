# GameNetCheck 3.0

GameNetCheck — локальная система диагностики сетевых подключений приложений Windows в реальном времени. Версия **3.0** представляет собой полностью переписанное на Rust приложение с нативным GUI.

## Возможности

- Корреляция сетевых событий (ETW) и пакетов (Npcap) по процессам и PID
- Диагностика проблем TCP-соединений (повторные SYN, отсутствие ответов, RST)
- Диагностика проблем UDP-соединений (прекращение ответов, асимметрия трафика)
- DNS-трекинг: сопоставление доменов и IP-адресов по процессам
- TLS SNI: извлечение доменных имён из ClientHello
- Статистика потоков: пакеты, байты, направления, время последней активности
- Публикация IP-кандидатов в Git-репозиторий (формат Podkop: domains.lst и subnets.lst)
- Нативный GUI на egui с тёмной темой и настраиваемыми панелями

## Требования

- Windows 10/11
- [Npcap](https://npcap.com/) в режиме совместимости с WinPcap
- Права администратора (для ETW и Npcap)
- Rust 2024 edition (cargo 1.101+)
- Git (для публикации IP-кандидатов)

## Сборка

Из корня репозитория:

```powershell
$env:CARGO_TARGET_DIR = Join-Path $env:TEMP 'game-net-check-rust_target'
$env:CARGO_BUILD_JOBS = '2'

cargo build --manifest-path rust/Cargo.toml --release
```

Исполняемый файл: `%TEMP%\game-net-check-rust_target\release\game-net-check.exe`

## Запуск

Запустите от имени администратора:

```powershell
Start-Process (Join-Path $env:TEMP 'game-net-check-rust_target\release\game-net-check.exe') -Verb RunAs
```

GUI откроется автоматически. Для остановки закройте окно приложения.

## Архитектура

### Источники данных

- **ETW** (ferrisetw) — события сетевой активности процессов: connect, disconnect, send, receive
- **Npcap** (pcap) — захват сетевых пакетов в реальном времени

### Корреляция

Correlator сопоставляет пакеты с событиями ETW по FlowKey (протокол, локальный/удалённый IP и порт). Владельцы потоков хранятся во времени с TTL 120 секунд и периодической очисткой каждые 5 секунд. Пакеты без однозначного PID не приписываются целевым процессам.

### Диагностика

**TCP** (`tcp_diagnostics`):
- Повторные SYN от целевого PID без ответа
- Порог: `TCP_MIN_SYN_PACKETS = 2`, `TCP_MIN_WAIT_US = 5_000_000` (5 секунд)
- Ответ (SYN+ACK или RST) удаляет попытку

**UDP** (`udp_diagnostics`):
- Прекращение ответов при продолжающейся отправке
- Пороги: `UDP_MIN_TOTAL_OUTBOUND = 20`, `UDP_MIN_ACTIVITY_US = 5_000_000`
- Хвост: `UDP_WARN_MIN_TAIL_PACKETS = 10`, `UDP_WARN_MIN_TAIL_US = 3_000_000`
- Strong: `UDP_STRONG_MIN_TAIL_PACKETS = 50`, `UDP_STRONG_MIN_TAIL_US = 10_000_000`

**DNS** (`dns_wire`, `dns_mapping`):
- Парсинг DNS-запросов и ответов (A-записи, CNAME-цепочки с защитой от циклов)
- Хранилище: 4096 записей, TTL 60 секунд
- Поиск домена: совпадение PID и IPv4, блокировка поиска при переполнении

**TLS SNI** (`tls_sni`):
- Извлечение Server Name Indication из ClientHello (extension type 0)
- Валидация hostname, дедупликация

### Публикация в Git

`git_publish` и `podkop_rules`:
- Обновление subnets.lst и domains.lst в формате Podkop
- Секции `//ИмяПроцесса.exe` с дедупликацией по всему файлу
- Фильтрация Fake-IP (198.18.0.0/15), нормализация в CIDR /32
- Preview изменений, commit и push через системный git.exe
- Настройки: `%LOCALAPPDATA%\GameNetCheck\settings.json`

## CLI

```
game-net-check [--interfaces] [--processes] [--capture IPv4]
               [--etw [IPv4]] [--etw-callback IPv4] [--capture-batch IPv4]
               [--correlate IPv4 EXE] [--record IPv4 EXE SECONDS FILE]
               [--monitor IPv4 EXE SECONDS] [--dns-monitor EXE SECONDS]
               [--replay FILE] [--dns-log-probe SECONDS]
               [--dns-log-monitor EXE SECONDS]
```

- `--interfaces`: список сетевых интерфейсов и IPv4-адресов
- `--processes`: список процессов (PID | имя)
- `--capture IPv4`: захват трафика на 10 секунд
- `--monitor IPv4 EXE SECONDS`: мониторинг с корреляцией и диагностикой
- `--dns-monitor EXE SECONDS`: мониторинг DNS-активности процесса
- `--replay FILE`: воспроизведение записи

Без аргументов запускается GUI.

## GUI

Нативное окно на egui (eframe 0.31), размер 768×722, без рамок и с прозрачностью.

**Элементы интерфейса:**
- Поиск процесса (имя или PID)
- Выбор сетевого интерфейса
- Таблица соединений с сортировкой (протокол, IP, домен, порт, статус)
- Панель кандидатов (TCP/UDP проблемы)
- Статистические карточки (пакеты, байты, DNS)
- Настройки Git (URL репозитория, ветвь, файлы)
- Preview изменений перед публикацией
- Детальные окна для потоков и кандидатов

**Обновление:**
- GUI получает снимки состояния через `Arc<Mutex<Option<Arc<SnapshotView>>>>`
- Worker-поток выполняет мониторинг и обновляет снимок
- При остановке/перезапуске PID данные очищаются, общие счётчики сохраняются

## Тестирование

```powershell
$env:CARGO_TARGET_DIR = Join-Path $env:TEMP 'game-net-check-rust_target'
$env:CARGO_BUILD_JOBS = '2'

cargo test --manifest-path rust/Cargo.toml
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
```

Юнит-тесты покрывают:
- Корреляцию событий и пакетов
- TCP/UDP-диагностику и пороги
- DNS-парсинг, хранилище и поиск
- TLS SNI извлечение
- Статистику потоков и TTL
- Podkop-правила и нормализацию CIDR
- Git-публикацию и настройки

## Ограничения

- ETW и Npcap требуют проверки на реальных Windows-системах с контролируемым трафиком
- Реальная работа в играх и на конкретных сетевых конфигурациях может потребовать дополнительной валидации
- Не запускайте отдельный драйвер: используются штатные Windows ETW и Npcap
- Пакеты без однозначного PID не приписываются целевым процессам
- При переполнении DNS-хранилища поиск блокируется на 60 секунд для защиты от ложных совпадений

## Литература

- [Npcap](https://npcap.com/)
- [Windows ETW](https://learn.microsoft.com/en-us/windows/win32/etw/etw-events)
- [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) — DNS
- [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066) — TLS SNI
- [egui](https://github.com/emilk/egui) — GUI framework
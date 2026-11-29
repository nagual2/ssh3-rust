# SSH3 поверх HTTP/3 — реализация на Rust

[![CI](https://github.com/nagual2/ssh3-rust/actions/workflows/ci.yml/badge.svg?style=flat-square)](https://github.com/nagual2/ssh3-rust/actions/workflows/ci.yml)
[![SSH3](https://img.shields.io/badge/SSH3-HTTP%2F3%20over%20QUIC-8250df?style=flat-square)](https://github.com/nagual2/ssh3-rust)
[![Rust](https://img.shields.io/badge/Rust-SSH3%20impl-dea584?style=flat-square&logo=rust&logoColor=black)](https://www.rust-lang.org)
[![quinn](https://img.shields.io/badge/quinn-QUIC%20transport-8250df?style=flat-square)](https://quinn-rs.org)
[![rustls](https://img.shields.io/badge/rustls-TLS%201.3-b31b1b?style=flat-square)](https://rustls.org)
[![Linux](https://img.shields.io/badge/Linux-native-f0883e?style=flat-square&logo=linux&logoColor=black)](#)
[![Windows](https://img.shields.io/badge/Windows-native-2f81f7?style=flat-square&logo=windows&logoColor=white)](#)
[![macOS](https://img.shields.io/badge/macOS-cross--built-a37170?style=flat-square&logo=apple&logoColor=black)](#)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue?style=flat-square)](https://www.apache.org/licenses/LICENSE-2.0)
[![Status: active](https://img.shields.io/badge/status-active-brightgreen?style=flat-square)](FROZEN.md)

[English](README.md) | **Русский** | [Deutsch](README.de.md)

SSH3 переносит семантику удалённых сессий в духе RFC 4254 на QUIC, TLS 1.3 и
HTTP/3 Extended CONNECT. Протокол сохраняет привычный SSH-сценарий — shell-сессии,
exec, выделение PTY, изменение размера окна, пересылку сигналов, прямую
TCP/UDP-пересылку портов, пересылку SSH-агента — и переносит его на
HTTP-нативный транспорт с QUIC-нативными датаграммами.

В этом репозитории находится **только реализация на Rust** — независимая
референс-реализация протокола SSH3.

> [!NOTE]
> SSH3 всё ещё экспериментальный, и имя протокола может измениться. Протокол
> сохраняет семантику сессий и каналов в стиле SSH поверх QUIC и HTTP/3
> Extended CONNECT.

> [!WARNING]
> **Этот workspace был заморожен (dormant) с 2026-10-13 по 2026-10-22; 2026-10-22
> владелец снял заморозку** с целью довести реализацию до паритета с
> Go-реализацией ([nagual2/ssh3-go](https://github.com/nagual2/ssh3-go)).
> Единственный поставляемый продукт — по-прежнему Go-реализация: этот
> репозиторий не входит ни в один релиз-артефакт, а свежий аудит всё ещё
> требуется до первого. См. [`FROZEN.md`](FROZEN.md) и [`ROADMAP.md`](ROADMAP.md).

## Позиционирование

> Независимая референс-реализация протокола SSH3 на Rust. Wire-совместима с
> [francoismichel/ssh3](https://github.com/francoismichel/ssh3) и с
> [nagual2/ssh3-go](https://github.com/nagual2/ssh3-go), но **не является их
> форком и не заменяет их**.

Этот репозиторий — **второй стек** и **эталон протокола** в семействе
реализаций SSH3. Его задача — сохранить живое второе, независимое прочтение
wire-формата, служить базой для C-порта
([nagual2/ssh3-c](https://github.com/nagual2/ssh3-c)) и дать протоколу
проверяемую, аудируемую реализацию, не привязанную к продуктовой поверхности
Go-версии.

## Требования

| Требование | Примечания |
| --- | --- |
| Rust 1.85 или новее | Крейты используют edition 2024; минимальная поддерживаемая версия — 1.85. |
| Доступ к crates.io по сети | Нужен только для первой сборки; `Cargo.lock` зафиксирован в репозитории. |
| Go toolchain (1.21+) | **Только** для кросс-имплементационных interop-тестов. Для сборки, запуска и тестирования самого Rust-кода не нужен. |
| Unix-подобная ОС | Interop-сценарии компилируются только на Unix (`#[cfg(unix)]`); остальной workspace собирается и на Windows. |

## Сборка и запуск

```bash
git clone https://github.com/nagual2/ssh3-rust.git
cd ssh3-rust
cargo build --workspace
```

Workspace даёт два бинарника:

| Бинарник | Пакет | Назначение |
| --- | --- | --- |
| `ssh3` | `ssh3-client` | Клиент SSH3: shell, exec, PTY, аутентификация, форвардинг. |
| `ssh3-rust-server` | `ssh3-server` | Сервер SSH3: сессии, PTY, аутентификация, форвардинг. |

Имена пакетов остаются `ssh3-client` / `ssh3-server` — они описывают протокол,
а не продукт; бинарники несут имя продукта, чтобы никогда не конфликтовать с
Go-реализацией в `PATH`.

Справка по обоим бинарникам прямо из workspace:

```bash
cargo run -p ssh3-client -- --help
cargo run -p ssh3-server -- --help
```

Для секретов предпочитайте файловые флаги (`--password-file`,
`--bearer-token-file`, `--oidc-client-secret-file`) передаче секретов в
командной строке: значения в `argv` утекают через историю shell, список
процессов и CI-логи.

## Быстрый старт

Rust-сервер стартует с самоподписанным сертификатом, поэтому в примерах ниже
используется `--insecure` (вместо этого закрепляйте сертификат через
`--ca-cert`, если пир находится не на той же машине).

Для **публичного сертификата** получите его любым ACME-клиентом (например,
`certbot certonly --preferred-challenges http-01 -d <домен>`) и подайте
серверу: `--cert fullchain.pem --key privkey.pem` — файлы грузятся один раз на
старте, обновлённая пара требует рестарта. Встроенная ACME-автоматика осознанно
не переносится: эталонная QUIC-only форма не завершает валидацию TLS-ALPN-01
(TCP-листенер сервер никогда не открывает).

Запуск локального сервера:

```bash
cargo run -p ssh3-server -- \
  --bind 127.0.0.1:4433 \
  --user "$USER" \
  --require-auth \
  --authorized-identity ~/.ssh/authorized_keys
```

Подключение закрытым ключом и открытие shell:

```bash
cargo run -p ssh3-client -- \
  --insecure \
  --user "$USER" \
  --identity ~/.ssh/id_ed25519 \
  https://127.0.0.1:4433/ssh3-term
```

Запуск удалённой команды вместо запроса shell:

```bash
cargo run -p ssh3-client -- \
  --insecure \
  --user "$USER" \
  --identity ~/.ssh/id_ed25519 \
  https://127.0.0.1:4433/ssh3-term \
  -- "printf 'hello from ssh3\n'"
```

Сервер сейчас принимает любой URL-путь — поддержки секретного пути пока нет
(см. раздел с ограничениями).

### Проверка ключа хоста

Клиент может закрепить сертификат сервера в файле `known_hosts`, как это делает
Go-реализация:

```bash
cargo run -p ssh3-client -- \
  -o StrictHostKeyChecking=accept-new \
  --user "$USER" \
  --identity ~/.ssh/id_ed25519 \
  https://127.0.0.1:4433/ssh3-term
```

Закрепления лежат в `~/.ssh3/known_hosts` (`%USERPROFILE%\.ssh3\known_hosts` на
Windows), по одной строке на сертификат:

```text
127.0.0.1:4433/ssh3-term x509-certificate MIIDqTCCAnugAwIBAgIU...
```

Политика `StrictHostKeyChecking` принимает значения OpenSSH: `ask` (по
умолчанию: пользователь подтверждает неизвестный хост в консоли, а сессия без
консоли его отклоняет), `yes` (принимается только закреплённый сертификат),
`accept-new` (неизвестный хост закрепляется при первом обращении) и `no`
(несовпадение только предупреждает, сессия продолжается). Политика берётся из
флага `--strict-host-key-checking`, из опции `-o StrictHostKeyChecking=` или из
ключа с тем же именем в файле `~/.ssh/config` — в этом порядке приоритета.
Проверка выполняется, только если политику задал хотя бы один из источников.

### Конфигурация клиента

Клиент читает файл ssh_config пользователя (по умолчанию `~/.ssh/config`, на
Windows — `%USERPROFILE%\.ssh\config`). Флаг `-F` называет другой файл;
нечитаемый файл игнорируется с предупреждением в stderr, как в Go-реализации.

Опция `-o` принимает ключи ssh(1): `RequestTTY`, `Term`, `EscapeChar`,
`StrictHostKeyChecking`, `LocalForward`, `RemoteForward`, `DynamicForward`,
`ProxyJump` и `ServerAliveInterval`. Значения `LocalForward`, `RemoteForward`
и `DynamicForward` записываются в синтаксисе флагов `-L`, `-R` и `-D`. Каждая
настройка разрешается с приоритетом OpenSSH: командная строка важнее опции
`-o`, опция `-o` важнее ключа файла ssh_config, а ключ важнее значения по
умолчанию.

Файл ssh_config понимает директиву `Include` (рекурсивно, с glob-паттернами,
защитой от цикла и ограничением глубины 16) и блоки `Match` с критериями
`all`, `final`, `host`, `originalhost`, `user`, `localuser` и `exec` и
отрицанием через `!`.

Флаг `-N` не открывает сессию вовсе: соединение удерживается ради
форвардов, пока клиент не прерван.

```bash
# соединение удерживается ради форвардов, без сессии
cargo run -p ssh3-client -- -N -L 8080:example.org:80 ...
```

Флаг `-V` печатает строку версии клиента в формате Go-реализации:

```text
SSH 3.0 ssh3-rust 0.1.0 experimental_spec_version=alpha-00
```

Флаг `-s`/`--subsystem` запрашивает именованную подсистему на канале
сессии вместо оболочки. `ssh3 -s sftp` запускает интерактивный SFTP-клиент
(подсистема `sftp` в стиле OpenSSH); имя, отличное от `sftp`, передаётся
серверу как есть для других поддерживаемых подсистем.

### Пересылка портов

Клиент пересылает порты в трёх направлениях, как канон ssh(1):

```bash
# -L: a local listener whose connections the server dials on the client behalf
cargo run -p ssh3-client -- -L 8080:example.org:80 ...

# -R: the server binds a port and bridges every connection to a local target
cargo run -p ssh3-client -- -R 8080:127.0.0.1:3000 ...

# -D: a local SOCKS5 proxy whose connections the server dials
cargo run -p ssh3-client -- -D 1080 ...
```

Спецификация `-L` — `[bind_address:]port:host:hostport` (с префиксом `udp://`
для дейтаграммной пересылки), `-R` —
`[bind_address:]bind_port[/udp]:target_host:target_port`, `-D` —
`[bind_address:]port`. Адрес привязки `*` слушает все интерфейсы; пересылка
без адреса остаётся на loopback.

Цель обратной пересылки разрешается на клиенте, как это делает OpenSSH, и
клиент мостит только те каналы, цель которых он запросил сам: сервер,
который попытается отправить клиент к другой конечной точке, получает отказ.

## Крейты workspace

| Крейт | Описание |
| --- | --- |
| `ssh3-proto` | Wire-формат: типы сообщений, SSH-строки и varint, кодирование и разбор SSH3-фрейминга. |
| `ssh3-core` | Рантайм конверсаций и каналов: жизненный цикл канала, потоки данных и extended-data, очереди датаграмм. |
| `ssh3-quinn` | Привязки QUIC-транспорта к `quinn`, конфигурация TLS и генерация самоподписанных сертификатов. |
| `ssh3-h3` | Bootstrap HTTP/3 и обработка Extended CONNECT (`:protocol=ssh3`), включая путь диспетчеризации датаграмм. |
| `ssh3-auth` | Помощники аутентификации: открытый ключ (ed25519, P-256, RSA), поддержка password-verifier и проверка OIDC-токенов. |
| `ssh3-client` | Рантайм и CLI-бинарник клиента: установка сессии, PTY, resize, сигналы, агент и пересылка портов. |
| `ssh3-server` | Рантайм и CLI-бинарник сервера: аутентификация, обработка сессий, PTY, форвардинг. |

`vendor/h3` — намеренный шим `[patch.crates-io]` поверх crates.io-крейта
`h3` 0.0.8. Он добавляет поддержку псевдо-заголовка `:protocol`, нужную
Extended CONNECT и отсутствующую в upstream `h3`. Не заменяйте его
upstream-крейтом — см. [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Тесты

```bash
cargo test --workspace          # весь набор: 540 тестов
cargo test -p ssh3-client       # дополнительно — кросс-имплементационная матрица
```

`cargo check --workspace --locked` проходит без обращения к сети, после того как
зависимости закэшированы.

### Кросс-имплементационная (interop) матрица

Сценарии прогоняют **настоящих пиров**, собранных из репозиториев-эталонов —
Go-бинарники из [nagual2/ssh3-go](https://github.com/nagual2/ssh3-go) и
C-бинарники из [nagual2/ssh3-c](https://github.com/nagual2/ssh3-c), — против
Rust-реализации:

| Сценарий | Rust → Go | Go → Rust | Rust → C | C → Rust |
| --- | --- | --- | --- | --- |
| exec (удалённая команда) | да | да | да | да |
| Аутентификация открытым ключом (ed25519, P-256, RSA, согласование дополнительных алгоритмов) | да | да | ed25519 | ed25519 |
| Аутентификация по паролю | да | да | — | — |
| Аутентификация OIDC (токен и интерактивный вход) | да | да | — | — |
| Shell с PTY | да | да | — | — |
| Изменение размера окна (SIGWINCH) | — | да | — | — |
| Пересылка сигналов | — | да | — | — |
| Прямая TCP-пересылка | да | да | — | — |
| Прямая UDP-пересылка (датаграммы) | да | да | да | да |
| Обратная пересылка (TCP) | да | да | да | да |
| Обратная пересылка (`/udp`) | — | — | да | да |
| Динамическая пересылка (SOCKS5) | да | — | — | — |
| Аутентификация через SSH-агент и пересылка агента | да | да | — | — |
| SFTP (интерактивный клиент и пути передачи) | да | да | — | — |
| Proxy jump (сервер пира в роли хопа) | да (один и два хопа) | — | да | да |
| Тройная цепочка (Go-хоп везёт клиента к серверу другого стека) | — | — | к C-цели | через Go-хоп |

> [!WARNING]
> Interop-тестам нужны **чекауты репозиториев-эталонов** — Go-репозиторий и
> **Go toolchain**, C-репозиторий и **C-инструментарий: `cmake` и OpenSSL 3.5
> или новее**. Переменные окружения `SSH3_GO_REPO` и `SSH3_C_REPO` указывают
> на эти чекауты: харнесс собирает из них Go- и C-пиров и прогоняет против
> них сценарии. Без пира (или без его инструментария) каждый interop-сценарий,
> которому он нужен, **пропускается** — в лог тестов уходит строка
> `skipping:` — вместо падения. Закрепляйте чекауты на тегах релизов
> реализаций: interop-матрица проверяется против конкретных релизов, а не
> против `main` (см. `M0.C.2` в [`ROADMAP.md`](ROADMAP.md)). CI прогоняет
> матрицу против релизов `v0.1.40` (Go, в нём `quic-go` v0.63.0) и `v0.5.22`
> (C). Шим `h3` 0.0.8 говорит по финальному HTTP/3 (RFC 9114) и совместим с
> Go-релизом. Сценарии компилируются только на Unix-подобных хостах.

## Совместимость с Go-реализацией

Rust-реализация говорит на том же wire-протоколе, что и Go-реализация: те же
нумерация сообщений, обрамление, потоки аутентификации и заголовки
форвардинга. Interop-матрица выше — регрессионная защита этого утверждения:
изменение в одной из реализаций, ломающее другую, валит тесты Rust-реализации.

По продуктовой поверхности Go-реализация впереди. Это поставляемый продукт,
а Rust-workspace не ставит себе задачу его повторять:

| Возможность | Go-реализация | Rust-workspace |
| --- | --- | --- |
| Shell-сессия и exec | да | да |
| PTY, resize, пересылка сигналов | да | да |
| Аутентификация по ключу, паролю, OIDC, через агента | да | да |
| Прямая TCP/UDP-пересылка | да | да (рантайм и CLI) |
| Обратная пересылка (`-R`) | да | да (runtime и CLI) |
| Динамический SOCKS (`-D`) | да | да (runtime и CLI) |
| Proxy jump (`-J`, UDP-туннель цепочки) | да | да |
| Control master / мультиплексирование соединений | да | да |
| Передача файлов (`-transfer`) | да | да |
| Секретный URL-путь | да | да |
| Публичные сертификаты (Let's Encrypt) | да | нет (осознанно не переносится — подайте сертификат certbot через `--cert`/`--key`) |
| Релизная упаковка (`.deb`, systemd-юнит, release-пайплайн) | да | да (без goreleaser) |

## Известные ограничения и аудиторские находки

Workspace заморожен со следующими открытыми пунктами. Они перечислены здесь,
чтобы никто не принял этот код за production-hardened.

| Находка | Severity | Место | Описание |
| --- | --- | --- | --- |
| F-16 | Low (pre-auth) | `ssh3-server/src/lib.rs:344-393` | При парольной аутентификации вычисленный хэш сравнивается оператором `==` с коротким замыканием вместо constant-time сравнения; блокировка после серии неудач отсутствует. |
| F-19 (остаток Rust-клиента) | Medium | `ssh3-client/src/lib.rs:1406-1411` | Битая датаграмма по-прежнему обрывает приём датаграмм в Rust-клиенте. Go-часть F-19 исправлена в Go-репозитории; остаток в Rust не исправлен. |
| F-20 | Medium | `ssh3-core/src/conversation.rs:292` | Нет бюджета каналов: `dangling_datagram_queues` — неограниченный `HashMap` по идентификатору, заданному пиром. |
| Нет лимита длины SSH-строки | High | `ssh3-proto/src/wire.rs:167` | `read_ssh_bytes` выделяет буфер по длине из peer-varint. Go-реализация ограничивает длину (`util.MaxSSHStringLen = 1<<24`); Rust — нет. |
| `max_packet_size` не клампится | High | `ssh3-quinn/src/channel.rs:364`, `ssh3-core/src/channel.rs:447` | Объявленное пиром значение принимается как есть: его не клампят к локальному максимуму и не поднимают до разумного минимума. |
| Нет `permit-open` / `permit-listen` | High | `ssh3-server/src/lib.rs:1718` | Сервер пересылает на любой адрес, который запросит пир; политики форвардинга, ограничивающей это, нет. |
| Устаревшая зависимость QUIC | Medium | `Cargo.lock` (`quinn-proto` 0.11.14) | RUSTSEC-2026-0185 (удалённое истощение памяти) и обход лимита DATAGRAM. Исправлено в `quinn-proto` 0.11.19+. Путь DATAGRAM — ядро SSH3, поэтому advisory применим к самому протоколу. |
| Минимальный сервер | — | `ssh3-server` | Только самоподписанные сертификаты, нет автоматизации публичных сертификатов, нет секретного URL-пути. |

Воркспейс собирается в `.github/workflows/ci.yml`: `cargo fmt --check`, clippy с
`-D warnings`, набор тестов и interop-матрица против закреплённого Go-релиза
`v0.1.37`. Тулчейн закреплён в `rust-toolchain.toml`, форматтер и линтер
настроены в `rustfmt.toml` и `clippy.toml`.

Кроме того, у парсера wire-формата есть вторая, асинхронная копия в
`ssh3-core/src/channel.rs:439-615`; round-trip-тесты проверяют
`ssh3_proto::Ssh3Message::parse`, который не используется в боевом пути.

## Спецификация wire-формата

Протокол, который здесь реализован, — экспериментальный черновик IETF
`draft-michel-remote-terminal-http3-00` (pre-standard). Конкретная кодировка,
которую используют реализации — раскладка сообщений, кодирование строк,
заголовки форвардинга — описана в репозитории C-порта:
[SSH3 wire protocol, rev nagual2/1](https://github.com/nagual2/ssh3-c/blob/main/docs/SPEC-wire.md).

## Документы проекта

| Документ | Назначение |
| --- | --- |
| [`ROADMAP.md`](ROADMAP.md) | План развития: ребрендинг, бэклог безопасности, восстановление инфраструктуры, условия разморозки. |
| [`FROZEN.md`](FROZEN.md) | Решение о заморозке от 2026-10-13 и его последствия для аудитов и релизов. |
| [`CHANGELOG.md`](CHANGELOG.md) | История только Rust-линии. |
| [`NOTICE`](NOTICE) | Атрибуция и происхождение импортированного кода. |
| [`SECURITY.md`](SECURITY.md) | Модель угроз, известные ограничения и порядок сообщения об уязвимости. |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Правила сборки, тестирования и участия в проекте. |

## Лицензия и атрибуция

Лицензия Apache License, Version 2.0
(<https://www.apache.org/licenses/LICENSE-2.0>).

Rust-код был **импортирован** 2026-04-02 из
[MatiasHiltunen/ssh3](https://github.com/MatiasHiltunen/ssh3) — форка
[francoismichel/ssh3](https://github.com/francoismichel/ssh3) — и впоследствии
дополнялся мейнтейнерами `nagual2`. Это не рерайт с нуля. Полная атрибуция —
в файле [`NOTICE`](NOTICE).

## Go-реализация

Поставляемая Go-реализация находится в отдельном репозитории:
[nagual2/ssh3-go](https://github.com/nagual2/ssh3-go) — форк
[francoismichel/ssh3](https://github.com/francoismichel/ssh3).

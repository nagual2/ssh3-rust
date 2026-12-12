# PARITY-NG — реестр второго поколения (трек N, волна N0) — 2026-12-12

**Замер:** Go `df3aea7` (`v0.1.42`, последний кодовый `d5d8334` = R16-1); C `fa14205` (`v0.5.25`, пост-релизный фикс `58248f7`); Rust `627c54f` (main).
**Метод:** сплошной разбор двух эталонов по волнам R7-T/R13–R16 (Go) и §10/§12/§13/§14 + волна 19 (C); каждый пункт — `файл:строка`; вердикты штаба: **переносим (волна)** / **добить (частичное)** / **исключение-кандидат (решение владельца)**.
**Итог:** 23 пункта. 17 отсутствуют в Rust целиком (~4 500 строк Go + ~3 000 C), 6 частичны. Исключение-кандидат — Windows root program (нет даже в C).

## 1. Реестр

| № | Пункт | Go | C | Rust сейчас | Вердикт |
|---|-------|----|----|-------------|---------|
| NG-1 | 0-RTT / early data | `client/client.go:335,376-401,413,576-585,259-301`; `client/tickets.go:42-90` — `Allow0RTT`, early-CONNECT с вердикт-каналом `earlyDone` (2 с ожидание), гейт `SSH3_NO_EARLY`+`WithNoEarly`+`RetryContract`, `TicketCache` с retry-флагом «c», jump-диал без early-полёта | `src/event/quic/s3_ssl.c:222-231,425,566,683,752-792,835,982` (персистентные тикет-ключи + клиент-кэш), `s3_quic_ssl.c:428-461,628-633,716-765,794-800` (NST, resume+early), `app/ssh3_client.c:4002` (`-o`-фолдинг) | отсутствует (только B21-регресс `lib.rs:6913-6917`) | **переносим — N1** |
| NG-2 | SSHole hardening остатки | `util/unix_util/linux_user.go:73-159` — граница `maxCryptPassword=256`, поле `x` | — | частично: гейт `!`/`*`/empty (`auth.rs:423`), crypt NULL (`:437`), const-time (`:448`); нет 256-границы и поля `x` | **добить — пакет R13, попутно с N1** |
| NG-3 | ConnectTimeout | `cmd/ssh3.go:1166-1167,1291-1292,1931-1942,2335-2359`; ssh2-ключевое слово `cmd/ssh2_parity.go:160-199` (дефолт 30 с, max 24 ч) | — | отсутствует | **добить — пакет R13, попутно с N1** |
| NG-4 | Флаг `-C [none\|zstd\|deflate\|lz4]` | `cmd/ssh3.go:937-940,979,1476-1479,2008,2128,2384` → `compress=` в version-string | — | частично: кодеки и announce в ядре (`compress.rs:25`, `ssh3-h3 lib.rs:28`), CLI-флага нет | **добить — пакет R13, попутно с N1** |
| NG-5 | SSHFP-vouch re-pin self-signed ротации (canon 2.4) | `cmd/ssh3.go:355-397`; `sshfp.go:167-227` | — | частично: CA-путь есть (`known_hosts.rs:234-238`), SSHFP-путь нет — тест `host_key.rs:627` пинует отказ; SSHFP-верификация есть (`sshfp.rs`) | **добить — пакет R13, попутно с N1** |
| NG-6 | Sessions park/re-attach | `park/lot.go:11-33`, `park/ring.go:19-24` (кольцо 32 КиБ), `cmd/session_park.go:16-57`, `cmd/ssh3-server.go:1454,1693-1750`, `client/session_token.go:35` | `src/ssh3/s3_ssh3_session_park.c` | отсутствует | **переносим — N5** |
| NG-7 | Reconnect держит консоль | `cmd/reconnect.go:86-205`, `reconnect_hold_*`, `console_dup_*`, `cmd/ssh3.go:1016-1020` | `app/ssh3_client.c:14475-14567` (inactive-холд, Ctrl+R re-dial), `:5906` | отсутствует | **переносим — N5** |
| NG-8 | Тикеты переживают рестарт | `internal/ticketkey/ticketkey.go:81-291`, `cmd/ssh3-server.go:1403-1405,1736` | входит в NG-1 (s3_ssl.c:222-231) | отсутствует | **переносим — N5** |
| NG-9 | Client-cert mTLS | `server_auth/client_cert.go:43-147`, `cmd/client_cert.go:20-30` | `src/event/quic/s3_ssl.c:1259-1337`, `src/ssh3/s3_ssh3_auth_srv.c:784`, `app/ssh3_client.c:1433,15241-15257,16840` | отсутствует | **переносим — N4** |
| NG-10 | Trust-store own/system + 109 CCADB | `cmd/truststore.go:57-201`, `internal/trustbundle/*`, `scripts/gen-trust-bundle/`, `trust-roots.meta` (`roots:109`) | `src/ssh3/s3_trust_store.{h,c}` (`:43-86`, `:430-460`), `app/ssh3_client.c:1428-1429,3764,4789-4794`, `scripts/gen-trust-bundle.py` + CSV | отсутствует | **переносим — N2** |
| NG-11 | UX tail: dial-walk (кап 5 с/адрес, RFC 6724), отказ голому IPv6, agent rsa-sha2 условно, fullchain-контракт | `cmd/bare_ipv6.go`, `cmd/dial_walk.go:113`, `ssh3/auth/pubkey_authentication/client/pubkey_auth.go` | — | частично: agent-флаг есть; dial-walk и bare-IPv6 нет | **добить — пакет R13, попутно с N1** |
| NG-12 | Re-dial по attach-verdict | `server.go:70-78`, `conversation.go:211-216,691-709`, `cmd/ssh3.go:2322-2328` | `app/ssh3_client.c:14475+` (Ctrl+R приаттачит парк) | отсутствует | **переносим — N5** |
| NG-13 | Own CA | `cmd/ssh3-ca/main.go:50-163`, `internal/ca/ca.go:70-333`, `internal/pki/pki.go` | **волна 19 (разморожена 20.11, `f22947c`)**: `app/ssh3_ca.c` (242), `src/ssh3/s3_ssh3_ca.c` (1039) | отсутствует | **переносим — N8** (референсы: Go R15-2 + C волна 19) |
| NG-14 | Trust update по verified anchors | `internal/trustupdate/anchors.go:33-100`, `cmd/cabundle.go` (−100), `cmd/truststore.go` (+49) | входит в NG-19 | отсутствует | **переносим — N3** |
| NG-15 | R7-T1 ca-bundle bootstrap / T2 AIA chasing / T3 Windows root program | `cmd/cabundle.go` (+139, ISRG), `cmd/aia.go` (356), `cmd/rootprogram.go` (1228 + STL-testdata) | T1+T2 в дереве: `src/ssh3/s3_ssh3_aia.c:8-13,58+` (правило «fetched trust never anchors itself»), verified chase `b890346`; T3 не начат | отсутствует | **переносим — N6**; root program — **исключение-кандидат** (нет даже в C) |
| NG-16 | rpm/apk упаковка | `.goreleaser.yaml:96-118,144-176,195-227`, `.github/workflows/release.yml` | `packaging/{deb,rpm,apk,openwrt,systemd}` | только deb (`packaging/build-deb.sh`, `packaging/debian/`) | **переносим — N7** |
| NG-17 | Trust update утилиты (fetch 30с/4 МиБ, PEM-walk, атомарная посадка+манифест, шедулер) | R16-1 (см. NG-14) | `app/ssh3_cert.c:171-200`, `s3_trust_store.c:36-38,213,301-303,338-379`, `packaging/systemd/ssh3-trust-update.{service,timer}` | отсутствует | **переносим — N3** |
| NG-18 | Системное хранилище (фаза 2) | входит в NG-10 политики | `src/os/unix/s3_trust_paths.c:19-47`, `src/os/win/s3_trust_paths.c:172-260` (Crypt32 dual-scope + Disallowed диз-фильтр); живая приёмка 13-14.11 выполнена, дефолт `own` до решения владельца | отсутствует | **переносим — N2/N6** |
| NG-19 | C: `-o`-фолдинг ключей | — | `app/ssh3_client.c:4002` | отсутствует | **добить — пакет R13, попутно с N1** (канон CLI) |
| NG-20 | Флаг `-o TrustStore` / `--trust-store` / config-ключ | `cmd/ssh3.go:966,1294-1299,1769-1773` | `app/ssh3_client.c:1428-1429,3764,4789-4794` | отсутствует | **переносим — N2** |
| NG-21 | Windows reconnect UX (inactive-холд, Ctrl+R) | NG-7/NG-12 | `app/ssh3_client.c:14475-14567`, `:5906` | отсутствует | **переносим — N5** (Windows-нога T10.2) |
| NG-22 | C park/re-attach библиотечный | NG-6 | `src/ssh3/s3_ssh3_session_park.c` | отсутствует | в составе N5 |
| NG-23 | Канон AIA «fetched trust never anchors itself» | R16-1 anchors | `s3_ssh3_aia.c:8-13` | отсутствует | **переносим — N6** (жёсткое правило дизайна) |

## 2. Частичные добивки — пакет R13 (едет попутно с N1)

NG-2 (256-граница + поле `x`), NG-3 (ConnectTimeout), NG-4 (`-C`), NG-5 (SSHFP-vouch re-pin, S/M — тест `host_key.rs:627` пинует текущий отказ, канон 2.4), NG-11 (dial-walk + bare-IPv6, S/M), NG-19 (`-o`-фолдинг, S). Сумма ≈ S×6 — отдельная микро-волна `wave/r13-tails` перед/вместе с N1.

## 3. Исключение (вердикт владельца 2026-12-12)

**Windows root program** (Go R7-T3, `cmd/rootprogram.go` 1228 строк + AuthRoot STL/Disallowed STL testdata): отсутствует даже в C (§10 T3 не начат); для rustls/webpki стека — осознанное исключение трека N. Остаток NG-15 (bootstrap + AIA chase) переносится N6 без него.

**A7 (аудит 2026-10): passwd-lookup до верификации** — остаётся **как в Go** (паритетная поза, вердикт 2026-12-12): перенос после auth — семантическое усиление, ломающее паритет поведения на сетевом NSS; компенсации уже в дереве (DoS-слоты, pre-auth таймаут, const-time).

## 4. Пины трёхсторонней матрицы (решение §9.3 №2)

Latest на момент замера: **Go `v0.1.42`** / **C `v0.5.25`**; пины Rust `v0.1.40`/`v0.5.22` отстают на два релиза каждый. Рекомендация: поднять до `v0.1.42`/`v0.5.25` регресс-прогоном в составе N0-исполнения (вкладка CI `interop` + локальная полная матрица), далее — подмена на каждый релиз эталона.

## 5. Объёмы (для календарного плана §9.2)

Полное отсутствие: ~4 500 строк Go + ~3 000 строк C. Крупнейшие семейства: PKI/trust (NG-10/13/14/17/18/20 — N2+N3+N8), reconnect-стек (NG-6/7/8/12/21 — N5), 0-RTT (NG-1 — N1), client-cert (NG-9/20 — N4), AIA (NG-15/22/23 — N6).

---

*Источники: живой код трёх репозиториев на 2026-12-12; инвентаризация — независимый проход субагента N0 (82 инструментальных захода), сводка и вердикты — штаб.*

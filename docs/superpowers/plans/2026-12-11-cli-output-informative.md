# Информативный вывод CLI — план реализации

> **Для агентных исполнителей:** для выполнения этого плана обязательно используй `superpowers:subagent-driven-development` или `superpowers:executing-plans`. Выполняй задачи по порядку и отмечай шаги чекбоксами.

**Цель:** сделать вывод `bdu` информативным для человека и стабильным для автоматизации через единый JSON-контракт, не смешивая статус с CycloneDX payload.

**Архитектура:** статистика обновления будет вычисляться на storage-уровне и передаваться в новый `BD::update_with_stats`, при этом существующий `BD::update` сохранит прежний результат. Форматирование CLI будет вынесено в отдельный модуль бинарника с общими `OutputMode` и JSON envelope; команды будут передавать в него данные, а `convert` будет печатать статус в stderr и BOM в stdout.

**Технологии:** Rust, Tokio, SQLx, Serde/serde_json, Clap, существующие интеграционные тесты Cargo.

**Спецификация:** `docs/superpowers/specs/2026-12-11-cli-output-design.md`

## Глобальные ограничения

- По умолчанию `scan`, `update` и `report` используют human-режим; JSON включается через `--output-mode json`.
- `scan --json` остаётся совместимым алиасом JSON-режима.
- Общий JSON envelope содержит `command`, `status`, `summary`, `data` и `warnings`.
- `convert` всегда оставляет CycloneDX payload единственным содержимым stdout; статус и warnings идут в stderr.
- `updated_records` считается только при изменении сериализованного payload существующего ID.
- `unchanged_records` содержит существующие ID с тем же payload; `total_records` равен сумме новых, изменённых и неизменившихся записей.
- Уникальность компонента для summary определяется по purl, иначе по `group + name + version`.
- Ключи severity: `critical`, `high`, `medium`, `low`, `info`, `unknown`; отсутствующие и неизвестные значения относятся к `unknown`.
- Существующий `BD::update -> Result<usize, String>` и C/Go API не изменяются.
- Уже созданные report artifacts не удаляются при частичном сбое; ошибка перечисляет их.

## Фокус ревью

- Повторное обновление с тем же BDU payload не должно перезаписывать ranges и должно считаться `unchanged`; тест: повторный upsert даёт `new=0`, `updated=0`, `unchanged=N`.
- Изменение только payload существующего ID должно считаться `updated` и перестраивать ranges; тест: один изменённый record даёт `updated=1` и сохраняет новый диапазон.
- Пустой scan/report должен быть успешным и явно показывать нулевые итоги; тест: SQLite CLI с пустой базой проверяет human и JSON ответы.
- Неизвестная или отсутствующая severity не должна ломать summary; тест: pure summary проверяет bucket `unknown`.
- Статус convert не должен загрязнять BOM stdout; тест: конвертация через stdin проверяет BOM в stdout и отдельный статус в stderr.

---

## Карта файлов

- `src/storage/mod.rs` — общий тип статистики BDU update и facade-методы.
- `src/storage/sqlite.rs` — сравнение payload, upsert и диапазонов SQLite.
- `src/storage/postgres.rs` — та же семантика для PostgreSQL.
- `src/bd.rs` — совместимый `update` и новый `update_with_stats`.
- `src/bin/bdu.rs` — Clap-флаги, маршрутизация команд и операции CLI.
- `src/bin/bdu/output.rs` — режим вывода, envelope, summary и human renderers; подкаталог нужен, чтобы Cargo не считал модуль отдельным binary target.
- `tests/cli.rs` — process-level проверки CLI-контрактов.
- `src/storage/sqlite.rs` (модульные тесты) — точные счётчики и повторный upsert.
- `README.md` — пользовательская документация по режимам и JSON-контракту.

---

### Task 1: Статистика BDU update без поломки старого API

**Файлы:**
- Изменить: `src/storage/mod.rs`
- Изменить: `src/storage/sqlite.rs`
- Изменить: `src/storage/postgres.rs`
- Изменить: `src/bd.rs`
- Тест: модульные тесты в `src/storage/sqlite.rs`

**Интерфейсы:**
- Потребляет: существующие `Storage::upsert_bdu`, `SqliteStorage::upsert_bdu`, `PostgresStorage::upsert_bdu`, `BD::update`.
- Производит: `pub struct BduUpdateStats { pub new_records: usize, pub updated_records: usize, pub unchanged_records: usize, pub total_records: usize }`; `Storage::upsert_bdu_with_stats(&[bdu::Component]) -> Result<BduUpdateStats, StorageError>`; `BD::update_with_stats(&self) -> Result<BduUpdateStats, String>`.

- [ ] **Шаг 1: Добавить failing test для счётчиков SQLite.**

  В существующем storage-тесте сначала upsert трёх записей и проверить `total_records == 3`, `new_records == 3`, `updated_records == 0`, `unchanged_records == 0`; повторить те же записи и проверить `0/0/3/3`; изменить payload одной записи и проверить `0/1/2/3`.

- [ ] **Шаг 2: Запустить тест и убедиться, что он падает.**

  Запустить:

  ```bash
  cargo test storage::sqlite::tests --lib
  ```

  Ожидание: FAIL, потому что статистический метод и поля ещё отсутствуют либо существующий upsert не отличает unchanged от updated.

- [ ] **Шаг 3: Реализовать `BduUpdateStats` и статистический upsert.**

  В `src/storage/mod.rs` добавить сериализуемый тип статистики и facade-метод. В SQLite и PostgreSQL перед insert/update сериализовать record один раз и получить текущий `raw_json` по ID: отсутствие строки — `new`, одинаковый payload — `unchanged`, отличающийся payload — `updated`. Для `new` и `updated` записать payload и перестроить version ranges; для `unchanged` сохранить существующие ranges. `total_records` равен `records.len()`.

  Сохранить старые методы `upsert_bdu` как тонкие обёртки, возвращающие `new_records`, чтобы текущие callers и тесты продолжили работать. В `BD` вынести существующее тело обновления в `update_with_stats`, а `update` сделать обёрткой, возвращающей `.new_records`.

- [ ] **Шаг 4: Запустить тесты и убедиться, что они проходят.**

  Запустить:

  ```bash
  cargo test storage::sqlite::tests --lib
  cargo test --test storage_sqlite
  cargo check --all-targets
  ```

  Ожидание: новые счётчики проходят, старые проверки количества новых записей и весь compile-check остаются зелёными.

- [ ] **Шаг 5: Зафиксировать задачу.**

  ```bash
  git add src/storage/mod.rs src/storage/sqlite.rs src/storage/postgres.rs src/bd.rs
  git commit -m "feat: expose BDU update statistics"
  ```

### Task 2: Общий output model и pure summary/render helpers

**Файлы:**
- Создать: `src/bin/bdu/output.rs`
- Изменить: `src/bin/bdu.rs` — подключить `#[path = "bdu/output.rs"] mod output;`
- Тест: `src/bin/output.rs` в `#[cfg(test)] mod tests`

**Интерфейсы:**
- Потребляет: `bdu_parser::bd::{Bugs, ...}`, `BduUpdateStats`, `serde_json::Value`.
- Производит: `pub(crate) enum OutputMode { Human, Json }`; `pub(crate) struct CliEnvelope`; `pub(crate) fn scan_envelope(...)`; `pub(crate) fn report_envelope(...)`; `pub(crate) fn update_envelope(...)`; `pub(crate) fn convert_envelope(...)`; human renderers для scan/update/report/convert.

- [ ] **Шаг 1: Написать failing unit tests для pure helpers.**

  Добавить тесты, которые создают synthetic `Bugs` и проверяют:

  - envelope имеет ровно верхнеуровневые поля `command`, `status`, `summary`, `data`, `warnings`;
  - summary с двумя одинаковыми purl считает один affected component;
  - компонент без purl использует fallback `group + name + version`;
  - отсутствующая и неизвестная severity попадают в `by_severity.unknown`;
  - оба значения `cvss2` и `cvss3` сохраняются в finding;
  - human renderer не печатает отсутствующие поля как `null` и содержит итог для пустого результата.

- [ ] **Шаг 2: Запустить pure tests и убедиться, что они падают.**

  Запустить:

  ```bash
  cargo test --bin bdu output::tests
  ```

  Ожидание: FAIL до создания output module и helpers.

- [ ] **Шаг 3: Реализовать output module.**

  Использовать `clap::ValueEnum` для `OutputMode`, `serde::Serialize` для envelope и `serde_json::Value` для `summary/data`. Нормализовать severity к шести фиксированным buckets, считать affected components по ключу purl или fallback, сохранять в `data.findings` текущую структуру `component`/`vuln`. Human renderer должен выводить только заполненные remediation/source/CVSS поля; JSON должен сериализовать отсутствующие optional values как `null`.

- [ ] **Шаг 4: Запустить pure tests и убедиться, что они проходят.**

  Запустить:

  ```bash
  cargo test --bin bdu output::tests
  ```

  Ожидание: PASS с проверкой summary, envelope и human-представления.

- [ ] **Шаг 5: Зафиксировать задачу.**

  ```bash
  git add src/bin/bdu/output.rs src/bin/bdu.rs src/bd.rs
  git commit -m "feat: add unified CLI output model"
  ```

### Task 3: Output modes и информативный `scan`

**Файлы:**
- Изменить: `src/bin/bdu.rs`
- Изменить: `tests/cli.rs`

**Интерфейсы:**
- Потребляет: `OutputMode`, scan envelope и renderer из `output.rs`.
- Производит: `scan` с `--output-mode human|json`; совместимый `--json`; JSON object вместо старого голого массива; human summary с SBOM, database, matching mode и findings.

- [ ] **Шаг 1: Обновить CLI tests failing-first.**

  Изменить пустой scan-тест так, чтобы `--output-mode json` парсил stdout как object и проверял `command == "scan"`, `status == "ok"`, `summary.findings == 0`, `summary.affected_components == 0`, `data.findings == []`, `warnings == []`. Добавить проверку `--json` как совместимого алиаса и human scan, содержащего database, `version-aware` и `No vulnerabilities found`.

- [ ] **Шаг 2: Запустить tests и убедиться, что они падают.**

  Запустить:

  ```bash
  cargo test --test cli scan_command
  ```

  Ожидание: FAIL, поскольку текущий JSON — массив, human output не содержит summary и нового флага нет.

- [ ] **Шаг 3: Добавить флаги и подключить scan renderers.**

  Добавить `Option<OutputMode>` `--output-mode` к `Scan` и сохранить `--json` как конфликтующий compatibility flag. Разрешить режим один раз перед вызовом scan. В JSON печатать сериализованный envelope в stdout; в human — renderer. Передавать исходные `sbom`, database и `full` в summary.

- [ ] **Шаг 4: Запустить CLI tests и убедиться, что они проходят.**

  Запустить:

  ```bash
  cargo test --test cli scan_command
  cargo test --test cli
  ```

  Ожидание: PASS; `--json` и `--output-mode json` дают одинаковый envelope, human output остаётся чистым текстом.

- [ ] **Шаг 5: Зафиксировать задачу.**

  ```bash
  git add src/bin/bdu.rs tests/cli.rs
  git commit -m "feat: make scan output informative"
  ```

### Task 4: Информативные `update` и `report`

**Файлы:**
- Изменить: `src/bin/bdu.rs`
- Изменить: `tests/cli.rs`
- При необходимости изменить: `src/bin/bdu/output.rs`

**Интерфейсы:**
- Потребляет: `BD::update_with_stats`, `update_envelope`, `report_envelope`, human renderers.
- Производит: `update` и `report` с `--output-mode human|json`; report data с `generated` и `artifacts`; partial-failure error с уже созданными путями.

- [ ] **Шаг 1: Написать failing tests для update/report result contracts.**

  В pure output tests проверить update envelope со статистикой `new=2`, `updated=1`, `unchanged=3`, `total=6` и report envelope с тремя artifacts. В process-level CLI tests добавить report на пустой SQLite и проверить human сообщение о нулевых уязвимостях и JSON `generated == false`, `artifacts == []`.

- [ ] **Шаг 2: Запустить tests и убедиться, что они падают.**

  Запустить:

  ```bash
  cargo test --bin bdu output::tests
  cargo test --test cli report_command
  ```

  Ожидание: FAIL до добавления флагов, envelope и новых render paths.

- [ ] **Шаг 3: Реализовать update output.**

  Добавить `--output-mode` в `Update`, вызвать `BD::update_with_stats`, сформировать общий envelope с четырьмя счётчиками и вывести human либо JSON. Не менять существующий `BD::update`, который продолжает возвращать число новых записей.

- [ ] **Шаг 4: Реализовать report output и tracking artifacts.**

  Добавить `--output-mode` в `Report`. Формировать summary до генерации, а после каждого успешного PDF/XLSX/HTML добавлять artifact `{type, path}`. При частичном сбое вернуть `CliError::runtime` с причиной и уже созданными путями; не удалять эти файлы. При пустом bugs вернуть успешный envelope с `generated: false` и пустым artifacts.

- [ ] **Шаг 5: Запустить tests и убедиться, что они проходят.**

  Запустить:

  ```bash
  cargo test --bin bdu output::tests
  cargo test --test cli
  cargo check --all-targets
  ```

  Ожидание: PASS; update/report используют общий envelope, пустой report не создаёт artifacts, старый библиотечный update API компилируется.

- [ ] **Шаг 6: Зафиксировать задачу.**

  ```bash
  git add src/bin/bdu.rs src/bin/bdu/output.rs tests/cli.rs
  git commit -m "feat: improve update and report output"
  ```

### Task 5: Статус `convert` и документация

**Файлы:**
- Изменить: `src/bin/bdu.rs`
- Изменить: `tests/cli.rs`
- Изменить: `README.md`
- При необходимости изменить: `src/bin/bdu/output.rs`

**Интерфейсы:**
- Потребляет: `parse_bytes`, `convert_bytes`, `convert_envelope`, `OutputMode`.
- Производит: `convert --output-mode human|json`, `--quiet`, статус с format/version/component/warning metadata в stderr и неизменённый BOM payload в stdout или output file.

- [ ] **Шаг 1: Написать failing tests для convert status routing.**

  Расширить stdin/stdout test: проверить BOM в stdout, human status в stderr и отсутствие status text в stdout. Добавить JSON-mode test, который парсит stderr как envelope и проверяет `command == "convert"`, input/output formats, versions, component count и warnings. Добавить `--quiet` test, проверяющий пустой stderr при успешной конвертации.

- [ ] **Шаг 2: Запустить tests и убедиться, что они падают.**

  Запустить:

  ```bash
  cargo test --test cli convert_command
  ```

  Ожидание: FAIL, потому что текущий convert не имеет output mode, status и quiet behavior.

- [ ] **Шаг 3: Реализовать convert status.**

  Добавить `--output-mode` и `--quiet`. Для metadata распарсить вход через `parse_bytes` с тем же optional input format, затем выполнить `convert_bytes`; не менять bytes результата. Warnings преобразовать в строки envelope. Статус human/JSON писать в stderr после успешной записи output; при `--quiet` скрывать только успешный статус, ошибки оставить.

- [ ] **Шаг 4: Обновить README.**

  Документировать `--output-mode human|json`, `scan --json` compatibility alias, поля общего envelope, пример human scan, пример JSON scan и правило: convert BOM идёт в stdout, status в stderr.

- [ ] **Шаг 5: Запустить tests и убедиться, что они проходят.**

  Запустить:

  ```bash
  cargo test --test cli convert_command
  cargo test --all-targets
  ```

  Ожидание: PASS; stdout convert содержит только BOM, status и warnings находятся в stderr, README соответствует реальному интерфейсу.

- [ ] **Шаг 6: Зафиксировать задачу.**

  ```bash
  git add src/bin/bdu.rs src/bin/bdu/output.rs tests/cli.rs README.md
  git commit -m "feat: add informative convert status"
  ```

### Task 6: Финальная проверка регрессий

**Файлы:**
- Проверить: все изменённые файлы из задач 1–5
- Тест: существующие Rust, Go и Docker проверки проекта

**Интерфейсы:**
- Потребляет: завершённый CLI output contract и storage statistics.
- Производит: подтверждённый результат для PR без дополнительных изменений scope.

- [ ] **Шаг 1: Проверить форматирование и diff.**

  ```bash
  cargo fmt --all -- --check
  git diff --check
  git status --short
  ```

  Ожидание: нет ошибок форматирования/diff; не добавлять `.DS_Store`.

- [ ] **Шаг 2: Запустить полную Rust-проверку.**

  ```bash
  cargo test --all-targets
  cargo check --all-targets
  ```

  Ожидание: все тесты проходят; известные legacy Clippy/format warnings фиксировать отдельно, если они не относятся к этому изменению.

- [ ] **Шаг 3: Запустить FFI и Docker regression.**

  ```bash
  make ffi-go-test
  make docker-test
  ```

  Ожидание: FFI compatibility и PostgreSQL-backed regression проходят; output changes не изменяют C/Go surface.

- [ ] **Шаг 4: Просмотреть итоговые CLI контракты вручную.**

  Выполнить `bdu scan`, `bdu scan --output-mode json`, `bdu scan --json`, `bdu report --output-mode json` и `bdu convert --output-mode json` на synthetic SQLite/SBOM fixtures. Убедиться, что human output читаем, JSON валиден, а convert stdout остаётся только CycloneDX.

- [ ] **Шаг 5: Зафиксировать финальную проверку в рабочем резюме и не добавлять unrelated files.**


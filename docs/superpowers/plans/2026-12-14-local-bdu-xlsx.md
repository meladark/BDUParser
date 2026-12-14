# Локальный XLSX-источник для `bdu update` — план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Цель:** Добавить в CLI режим `bdu update --xlsx <path>`, который обновляет SQLite или PostgreSQL из локального файла БДУ без сетевого скачивания.

**Архитектура:** Сетевой и локальный режимы будут использовать один общий этап разбора листа `Уязвимости` и последовательного upsert в storage. Сетевой `BD::update()` останется совместимым публичным API и будет по-прежнему загружать XLSX через `wget`; CLI только выбирает источник перед вызовом соответствующего метода `BD`.

**Стек:** Rust 2024, Clap, Calamine, rust_xlsxwriter в тестах, SQLx SQLite/PostgreSQL, существующий CLI/integration test harness.

**Спецификация:** `docs/superpowers/specs/2026-12-14-local-bdu-xlsx-design.md`

## Глобальные ограничения

- Лист всегда называется `Уязвимости`; отдельного флага `--sheet` нет.
- Без `--xlsx` сохраняется текущий режим: загрузка XLSX с сайта через `wget`.
- `--output-mode human|json` и существующая статистика обновления работают без изменений.
- Схема SQLite/PostgreSQL и формат `BduUpdateStats` не меняются.
- FFI API не меняется.
- Записи в БД выполняются последовательно через существующие storage adapters.

## Фокус ревью

- `--xlsx` с SQLite должен обновлять базу из минимального валидного файла и возвращать корректные счётчики; тест: CLI JSON update и последующий SQLite scan.
- `--xlsx` с PostgreSQL должен использовать тот же локальный файл и существующий upsert; тест: ignored isolated PostgreSQL integration test.
- Отсутствующий или нечитаемый путь должен завершать CLI с ненулевым кодом до изменения базы; тест: CLI update с отсутствующим файлом.
- XLSX без листа `Уязвимости` должен возвращать ошибку, а сетевой режим без `--xlsx` должен остаться отдельной веткой; тест: unit/integration fixture с другим именем листа и сохранённый legacy API compile test.
- JSON/human output должен сохранить текущую структуру и счётчики; тест: существующий `update_envelope` и новые CLI assertions.

---

### Task 1: Разделить выбор источника и общий импорт БДУ

**Файлы:**
- Изменить: `src/bd.rs:217-270`
- Тест: `src/bd.rs` или существующие BDU/storage tests для локального метода

**Интерфейсы:**
- Использует: `bdu::xlsx_parser`, `Storage::upsert_bdu_with_stats` и текущий `BD::update_with_stats`.
- Предоставляет: `pub async fn update_with_stats_from_xlsx(&self, xlsx_path: &Path) -> Result<BduUpdateStats, String>`; существующие `update()` и `update_with_stats()` остаются доступными и сохраняют сетевое поведение.

- [ ] **Шаг 1: Зафиксировать локальный источник тестом**

Добавить тест с временным XLSX, содержащим минимальные три строки заголовка и одну строку `BDU:2026-0001`, затем вызвать локальный метод через SQLite storage и проверить `new_records == 1` и наличие записи в storage.

- [ ] **Шаг 2: Запустить тест и увидеть корректный красный результат**

Запустить: `env -u CPPFLAGS cargo test --lib local_xlsx_update`

Ожидание: тест не компилируется или падает из-за отсутствующего метода локального обновления, а не из-за повреждённого fixture.

- [ ] **Шаг 3: Реализовать `BD::update_with_stats_from_xlsx`**

В `src/bd.rs` проверить чтение пути, разобрать именно лист `Уязвимости`, преобразовать отсутствие листа/ошибку чтения в `Err(String)` и передать компоненты в общий последовательный storage upsert. Для legacy `BD` без `Storage` переиспользовать существующий upload fallback.

- [ ] **Шаг 4: Вынести общий этап сохранения и оставить сетевой метод**

Сделать сетевой `update_with_stats()` ответственным только за скачивание во временный файл и передать разобранный файл в общий путь. Не менять `BD::update()` и его `Result<(), String>`.

- [ ] **Шаг 5: Запустить focused test**

Запустить: `env -u CPPFLAGS cargo test --lib local_xlsx_update`

Ожидание: тест проходит и показывает один новый BDU record.

### Task 2: Добавить `--xlsx` в CLI и SQLite-интеграцию

**Файлы:**
- Изменить: `src/bin/bdu.rs:49-54,130-133,293-307`
- Изменить: `tests/cli.rs`
- Изменить: `README.md:53-79`
- Тест: `tests/cli.rs`

**Интерфейсы:**
- Использует: `BD::update_with_stats_from_xlsx(&Path)` из Задачи 1.
- Предоставляет: `bdu update --xlsx <path> --database <sqlite-or-postgres> [--output-mode human|json]`.

- [ ] **Шаг 1: Добавить падающий CLI-тест локального обновления**

Создать временный XLSX fixture через `rust_xlsxwriter`, запустить бинарь с `update --xlsx`, SQLite path и `--output-mode json`, проверить успешный exit code, `command == "update"`, `status == "ok"`, `data.new_records == 1`, `data.total_records == 1`, затем выполнить SQLite scan/SQL assertion для записи.

- [ ] **Шаг 2: Запустить новый CLI-тест до реализации флага**

Запустить: `env -u CPPFLAGS cargo test --test cli update_command_imports_local_xlsx`

Ожидание: Clap отвергает неизвестный `--xlsx` или тест получает ошибку, связанную с отсутствующим интерфейсом.

- [ ] **Шаг 3: Добавить `xlsx: Option<PathBuf>` в `Commands::Update`**

Передать путь в async `update` handler. Если путь задан, вызвать `update_with_stats_from_xlsx`; если не задан, вызвать существующий `update_with_stats`. Не менять output envelope/renderers.

- [ ] **Шаг 4: Добавить ошибочный путь тестом**

Добавить CLI-тест `update_command_rejects_missing_local_xlsx`, который передаёт несуществующий `--xlsx`, проверяет ненулевой exit code и сообщение об ошибке; база после запуска не должна содержать созданных BDU records.

- [ ] **Шаг 5: Обновить README**

Добавить примеры локального обновления для SQLite и PostgreSQL и явно указать, что без `--xlsx` используется сетевой режим, а лист фиксирован как `Уязвимости`.

- [ ] **Шаг 6: Запустить SQLite CLI tests**

Запустить: `env -u CPPFLAGS cargo test --test cli update_command_imports_local_xlsx update_command_rejects_missing_local_xlsx`

Если Cargo не принимает несколько positional filters, запустить каждый filter отдельной командой.

Ожидание: оба теста проходят.

### Task 3: Покрыть PostgreSQL и ошибки листа

**Файлы:**
- Изменить: `tests/storage_postgres.rs`
- Тест: `tests/storage_postgres.rs` и existing parser tests

**Интерфейсы:**
- Использует: `BD::from_database_url`, `BD::update_with_stats_from_xlsx`, `PgPool` helpers и isolated database setup.
- Предоставляет: ignored integration proof, что локальный файл проходит через PostgreSQL adapter.

- [ ] **Шаг 1: Добавить ignored PostgreSQL test**

Создать isolated database по существующему шаблону, записать минимальный XLSX fixture, вызвать `BD::from_database_url(&isolated_url)` и `update_with_stats_from_xlsx`, проверить counters и количество строк в `bdu_vulnerabilities`/`bdu_version_ranges`, затем удалить database в cleanup.

- [ ] **Шаг 2: Проверить ошибку отсутствующего листа**

Добавить parser/BD test с XLSX, содержащим только `Sheet1`, и проверить понятную ошибку об отсутствии листа `Уязвимости` без обращения к storage upsert.

- [ ] **Шаг 3: Запустить PostgreSQL integration test**

Запустить: `env -u CPPFLAGS BDU_TEST_DATABASE_URL=postgresql://bdu:bdu@localhost:5438/bdu cargo test --test storage_postgres -- --ignored --nocapture`

Ожидание: локальный XLSX import и существующая migration coverage проходят.

### Task 4: Полная регрессия и документация контракта

**Файлы:**
- Проверить: `src/bin/bdu/output.rs`, `src/test/mod.rs`, `README.md`
- Тест: полный Rust/FFI suite

**Интерфейсы:**
- Использует: CLI contract и storage path из Задач 1–3.
- Предоставляет: подтверждённый offline update без изменений JSON/human output и FFI API.

- [ ] **Шаг 1: Проверить существующий update envelope**

Запустить тест `update_envelope_reports_all_record_counters` и убедиться, что локальный режим использует те же поля без новых обязательных полей.

- [ ] **Шаг 2: Запустить полный Rust suite**

Запустить: `env -u CPPFLAGS BDU_TEST_DATABASE_URL=postgresql://bdu:bdu@localhost:5438/bdu cargo test --all-targets`

Ожидание: все неignored тесты проходят.

- [ ] **Шаг 3: Запустить ignored migration/local PostgreSQL coverage**

Запустить: `env -u CPPFLAGS BDU_TEST_DATABASE_URL=postgresql://bdu:bdu@localhost:5438/bdu cargo test --test storage_postgres -- --ignored --nocapture`

Ожидание: migration test и local XLSX PostgreSQL test проходят.

- [ ] **Шаг 4: Запустить FFI regression**

Запустить: `env -u CPPFLAGS make ffi-go-test`

Ожидание: FFI crate собирается, Go tests проходят; C ABI не изменён.

- [ ] **Шаг 5: Проверить diff и форматирование**

Запустить: `env -u CPPFLAGS cargo fmt --all -- --check && git diff --check && git status --short`

Ожидание: форматирование и whitespace checks проходят; изменены только файлы фичи, README и design/plan docs.

- [ ] **Шаг 6: Commit**

```bash
git add src/bd.rs src/bin/bdu.rs tests/cli.rs tests/storage_postgres.rs README.md docs/superpowers/specs/2026-12-14-local-bdu-xlsx-design.md docs/superpowers/plans/2026-12-14-local-bdu-xlsx.md
git commit -m "feat: support local BDU XLSX updates"
```

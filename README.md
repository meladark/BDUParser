# Парсер [БДУ] и анализа [SBOM]

[![Rust](https://github.com/meladark/BDUParser/actions/workflows/rust.yml/badge.svg)](https://github.com/meladark/BDUParser/actions/workflows/rust.yml)

Парсер, который для анализа использует xlsx [БДУ] и Cyclone DX [SBOM] для анализа уязвимостей.

## Статус реализации

- [x] Парсинг CycloneDX JSON и XML версий 1.0–1.7 через встроенный конвертор.
- [x] Чтение SBOM и запуск анализа через CLI и библиотеку Carga.
- [x] Поиск уязвимостей по имени компонента с учетом диапазонов версий.
- [x] Хранение и обновление данных БДУ в SQLite и PostgreSQL.
- [x] Кэширование исходных SBOM по Streebog-256.
- [x] Генерация PDF, XLSX, HTML и UTF-8 TXT отчетов через CLI и Carga.
- [x] SQL-запросы параметризованы; регрессии для SQL-подобных имен покрыты тестами.
- [x] Миграция старой PostgreSQL-схемы покрыта отдельным ignored-тестом:
  `env -u CPPFLAGS BDU_TEST_DATABASE_URL=... cargo test --test storage_postgres -- --ignored --nocapture`.
- [x] Фокусированный аудит покрывает диапазоны версий БДУ, пропущенные XLSX-ячейки,
  экранирование HTML/TXT, вложенные пути отчетов, частичные ошибки отчетов и SQL-инъекции.

## Границы параллелизации

Независимый разбор строк XLSX выполняется параллельно с сохранением исходного порядка.
Генерация PDF, XLSX, HTML и TXT запускается параллельно после завершения поиска и загрузки
компонентов; результаты и частично созданные артефакты возвращаются в стабильном порядке.
Записи в БД, миграции и upsert диапазонов выполняются последовательно внутри транзакций.

## Будущий backlog

- [ ] Добавить инкрементальное обновление БДУ с явным расписанием и мониторингом источника.
- [ ] Документировать и проверить совместимость с дополнительными полями CycloneDX,
  которые не нужны текущему поиску.
- [ ] Добавить очистку и политики срока жизни для кэша SBOM.
- [ ] Расширить CLI-интеграционные тесты на ошибки подключения и большие входные файлы.
- [ ] Определить метрики производительности и регулярно обновлять результаты замеров ниже.

## Results

Поиск в "тупую": `Time elapsed in find_bugs() is: 7.75918494s`

Поиск каждый раз опрашивая БД: `Time elapsed in find_bug_bd() is: 14.269954551s`

Поиск одним запросом: `Time elapsed in find_bug_bd_one_query() is: 2.756943201s`

## Сборка

Обычная Rust-сборка библиотеки:

```bash
cargo build
```

## CLI

### macOS installation

Install the CLI from the GitHub-hosted Homebrew tap:

```bash
brew tap meladark/bdu
brew install bdu
```

On macOS the default SQLite database is stored in:

```text
~/Library/Application Support/BDUParser/bdu.sqlite
```

The directory and database are created on first use. Use `--database` to
select another SQLite file or a PostgreSQL URL.

### Release automation

Published `vMAJOR.MINOR.PATCH` GitHub Releases contain native macOS arm64 and Intel archives.
After a release is published, the `dispatch-homebrew` workflow validates both
archives and sends a `repository_dispatch` event to
`meladark/homebrew-bdu`. The tap verifies the assets again and commits the
updated formula directly to its `main` branch.

The cross-repository dispatch uses a GitHub App installed only on
`meladark/homebrew-bdu`, with `Contents: Read and write` and `Metadata: Read`.
The main repository needs these Actions secrets:

```text
HOMEBREW_APP_ID
HOMEBREW_APP_PRIVATE_KEY
```

Сборка и справка:

```bash
cargo build --release --bin bdu
./target/release/bdu --help
```

CLI поддерживает CycloneDX XML и JSON версий 1.0–1.7:

```bash
bdu convert --input bom.xml --output bom.json --output-version 1.7
bdu scan bom.json
bdu scan bom.json --database postgresql://bdu:bdu@localhost:5433/bdu --output-mode json
bdu scan bom.json --json  # compatibility alias for --output-mode json
bdu update --output-mode json
bdu update --xlsx ./vullist.xlsx --database bdu.sqlite
bdu update --xlsx ./vullist.xlsx --database postgresql://bdu:bdu@localhost:5433/bdu
bdu report bom.json --output-prefix report --output-mode json
```

`scan`, `update` и `report` по умолчанию печатают человекочитаемую сводку.
Флаг `--output-mode json` возвращает единый объект с полями `command`, `status`,
`summary`, `data` и `warnings`. В `scan.summary` доступны число находок,
затронутых компонентов и распределение по severity; `update.data` содержит
счётчики новых, обновлённых и неизменившихся записей; `report.data` содержит
список созданных PDF, XLSX, HTML и TXT-файлов.

`convert` сохраняет CycloneDX-документ в `stdout` или в `--output` и пишет
статус в `stderr`. Для JSON-статуса используется `--output-mode json`; `--quiet`
подавляет успешный статус и warnings, оставляя ошибки видимыми. Это позволяет
без служебного текста передавать BOM в следующий процесс:

```bash
bdu convert --input bom.xml --output-format json --output-mode json > bom.json
```

`bdu update` без `--xlsx` скачивает актуальный файл БДУ с сайта через `wget`.
Флаг `--xlsx` переключает обновление на локальный XLSX-файл и не требует доступа
к интернету; в обоих режимах используется лист `Уязвимости`. Путь `--database`
может указывать на SQLite-файл или PostgreSQL URL.

По умолчанию используется локальная SQLite-база `bdu.sqlite`. Путь можно
передать через `--database`; PostgreSQL выбирается URL с префиксом
`postgres://` или `postgresql://`. При первом подключении к старой PostgreSQL
схеме данные из таблиц `BDU`, `components`, `SBOM_raw`, `sbom_components`,
`platform` и `BDU_platform` переносятся в новую схему, а старые таблицы
сохраняются.

### Сопоставление SBOM и БДУ

Поиск использует два уровня имён:

- исходное точное имя компонента;
- консервативный нормализованный ключ с приведением регистра, Unicode-формы,
  пробелов и тире.

Для BDU aliases строятся из имени ПО и имён продуктов в выражениях версий. Для
SBOM дополнительно используются `group/name` и имя пакета из поддерживаемого
PURL. Исходные значения сохраняются; fuzzy и substring matching не включены.

В version-aware режиме поддерживаются exact, открытые и bounded ranges с
inclusive верхней границей. Числовые dotted, package-like и firmware/build
версии сравниваются по токенам; неизвестная форма не превращается в нулевую
версию и не создаёт version-aware match. `--full` по-прежнему отключает
ограничение по версии.

Конвертор работает внутри библиотеки и не требует установленного
`cyclonedx-cli`. Исходные SBOM-файлы не изменяются; для кэширования используется
Streebog-256.

Сборка `cdylib` для подключения из Go вынесена в отдельный crate, поэтому обычная Rust-сборка не меняется:

```bash
cargo build --manifest-path ffi/Cargo.toml --release
```

Через `Makefile`:

```bash
make ffi-build-macos-arm64
make ffi-build-linux-amd64
make ffi-build-all
make ffi-package
```

Для проверки воспроизводимого окружения тестов есть Debian-based Docker image:

```bash
make docker-test-image
make docker-test
```

`make docker-test`:

- собирает образ из `Dockerfile.test`
- поднимает PostgreSQL через `docker-compose.yml`
- запускает `cargo test --package bdu_parser --lib -- tests` внутри контейнера

По умолчанию контейнер использует `BDU_TEST_DATABASE_URL=postgresql://bdu:bdu@host.docker.internal:5438/bdu`.
Локально тесты по-прежнему работают без этой переменной и используют `postgresql://bdu:bdu@localhost:5438/bdu`.

На macOS для сборки Linux `amd64` рекомендованный вариант - `zig` + `cargo-zigbuild`:

```bash
brew install zig
cargo install cargo-zigbuild
rustup target add x86_64-unknown-linux-gnu --toolchain $(rustup show active-toolchain | cut -d' ' -f1)
make ffi-build-linux-amd64
```

Если у вас одновременно установлен Rust через Homebrew и через `rustup`, target нужно добавлять именно в активный `rustup` toolchain. `Makefile` для Linux-сборки принудительно использует `rustc` из `rustup`, чтобы не смешивать toolchain'ы.

Если `cargo-zigbuild` и `zig` недоступны, `make ffi-build-linux-amd64` попробует использовать `x86_64-linux-gnu-gcc`.

Подсказка по инструментам:

```bash
make ffi-tools
```

Проверка FFI из Go:

```bash
make ffi-go-test
```

Эта цель сама соберет нативную `cdylib` для macOS arm64 и запустит `go test` в `ffi/go`.

Артефакт динамической библиотеки будет лежать в `ffi/target/release/`:

- macOS: `libbdu_parser_ffi.dylib`
- Linux: `libbdu_parser_ffi.so`

При кросс-сборке под Linux через target-специфичную директорию артефакт будет лежать в:

- `ffi/target/x86_64-unknown-linux-gnu/release/libbdu_parser_ffi.so`

Для ручного переноса можно собрать и упаковать все в `dist/ffi`:

```bash
make ffi-package
```

После этого структура будет такой:

```text
dist/ffi/
dist/ffi/bdu_parser_ffi.h
dist/ffi/macos-arm64/libbdu_parser_ffi.dylib
dist/ffi/linux-amd64/libbdu_parser_ffi.so
```

FFI API возвращает JSON-строку, которую нужно освободить через `bdu_parser_free_string`.
Сигнатуры вынесены в `ffi/bdu_parser_ffi.h`.
Для логов можно зарегистрировать callback через `bdu_parser_set_log_callback`; в callback будет приходить готовая строка лога.

Для SQLite и универсального database URL доступны дополнительные C-функции:

```c
char *bdu_parser_update_database(const char *database_url);
char *bdu_parser_find_json_database(const char *database_url, const char *sbom_path, bool full);
char *bdu_parser_generate_reports_database(const char *database_url, const char *sbom_path, const char *report_name, bool full);
```

Минимальный пример использования из Go через `cgo`:

```go
package main

/*
#cgo CFLAGS: -I${SRCDIR}/ffi
#cgo LDFLAGS: -L${SRCDIR}/ffi/target/release -lbdu_parser_ffi
#include "bdu_parser_ffi.h"
#include <stdlib.h>

extern void goBduLogCallback(const char *message);

static inline void registerBduLogCallback() {
	bdu_parser_set_log_callback(goBduLogCallback);
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

//export goBduLogCallback
func goBduLogCallback(message *C.char) {
	fmt.Printf("[bdu-parser] %s\n", C.GoString(message))
}

func main() {
	postgresURL := C.CString("postgresql://bdu:bdu@localhost:5433/bdu")
	sbomPath := C.CString("extra/cleaned_data.json")
	defer C.free(unsafe.Pointer(postgresURL))
	defer C.free(unsafe.Pointer(sbomPath))

	C.registerBduLogCallback()

	result := C.bdu_parser_find_json(postgresURL, sbomPath, C.bool(false))
	defer C.bdu_parser_free_string(result)

	fmt.Println(C.GoString(result))
}
```

Callback для логов на стороне C/FFI:

```c
void on_bdu_log(const char *message) {
    fprintf(stderr, "bdu-parser: %s\n", message);
}

bdu_parser_set_log_callback(on_bdu_log);
```

Чтобы отключить callback, передайте `NULL` в `bdu_parser_set_log_callback`.

[БДУ]: https://bdu.fstec.ru/vul
[Sbom]: https://github.com/CycloneDX

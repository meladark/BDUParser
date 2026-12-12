# Task 2 report: TXT reports and CLI artifacts

## Files changed

- `src/lib.rs`: added `get_txt(&[Bugs], &str) -> Result<(), String>`, deterministic UTF-8 report generation, and control-character escaping. The report includes one block per vulnerability with component, component version, vulnerability ID, name, vulnerable versions, severity, CVSS 2/3, description, fix, and source URLs.
- `src/bin/bdu.rs`: generates `<prefix>.txt` after the existing PDF, XLSX, and HTML artifacts and records it in the same partial-failure path.
- `src/bin/bdu/output.rs`: extended report artifact contract coverage to include the TXT artifact.
- `src/test/mod.rs`: added a focused report test covering UTF-8 content, report fields, CVSS values, and escaping of newline/tab input.
- `tests/cli.rs`: added CLI artifact-contract coverage for `report.txt`.

## API and CLI behavior

`get_txt` writes `<name>.txt` as UTF-8 and returns the existing-style `Result<(), String>` error. Newlines, carriage returns, tabs, backslashes, and other control characters in untrusted fields are escaped, so values remain within their intended field lines. The CLI report command now lists `txt: <prefix>.txt` in human output and the JSON `data.artifacts` array. Existing artifact order and partial-failure reporting are preserved.

## TDD evidence

Tests were added before the implementation. The initial focused run reached compilation but failed at the new assertion because the assertion matched the escaped value's trailing physical line ending; the assertion was corrected to reject an actual standalone injected line. The generated TXT artifact from that run was removed.

## Validation and real output

Command attempted:

```text
env -u CPPFLAGS cargo test test_txt_escapes_untrusted_fields_and_preserves_report_fields --lib
```

The command compiled the crate and executed the focused test. It failed on the initial overly broad assertion described above. Per the task handoff instruction, no rerun was made after correcting that assertion. The same command chain therefore stopped before the CLI test and `cargo check --all-targets`.

Observed report output before the assertion failure included:

```text
Отчет Карги
BDUParser v1.1.0
Найдено уязвимостей: 1

1. Уязвимость
Компонент: openssl\nInjected record
Версия компонента: 1.1.1
Идентификатор уязвимости: BDU:2024-0001
Наименование уязвимости: Тестовая уязвимость\tс табом
Уязвимые версии: Уязвима с версии 1.0.0 по версию 1.1.1 включительно
Уровень опасности: Высокий
CVSS 2: 5.0
CVSS 3: 7.5
Описание уязвимости: Описание\nс новой строкой
```

## Concerns

The focused report test and `cargo check --all-targets` should be rerun after the final assertion correction. The initial build environment required `CPPFLAGS` to be unset because the inherited value caused the `psm` assembler build to fail.

## Deviations

The full PostgreSQL-dependent and full report fixture suites were not run. No parser, migration, CI, FFI, or unrelated code was changed.

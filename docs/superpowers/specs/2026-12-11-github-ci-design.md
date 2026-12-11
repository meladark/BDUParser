# GitHub Actions CI — краткий дизайн

## Intent

Восстановить обязательную проверку PR #4 на актуальном GitHub-hosted runner.
Текущий workflow падает до сборки, потому что вызывает удалённую из runner
команду `docker-compose`.

## Scope

- Изменить только `.github/workflows/rust.yml`.
- Использовать установленный Docker Compose v2 через `docker compose`.
- Передать тестам `BDU_TEST_DATABASE_URL` с тем же localhost-портом `5438`,
  который проброшен в `docker-compose.yml`.
- Дождаться готовности PostgreSQL перед Rust-тестами.
- Обновить `actions/checkout` с v3 до v4.
- Всегда останавливать Compose в cleanup step.

## Non-goals

- Не менять Docker image, PostgreSQL schema, Rust tests или application code.
- Не заменять Compose service container другим CI-подходом.
- Не менять required-check name `build`.

## Acceptance criteria

- Workflow не вызывает `docker-compose`.
- PostgreSQL запускается через `docker compose` и readiness check проходит.
- `cargo build`, `cargo test test_postgres` и полный `cargo test` получают
  `BDU_TEST_DATABASE_URL=postgresql://bdu:bdu@localhost:5438/bdu`.
- Cleanup выполняется через `docker compose ... down` даже при ошибке.
- Локальная YAML-проверка и релевантные Rust checks проходят.

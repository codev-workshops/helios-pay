# statement-service (PHP / Apache mod_php)

Partner-facing **remittance statement** capability for Helios Pay. Partners
upload a remittance advice CSV; the service parses the line items, stores a
summary, and can list prior imports.

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/healthz` | none | Liveness |
| GET | `/remittances` | none | List imported remittance summaries |
| POST | `/remittances/import` | `Authorization: Bearer $STATEMENT_IMPORT_TOKEN` | Multipart upload of a remittance advice CSV |

## PHP2Shell — CVE-2026-109618 and CVE-2026-109619

Both are PHP runtime remote-code-execution flaws, fixed in PHP 8.2.35 / 8.3.36 /
8.4.27 / 8.5.12 ([php.net advisory](https://www.php.net/archive/2026.php#2026-10-21-1)).
The request body is parsed by PHP before any application code runs, so the
service is protected at three layers:

- **Runtime:** the image is built on `php:8.5.13-apache-bookworm`, above the
  8.5.12 patched floor.
- **Apache:** `conf/remittance.conf` only allows anonymous `GET`/`HEAD`. Every
  other request must carry `Authorization: Bearer $STATEMENT_IMPORT_TOKEN`, and
  is rejected with 403 before mod_php reads the body. An unset or empty token
  rejects every such request.
- **Config:** `conf/php-hardened.ini` disables `session.upload_progress`,
  `fatal_error_backtraces`, `display_errors` and `expose_php`.

The runtime version is not disclosed over HTTP.

## Tests

```sh
php tests/run.php                       # portable checks (CI)
make test                               # also runs them inside the service image
```

## Run

```sh
make up
curl -H "Authorization: Bearer $STATEMENT_IMPORT_TOKEN" \
  -F partnerRef=partner-acme -F remittance=@advice.csv \
  http://localhost:8095/remittances/import
```

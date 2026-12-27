# Xss Blender

Xss Blender is a local-only XSS training lab and defensive scanner for isolated development environments. It proves execution with a unique canary in isolated Chromium contexts, replays each positive result, and writes JSON and Markdown remediation reports.

## Safety boundaries

- The lab refuses to bind anywhere except loopback.
- The scanner accepts only `localhost` or loopback IP literals. Redirects and browser subrequests are checked against the same restriction.
- Reflection alone is never a finding. Execution must set both the browser canary global and a DOM marker, then match again in a fresh browser context.
- The project does not include external target discovery, WAF/CSP evasion, cross-role attacks, or blind out-of-band collection.
- The vulnerable pages exist only in the training lab. Do not point the scanner at a system you do not own.

## Included lab cases

| Case | Path | Expected result |
| --- | --- | --- |
| Reflected query parameter | `/reflected?message=...` | Proven finding |
| Stored comment | `/stored` | Proven finding and cleanup |
| DOM hash sink | `/dom#...` | Proven finding |
| Escaped control | `/safe?message=...` | Control passes |

## Setup

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
playwright install chromium
```

On Debian or Ubuntu, install Chromium's system libraries first if needed:

```bash
playwright install-deps chromium
```

## Run

Start the lab in one terminal:

```bash
python -m lab.app --host 127.0.0.1 --port 8000
```

Scan it in another terminal:

```bash
python -m scanner --target http://127.0.0.1:8000 --output reports
```

To make CI fail when a proven finding is present:

```bash
python -m scanner --target http://127.0.0.1:8000 --fail-on-findings
```

Reports are written to `reports/report.json` and `reports/report.md` by default.

## Tests

Run the unit tests:

```bash
python -m unittest discover -s tests -v
```

Run the full browser integration test after installing Chromium:

```bash
XSS_BLENDER_BROWSER_TESTS=1 python -m unittest discover -s tests -v
```

The integration test expects three proven findings, one passed safe control, and no stored test comments left behind.

## Project layout

- `lab/app.py`: loopback-only intentionally vulnerable HTTP lab.
- `scanner/scope.py`: loopback URL and redirect enforcement.
- `scanner/browser.py`: isolated Chromium validation and request guards.
- `scanner/core.py`: cases, replay gate, cleanup, and reports.
- `tests/`: unit and optional browser integration tests.

## Adding a local case

Add a `Case` to `scanner/core.py` and a corresponding route to the lab. A payload must set both `window.__xssBlenderCanary` and the `data-xss-blender-canary` DOM attribute to the same unique token. Keep every new route and test on loopback.

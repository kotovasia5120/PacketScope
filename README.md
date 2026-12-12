# PacketScope

> Use shared `python` and `make` from PATH. Repository-local `.runtime` and
> `.venv` interpreters are no longer selected. Version differences are allowed;
> the minimum supported Python is 3.11. Historical benchmark versions remain
> recorded in their original reports.


PacketScope is a local-first, open-source workbench for reverse-engineering
unknown binary protocols. Load synthetic or real packet captures, compare bytes,
inspect HEX/ASCII, and record evidence-backed hypotheses without sending data to
cloud AI or external APIs.

> **Status:** Phase 11–13 continuation slice. Automatic findings remain heuristic
> hypotheses, not confirmed protocol facts.

## Demo

- **Live demo:** <https://packetscope-demo.onrender.com>
- **Video walkthrough:** <https://youtu.be/kQIqGE6kvfc>

The hosted instance is provided for evaluation and demonstration. Do not upload
confidential captures there; use the local server or the Docker workflow below
for private evidence.

## What works in this iteration

- BIN, whitespace-oriented HEX, classic PCAP, and basic PCAPNG imports.
- Local HTTP server and vanilla HTML/CSS/JavaScript interface.
- Absolute-offset HEX/ASCII packet viewer.
- Byte-level comparison across two or more messages.
- Constant and variable aligned regions.
- Cautious candidates for magic bytes, counters, lengths, bit flags, message types, alignment, and checksums/CRCs.
- Unified field evidence with separate raw-packet and application-payload offsets.
- Manual field annotations and versioned JSON export.
- One-click deterministic demo captures for CRC-16/big-endian and
  CRC-32/little-endian (including counter overflow), with a separate reference
  evaluation that is shown only after the investigation is requested.
- Comparison workspace with packet selection, offset/sequence alignment,
  bounded HEX/ASCII panes, difference navigation, and synchronized scrolling.
- Content-hashed annotation persistence, source-preserving diagnostics, and a
  bounded single-worker server job lifecycle (`QUEUED` → `IMPORTING` →
  `ANALYZING` → `COMPLETE`/`FAILED`/`CANCELLED`).
- Bounded uploads and no telemetry, cloud AI, or execution of packet contents.
- Basic Ethernet, IPv4/IPv6, TCP, and UDP metadata decoding without fragment
  reassembly; unsupported link types remain raw and explicitly unsupported.
- Direction-aware IPv4/IPv6 TCP/UDP flow grouping with packet identity,
  retransmission/out-of-order notes, and explicit no-TCP-reassembly limits.
- Bounded TCP stream reconstruction as a separate derived view, with sequence
  ordering, wraparound-aware offsets, overlap/retransmission evidence, gaps,
  packet-to-stream provenance, and conservative framing candidates. Missing
  data is never filled silently.
- Scoped server-side reanalysis for selected flows and directions, with stale
  browser responses ignored and display-only filtering clearly labeled when a
  restored project has no source capture.
- Bounded job payload retention (64 MiB total by default), terminal result
  retention limits, prompt raw-payload release, and safe oversized-result
  rejection.
- Versioned `default`, `fast`, `deep`, and custom analysis profiles with bounded
  budgets, SHA-256 input identity, profile fingerprints, and reproducibility
  metadata in every analysis report.
- Overlapping interpretation groups, deterministic evidence-quality ranking,
  and field-specific “What would help confirm this?” guidance. Widths are not
  promoted merely because they match a corpus.
- Versioned, non-executable protocol schema export with inferred/manual origin,
  review status, evidence references, constraints, limitations, overlapping
  fields, and bounded byte validation.
- Browser schema editor for adding reviewed fixed-range fields and validating
  the current independent capture with per-packet incomplete/constraint/
  unsupported diagnostics. Schema descriptions remain data-only; no parser
  code is executed.
- Reviewed-schema export to bounded Kaitai Struct `.ksy` and Wireshark Lua
  dissector text with explicit warnings for unsupported coordinates, overlaps,
  and constructs; generated code is never executed by PacketScope.
- Hierarchical Schema V2 workbench for reusable definitions, nested structures,
  dynamic arrays, conditional fields, dependency inspection, relationships,
  exact schema/project restore, and bounded undo/redo.
- Authoritative schema validation contracts with canonical schema/capture
  identities, evaluator capabilities, completeness, and explicit truncation.
- Reproducible synthetic Schema V2 performance corpus and JSON measurements;
  run `make benchmark` to regenerate `benchmarks/schema-v2-results.json`.
- Versioned Schema V2 migration and bounded declarative evaluation for stable
  field IDs, dynamic offsets/lengths, conditions, fixed/count arrays, nested
  fields, reusable definitions, explicit dependency diagnostics, and resource
  budgets. V1 schemas remain loadable and applicable.
- Browser Schema V2 editor/application for dynamic fields, conditions, arrays,
  nested values, per-field statuses, and diagnostics. Dynamic or nested
  constructs that current flat exporters cannot represent are warned and
  omitted rather than flattened inaccurately.
- Bounded normalized JSONL message import plus explicit UART and CAN line
  representations. Timestamp, direction, source identity, raw bytes, and CAN
  arbitration IDs are preserved; framing is never inferred.
- Bounded baseline-versus-controlled-change comparison via the CLI, with
  packet distributions, associated byte ranges, evidence, contradictions, and
  follow-up experiment suggestions. Correlation is never presented as proof of
  causation.
- Dedicated browser Experiments workspace for independently loading baseline
  and changed BIN, HEX, PCAP, and PCAPNG captures, selecting flow/direction
  scopes per side, running cancellable server-side comparisons, reviewing
  synchronized bounded HEX evidence, promoting ranges to manual annotations,
  exporting reports, and restoring report-only investigations.
- Server-owned built-in-demo evaluation identities; arbitrary client-submitted
  comparisons are clearly labeled untrusted.

## Quick start

The supported runtime is an installed Python **3.11 or newer**. The package metadata, build backend and Makefile enforce only that minimum. The Docker image retains its independent base-image reference. No third-party runtime packages are required.

```bash
cp .env.example .env
make test
make serve
```

Open <http://127.0.0.1:8765>. Upload a `.bin`, `.hex`, `.pcap`, or `.pcapng`
file. The CLI and multipart API also accept normalized `.jsonl`, `.uart`, and
`.can` captures. The default upload limit is 64 MiB, which also matches the aggregate payload
budget retained by asynchronous jobs; individual packets are limited to 16 MiB
and the capture to 100,000 packets.

### Interpreter selection

`make test` and `make serve` use shared `python` from PATH on Windows/WSL/Linux.
An explicit `make PYTHON=/path/to/shared/python test` remains available.
No `.runtime` or `.venv` interpreter is selected automatically.

## Clean Linux build and installation

Install Python **3.11 or newer** before running these commands; the repository does
not silently substitute another interpreter. Verify the executable first:

```bash
python --version                   # Python 3.11 or newer
python -m pip install --user -e .
make PYTHON=python test
make PYTHON=python wheel
python -m venv /tmp/packetscope-wheel-check
/tmp/packetscope-wheel-check/bin/python -m pip install --no-index --no-deps dist/packetscope-0.2.0-py3-none-any.whl
/tmp/packetscope-wheel-check/bin/packetscope --help
```

The wheel has no runtime dependencies. `requirements.lock` records that empty
runtime set. The browser test dependency is separate and is pinned by
`package.json` and `package-lock.json`:

```bash
node --version                       # use the installed Node.js
npm ci
npx playwright install chromium
npm run e2e
```

## Docker

Docker is the reproducible Linux x86-64 path:

```bash
docker build -t packetscope:local .
docker run --rm --network none packetscope:local python -m unittest discover -s tests -p 'test_*.py' -v
docker run --rm -p 127.0.0.1:8765:8765 packetscope:local
```

The image runs the offline test suite during `docker build`. The first command
is the isolated offline-test check. The second command is the HTTP
demonstration; it must not use `--network none` because the exposed port is the
browser's local connection to the application.

Offline test and HTTP demonstration are separate operations. The container
listens on `0.0.0.0` so port forwarding works, while the documented host
mapping binds only `127.0.0.1`. Do not publish the port to a wider interface
unless that exposure is intentional.

The default base is `python:3.11-slim-bookworm`. Use an existing compatible
Python 3.11+ image via `--build-arg PYTHON_IMAGE=...` if appropriate.
The image requires no OS package installation or third-party Python
dependencies. The tests run the same unittest suite as host `make test`.
With the base image available locally, use
`docker build --pull=false --network none -t packetscope:local .`.
Base-image resolution is still Docker's responsibility; fetching an absent
base requires registry access. Record the actual base image ID for qualification.

## Render deployment

The live demo is deployed as a Render **Web Service** from the repository's
`main` branch using the checked-in `Dockerfile`. To reproduce that setup:

1. Create a Web Service connected to this repository and select the `main`
   branch.
2. Choose **Docker** as the runtime. Leave **Root Directory** empty so the
   repository root is used.
3. Set **Dockerfile Path** to `./Dockerfile` and **Docker Build Context
   Directory** to `.`.
4. Leave **Docker Command** empty so Render uses the `CMD` in the Dockerfile.
5. Set the environment variable `PACKETSCOPE_DEPLOYMENT_MODE` to
   `public-demo`. This makes the public privacy contract explicit.
6. Enable **Auto-Deploy: On Commit** if deployments should follow updates to
   `main`.
7. After deployment, verify the service with:

   ```bash
   curl https://packetscope-demo.onrender.com/api/health
   ```

   A public-demo service returns JSON containing `"status": "ok"`,
   `"deployment_mode": "public-demo"`, and `"local_only": false`. Its
   `privacy_notice` warns that uploaded captures are transmitted to the hosted
   server.

The container listens on `0.0.0.0:8765`, exposes `/api/health` for a health
check, and has no required secrets or external services. The local/private
mode remains the default; use it for private packet captures.

The same values are collected in [`docs/render-deploy.md`](docs/render-deploy.md)
for deployment reviews or service recreation.

## Deployment modes

The server defaults to `local`, which preserves the private local-first
behavior. For an intentionally hosted evaluation service, set
`PACKETSCOPE_DEPLOYMENT_MODE=public-demo` or pass
`--deployment-mode public-demo` to `packetscope serve`. Public mode changes the
health response and browser copy to state that uploads are transmitted to the
hosted server; it does not make uploaded captures confidential.

## CLI

```bash
python3 -m packetscope.cli analyze sample.bin --format auto --pretty
python3 -m packetscope.cli compare baseline.bin changed.bin --pretty
python3 -m packetscope.cli analyze sample.pcap --direction forward --profile fast --pretty
python3 -m packetscope.cli profile save deep --output deep-profile.json
python3 -m packetscope.cli profile validate deep-profile.json
python3 -m packetscope.cli serve --host 127.0.0.1 --port 8765
python3 -m packetscope.cli evaluate result.json ground-truth.json --pretty
```

`evaluate` is intentionally a separate post-analysis step: it compares exported
hypotheses against a truth file without exposing the truth during analysis and
reports precision, recall, F1, top-k ranking, missing fields, and unmatched
hypotheses. Recall is reported as not applicable for an empty truth set.

All JSON findings include evidence and caveats. A field is never described as
confirmed merely because a heuristic matched.

## Architecture and priorities

See [`docs/architecture.md`](docs/architecture.md) and
[`docs/plan.md`](docs/plan.md). The current Phase 14–16 checkpoint is [`docs/phase14-16-progress.md`](phase14-16-progress.md). Contributor behavior is documented in
[`AGENTS.md`](AGENTS.md).

## Verification record

Current local qualification checkpoint (2026-12-12, OpenProject #144):
base commit `bb8241d1` with working-tree changes; not a clean commit or
hosted CI acceptance. Historical corpus metrics remain in
[`docs/phase7-progress.md`](docs/phase7-progress.md).

| Command or gate | Result |
| --- | --- |
| R5PC host `make test` | **PASS** — 164 tests |
| Browser E2E with shared Chrome and local Python server | **PASS** — 14 tests |
| Docker build with cached Python 3.11.17 base, `--network none` | **PASS** — 164 tests |
| Offline Linux container, `--network none` | **PASS** — 164 tests, 29.301 s |
| Docker HTTP `/api/health` | **PASS** — 200 |
| Browser E2E against actual Docker container | **PASS** — 14 tests, 23.6 s |
| New GitHub Actions run | **UNVERIFIED** — no push was authorized |
| Offline wheel build, install, and reproducibility | **PASS** — two identical wheel builds, SHA-256 `7b81bec52a428f7ffada306b794b921aab7d80f1a791c4bff4024248d8c6910c` |

Tested Docker image ID: `sha256:6d29036e1d6e151af81aa92fae413ee67f391e4b89ccb6dce12eb2d733e1c74a`.
The image predates this documentation and E2E configuration update; its
application and container build inputs are otherwise the tested working tree.

The mandatory tests are offline and use only deterministic synthetic fixtures. CRC reference values and parameters are documented in [`docs/crc.md`](docs/crc.md).

The independent holdout corpus is not available to the analyzer at runtime.
Run `python3 -m tests.phase6_evaluate` for exact metrics and
`python3 -m tests.phase7_evaluate` for fixed-seed development, validation, and
frozen-holdout exact and alternative-group-aware metrics. These are heuristic
metrics, not probabilities. Results are recorded in
[`docs/phase7-progress.md`](docs/phase7-progress.md); historical limitations
remain in [`docs/phase6-evaluation.md`](docs/phase6-evaluation.md).

## Browser E2E

Chromium is a development/test dependency only. Install the pinned Node
lockfile and browser once, then run the real browser acceptance suite:

```bash
npm ci
npx playwright install chromium
npm run e2e
```

For an already running local container, set
`PACKETSCOPE_E2E_EXTERNAL_SERVER=1` and `PACKETSCOPE_E2E_PORT` to its
loopback-published port. Playwright then uses that server without launching
a second Python process. Optionally select installed Chrome with
`PACKETSCOPE_BROWSER_CHANNEL=chrome`. The external-server test remains local
to 127.0.0.1 and should be run against disposable synthetic test data only.

The suite starts the real local server, exercises both CRC demos, navigation,
HEX interaction, schema export/application, editable annotations, undo/redo,
project export/import, controlled experiment run/review/annotation/export/
restore, independent flow scopes, and invalid project handling. Failure screenshots,
traces, and console text are written under `test-artifacts/` (ignored by Git);
packet contents are not written to the console artifact. Hosted CI uses the
Ubuntu runner-provided Google Chrome (Chromium engine), reports its version,
and runs the same suite with PACKETSCOPE_BROWSER_CHANNEL=chrome. The pinned
Playwright test dependency remains locked; CI uploads artifacts only on failure.

## Interactive demonstration

Start the server, open the browser, and click **Load demo**. Choose two or more
packets in **Compare**, switch between offset and bounded sequence alignment,
inspect the field and CRC tabs, compare an interpretation group, add and edit a
manual annotation, export and re-apply the protocol schema, export the JSON and
restore it with **Restore saved project**. Built-in **Evaluate reference** uses
a server-owned analysis identity; arbitrary client-submitted metrics are
explicitly untrusted. The timed script and screenshot paths are in
[`docs/demo-guide.md`](docs/demo-guide.md).

## Troubleshooting

- **`PacketScope requires Python 3.12.7`**: select the exact interpreter and
  pass it explicitly, for example `make PYTHON=/path/to/python3.12 test`.
- **`pip` tries to reach the network during a wheel check**: use
  `--no-index --no-deps`; PacketScope itself has no Python package downloads.
- **Chromium is missing**: run `npm ci` followed by
  `npx playwright install chromium`. Linux CI additionally uses
  `npx playwright install --with-deps chromium`.
- **Docker cannot connect to the daemon**: start Docker and rerun the build;
  do not mark the Docker gates passed from a source-only test run.
- **The browser server port is busy**: set `PACKETSCOPE_PORT` for the manual
  server; the E2E suite uses its dedicated port from Playwright configuration.

## Phase 4 usage

The CLI can explicitly inspect raw packet bytes with `--raw`; otherwise decoded PCAP/PCAPNG application payloads are analyzed when the link/network/transport decoder can identify them. The browser exposes the same choice as “Analyze raw packet headers too”. Exported JSON can be restored through the browser’s saved-project control.

Flow selectors in the browser operate on the normalized flow metadata returned
by the analysis. `forward` and `reverse` are relative to canonical endpoint A
and B. For an uploaded capture, selecting a flow or direction submits the same
source through the bounded analysis job with validated scope parameters; packet
presentation, hypotheses, CRC evidence, and packet IDs then come from that
scope. Stale scoped responses cannot overwrite a newer selection. A restored
JSON project has no source capture, so its selectors are explicitly marked
display-only. TCP segments remain packet-scoped because stream reassembly is
not implemented. The deterministic Phase-6 corpus and manifest are under
`tests/fixtures/phase6_multiflow*`.

## External fixtures and release evidence

Importer-only validation against small public tcpdump, PcapPlusPlus,
Wireshark, and Kaitai samples is recorded in
[`docs/external-fixture-validation.md`](docs/external-fixture-validation.md).
The files are not vendored. Browser screenshots, traces, and performance JSON
are generated under the ignored `test-artifacts/` directory by the real
Chromium suite. Phase-7 acceptance status and remaining Docker/CI blockers are
tracked in [`docs/phase7-progress.md`](docs/phase7-progress.md).


## License

MIT. See [`LICENSE`](LICENSE).

# Runflect Web v0.2 integration audit

This audit records the page-to-API wiring and states observed in the current source before the v0.2 trace-investigation changes. It distinguishes live API-backed views from static presentation. Browser verification is performed by the Playwright suite in `web/e2e/`.

## Page and data audit

| Page or component | Data source | Loading, empty, and error behavior | Findings before v0.2 |
| --- | --- | --- | --- |
| Landing `/` | Static copy, illustration, capability cards, and Next links. No API call. | No remote state. Navigation to `/dashboard` is the workspace entry. | Illustration is expressly illustrative. |
| Workspace shell/navigation | Static labels and links; active route comes from Next pathname. | Mobile menu opens/closes; no API state. | Navigation links work independently of API availability. |
| Overview `/dashboard` | `GET /api/overview?limit=8` via `useRemote`. Counts, recent runs, and policy decisions come from SQLite. | Loading panel; missing/zero-run onboarding; retryable API error. | Recent run names are links, but failed-run metric does not itself lead to a failed run. |
| Runs `/runs` | `GET /api/runs?limit=100`. | Loading panel; empty message and refresh; retryable error. | Run links are live; fixed first-page list, no filtering/pagination UI. |
| Run detail `/runs/[runId]` | `GET /api/runs/{id}`. API returns hierarchy, safe attributes, timing/status, and associated policy events. | Loading panel; API 404/error with retry; run-without-spans empty state; no attached-policy-events state. | Nested rows could collapse but could not be selected; safe attributes were all inline, with no focused detail panel. Error message is intentionally omitted; error type can be shown. |
| Policies `/policies` | `GET /api/policies`. Revision metadata and audit events are live SQLite data. | Loading; missing database onboarding; ready-but-empty revision/event states; retryable error. | Policy content, approval grants, and raw arguments stay excluded. Read-only. |
| Bench `/bench` | `GET /api/bench`; maps the configured versioned JSON report. | Loading; missing report state; malformed report becomes API error with retry; ready report may have no scenario rows. | Shows only allowlisted report values; not a static example. |
| Supply Chain `/supply-chain` | `GET /api/supply-chain`; reads configured scan JSON. | Loading; missing report state; malformed report becomes API error with retry; empty findings/edges; coverage counts and diagnostics. | Finding details and coverage are live and allowlisted. Static-to-runtime relationship is explicitly unknown. |

The shared `useRemote` hook owns loading/error/retry behavior. The shared API client uses `cache: "no-store"`. The API uses bounded pagination, read-only SQLite connections, loopback binding, host/origin checks, report size/schema bounds, and response allowlists. Frontend pages do not call write endpoints.

## Gaps selected for this milestone

1. Run detail exposed hierarchy and safe metadata but had no selected-span detail view. Keyboard use was limited to collapse buttons and did not support selecting a span to inspect timing/attributes.
2. A failed run was reachable by opening its name in the recent-run table, but the failure metric had no explicit investigation action.
3. The existing integration had Python/API tests and frontend compilation, but no browser test exercising route navigation, rendered data, responsive controls, errors, or redaction end to end.

## v0.2 browser verification scope

`web/e2e/` seeds an isolated temporary SQLite database, Bench report, and scanner report. Browser tests verify populated and missing report behavior, rendered run hierarchy/status/detail, policy and Bench data, API outage/retry behavior, invalid IDs, sensitive-marker absence, navigation, and mobile/desktop layouts. Tests do not use the developer's `.runflect` data.

Static-to-runtime correlation, API mutations, approval workflows, and payload display remain out of scope.

## Changes and verification

- Dashboard failed-run rows now include an explicit **Investigate failure** action that opens that run.
- Run detail keeps the nested hierarchy, adds keyboard-operable span selection, and shows the selected span's start/end time, duration, parent ID, status, error type, and allowlisted scalar attributes. The API still omits error messages and payloads. Invalid/missing run IDs receive a dedicated not-found empty state.
- The closed mobile drawer is hidden from interaction and assistive technology; mobile navigation tests verify it opens, navigates, and closes without horizontal overflow.
- `web/e2e/web.spec.ts` covers the landing route, dashboard and failed-run link, populated run hierarchy and success/error/cancelled statuses, policy revision and audit data, versioned Bench values, populated/missing Supply Chain reports, coverage diagnostics, API retry states, invalid IDs, sensitive markers, and desktop/mobile navigation.
- Verification on the local Chromium production build: all 12 Playwright tests passed. Python tests, compile checks, frontend typecheck/build, and the existing release smoke also passed. The E2E fixtures are created in temporary directories and are independent of `.runflect` developer data.
# Current implementation note

This file records the Web v0.2 audit at the time of that milestone. Since then,
the static-to-runtime relationship has a narrow evidence-backed path: an
application may explicitly attach an existing stable scanner node ID to a
span, and the read-only API returns a link only for an exact, unique match.
The quickstart now demonstrates that attribution, and Playwright verifies the
real example through the browser. The link is a caller assertion, not proof of
dependency use or causality. Tool-name, policy, and benchmark inference remain
unsupported; unmatched and ambiguous records stay unlinked. See
`docs/capability-audit.md` for the current phase matrix and verification.

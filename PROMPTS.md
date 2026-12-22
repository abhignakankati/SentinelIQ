# SentinelIQ: prompts for GPT-6.3 Astra (Codex)

Give one prompt at a time. Review the result, merge it, then give the next.
AGENTS.md must be in the repository root so the rules apply to every prompt.

## Prompt 1: Baseline check (no code changes)
```
Read AGENTS.md and SentinelIQ_Antigravity_Build_Spec.md. Install, train, run the tests and
start the app. Do not change any code. Give me a table of every spec item: Done, Partial,
Missing or Broken, with the file that proves it. List any errors you saw.
```

## Prompt 2: Fix confirmed bugs
```
Fix these, each with a test:
1. app/blueprints/api.py get_overview: the attack trend takes the OLDEST 1000 threats, so
   new activity disappears after 1000. Aggregate the latest 12 hourly buckets in the database.
2. PATCH /api/alerts/<id> with a JSON list returns 500. Return 400 for any non-object body
   on every JSON endpoint, and validate alert_ids in bulk update.
3. CSV export allows formula injection (a note "=1+1" is written as is). Neutralise cells
   starting with = + - @, tab or carriage return.
4. Replace legacy Query.get() with db.session.get().
5. On a 390px screen the Sign out button is cut off. On desktop the hamburger button shows
   although the sidebar is already visible.
6. Simulation records are counted in the same KPIs, analytics and alert queue as uploads.
   Exclude them by default and add a clearly labelled "include simulation" filter.
7. Return friendly JSON/HTML pages for 403, 404, 413 and 500, and a clear message if the
   model has not been trained yet.
```

## Prompt 3: Security
```
1. Add CSRF protection to all state-changing requests (forms and fetch). Keep tests running
   with CSRF enabled in at least one test.
2. Make logout POST only.
3. Remove the demo passwords from the login page unless SENTINELIQ_DEMO=1.
4. Remove the hard-coded SECRET_KEY fallback: generate and store one in instance/ for local
   use. Create default users only with passwords from environment variables, or print random
   ones once. Update tests to set their own.
5. Add login rate limiting, secure cookie settings and security headers.
6. Make tests use a temporary database (importing app/app.py currently creates the real one).
```

## Prompt 4: Professional frontend
```
Redesign the UI to the quality of a commercial security operations product. Keep Flask and
Jinja and keep every existing feature working.
- Follow the colours and fonts in the spec, with dark and light themes.
- Build one design system in static/css (spacing, type scale, cards, tables, badges,
  buttons, forms, modals, toasts) and reusable Jinja macros. Remove inline styles.
- Remove the Tailwind play CDN. Store Chart.js, Lucide and fonts locally in static/vendor
  so the demo works offline.
- Move page JavaScript out of templates into static/js.
- Overview: clear KPI hierarchy, a trend chart that still reads well with one data point,
  class and risk charts, latest alerts.
- Alerts: sticky header, filter chips, bulk action bar, pagination, row click to detail.
- Analyze: drag and drop upload, progress state, downloadable sample CSV, grouped manual form.
- Alert detail: SHAP bar chart, probability bars, actions, notes, status timeline.
- Every page has loading, empty and error states. Keyboard accessible, visible focus,
  WCAG AA contrast, risk always shown as text too. No emoji, no decorative gradients.
Screenshot every page at 1440px and 390px in both themes, check for console errors and
horizontal scrolling, fix what you find, and show me the screenshots.
Do the Overview page first and wait for my approval before the others.
```

## Prompt 5: Documentation and GitHub
```
1. Write README.md: overview, screenshots, architecture, setup for Windows and Linux,
   environment variables, demo steps, honest results table and limitations.
2. docs/ still describes the old Random Forest baseline (74.23% accuracy). Update the report
   and paper using values read from models/metrics.json. Keep the baseline as a comparison.
3. generate_report_assets.py loads files that no longer exist and hard-codes metrics. Rewrite
   it to use metrics.json and the current model bundle.
4. Add a GitHub Actions workflow that installs, trains and runs pytest on Python 3.11.
5. Add a production run option (waitress on Windows).
```

## Prompt 6: Final check
```
Clone the repository into an empty folder and follow README.md exactly. Then test every page
and button as Admin and as Analyst, including bad inputs: empty file, wrong columns, huge
file, unknown service, expired session. Fix each failure with a test. Finish with a
pass/fail table and list what is still not verified.
```

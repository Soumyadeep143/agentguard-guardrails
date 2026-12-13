# RESPONSIVE_TEST_REPORT.md

Method: a Puppeteer harness (`frontend/scripts/responsive.js`) drives a real Chrome against
the production build served locally, sets each viewport, loads all four tabs, and measures
the live DOM. It is a measurement, not a screenshot review.

For every viewport and tab it records:

- `document.documentElement.scrollWidth` versus `window.innerWidth` (page-level horizontal
  overflow),
- every element whose box extends past the viewport, ignoring anything inside a container
  with `overflow-x: auto` (a table that scrolls inside its own wrapper is allowed; a page
  that scrolls sideways is not),
- uncaught page errors from the console,
- the number of visible tabs.

Run:

```bash
cd frontend && npm run build
python3 -m http.server 3000 --directory build &
cd backend && uvicorn app.main:app --port 8000 &
cd frontend && node scripts/responsive.js        # needs puppeteer-core installed
```

## Result: 48 of 48 viewport/tab combinations clean

| Viewport | Device class | Inspect | Pipeline | Audit log | Measured performance |
|---|---|---|---|---|---|
| 320x568 | small mobile | PASS | PASS | PASS | PASS |
| 360x800 | standard mobile | PASS | PASS | PASS | PASS |
| 375x812 | mobile | PASS | PASS | PASS | PASS |
| 390x844 | mobile | PASS | PASS | PASS | PASS |
| 430x932 | large mobile | PASS | PASS | PASS | PASS |
| 600x960 | small tablet | PASS | PASS | PASS | PASS |
| 768x1024 | tablet | PASS | PASS | PASS | PASS |
| 1024x768 | large tablet | PASS | PASS | PASS | PASS |
| 1280x800 | laptop | PASS | PASS | PASS | PASS |
| 1366x768 | laptop | PASS | PASS | PASS | PASS |
| 1440x900 | desktop | PASS | PASS | PASS | PASS |
| 1920x1080 | desktop | PASS | PASS | PASS | PASS |

Across all 48 runs: `scrollWidth <= innerWidth` everywhere, zero overflowing elements
outside a scroll container, zero console errors, four tabs visible at every width.

```
checked 48 viewport/tab combinations
clean: 48
```

## What was broken, and what changed

| Problem found at 320-600 px | Fix |
|---|---|
| The benchmark tables forced the page wider than the viewport | Tables now sit in a `.table-wrap` with `overflow-x: auto`; the page never scrolls sideways and the table scrolls inside its own box |
| Footer text (audit retention note, training-rows figure) was clipped at every width below 720 px | Footer children get `min-width: 0`, ellipsis truncation, and the right-hand figure is hidden below 720 px |
| The tab bar overflowed and the "API docs" link was pushed off-screen below 400 px | Tighter tab padding and font size below 560 px, the API docs link hides below 560 px, and the brand mark hides below 380 px |
| Trace rows in the Pipeline tab used five fixed columns and overflowed | Below 560 px the trace collapses to three columns with the explanation on its own row |
| Long hashes, request ids and payloads could widen a card | `word-break`/`overflow-wrap` on fact values, `pre` blocks scroll inside their own box |
| Audit rows squeezed the excerpt to nothing | Below 480 px the row stacks: badge and score, then the excerpt |

## Screenshots

`docs/responsive/` holds the captured frames at the narrowest and widest widths:

- `320x568-pipeline.png`, `320x568-audit.png`, `320x568-benchmark.png`
- `390x844-audit.png`, `390x844-benchmark.png`
- `768x1024-analyze.png`, `1440x900-benchmark.png`

## Limits of this evidence

- Chrome only. Safari's `100dvh` handling and Firefox's font metrics are not covered here;
  the layout uses `100dvh` with a `100vh` fallback, but that has not been verified in those
  engines.
- Touch targets were checked by size in the stylesheet, not by automated hit-area
  assertions.
- The harness measures the production build served locally, and the deployed site is the
  same build; the deployment check in `DEPLOYMENT_REPORT.md` re-verifies the live URL
  separately.


## Re-run on the 1.2.0 console build (2026-12-14)

The harness was re-run against the current build rather than carried forward from the
previous pass. `npm run build` output served at `http://localhost:3000` (the origin the API's
CORS list allows), live API behind it, Chrome 141 headless at 1x.

```
$ BASE_URL=http://localhost:3000 node scripts/responsive.js
checked 48 viewport/tab combinations
clean: 48
```

Two changes were needed to make the run honest rather than green:

1. The harness crashed with `Attempted to use detached Frame` on the first viewport, because
   it measured while the app was still settling. It now re-navigates and retries up to three
   times, and records `measureError` rather than throwing, so a failed measurement is a
   visible failure instead of a crashed run.
2. The first two runs served the build from `127.0.0.1:3111`, which is not in the API's
   allowed origins, so every tab rendered its offline state and the benchmark tables were
   never exercised. Serving on `localhost:3000` is what makes the 48/48 mean anything: the
   benchmark tab then renders 429 rows of measured data, which is the content that used to
   overflow.

Evidence: `/downloads/ag-vp-live/` (screenshots at 320, 390, 768, 1440 plus `results.json`).

### One real defect the harness did not catch, found by looking at a screenshot

At 320x568 the benchmark tab was captured **while it was still loading** ("Running the
evaluation corpus"), so its tables were never measured at that width in the 48/48 run. A
targeted re-check with the data loaded reports `document.scrollWidth` 330 against a 320
viewport: a 10px horizontal overflow, with the offenders in the limitations / examples block
(`H3`, `.examples`, `.examples li`, `.muted` all reaching right=330). It is not the tables:
`.table` carries `min-width: 480px` inside `.table-wrap`, which scrolls horizontally, and
that is the intended pattern.

So the correct reading of the 48/48 is: every tab is clean at every viewport in the state
the harness happened to capture, and the 320px benchmark tab with data loaded is **not**
verified clean. That needs a pass of its own: load the tab, wait for the table, then measure.

What is confirmed by eye at 1440x900 with live data: 85.1% blocked or held, 64.1% blocked,
2.4% false positives, 4.8% held, p95 87.265 ms, detector agentguard-1.2.0, rules
023bd8005c52, "API online", and the tables render without page-level overflow.


## The 320px overflow: cause and fix (2026-12-14)

Cause, measured rather than guessed: `.benchmark__two` was
`grid-template-columns: repeat(auto-fit, minmax(320px, 1fr))`. Inside `main`'s content box at
a 320px viewport (320 minus 2x10px padding = 300px), an `auto-fit` track with a 320px minimum
cannot shrink, so the track stayed 320px wide starting at x=10 and the page's scrollWidth
became 330. The offenders were the limitations and examples block, which lives inside that
grid; the tables were innocent, because `.table` carries `min-width: 480px` inside a
horizontally scrolling `.table-wrap`.

Fix: `minmax(min(320px, 100%), 1fr)`, the standard idiom that lets a track shrink below its
ideal minimum when the container is narrower. Desktop keeps two columns; a 320px phone gets
one full-width column.

Harness fix, so this class of gap cannot recur: for the benchmark tab it now waits for the
table to render before measuring. The previous run measured that tab while it was still
fetching 429 rows, which is how a 10px overflow survived a "48/48 clean" result.

Re-run after both changes, current build, live API:

```
$ BASE_URL=http://localhost:3000 node scripts/responsive.js
checked 48 viewport/tab combinations
clean: 48
```

Every row reports `docWidth` exactly equal to the viewport width (320 to 320, 1920 to 1920),
`offenderCount` 0, no console errors. The 320x568 benchmark tab was inspected as an image:
loaded content (85.1% blocked or held, 64.1% blocked, 2.4% false positives), cards stacked in
one column, "API online", no horizontal scroll.

Evidence: `/downloads/ag-vp-fixed/` (16 screenshots plus `results.json`).

Still open: the deployed console is the 1.1.0 bundle, so this fix is in `main` and not in
production until the Vercel GitHub App is re-authorised.

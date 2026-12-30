# Third-Party Licenses

This repository uses license-safe frontend libraries loaded by the static UI
and Python backend dependencies declared in `app/requirements.txt`.

## Frontend Runtime Libraries

| Package | Use | License |
| --- | --- | --- |
| React | UI rendering | MIT |
| ReactDOM | UI rendering | MIT |
| Babel Standalone | Browser JSX transform for static UI | MIT |
| Tailwind CSS Browser Runtime | Utility styling | MIT |
| Lucide React | Icons | ISC |
| D3 | Charts and graph rendering | ISC |
| Marked | Markdown rendering | MIT |
| Cytoscape.js | Interactive topology graphs | MIT |
| Dagre | DAG layout | MIT |
| cytoscape-dagre | Cytoscape Dagre layout | MIT |
| layout-base | Cytoscape layout support | MIT |
| cose-base | Cytoscape layout support | MIT |
| cytoscape-cose-bilkent | Cytoscape layout support | MIT |

## Backend Libraries

Backend dependencies are audited from installed package metadata when available.
When package metadata is not installed in the local environment, the audit marks
the license as `unknown` for review rather than guessing.

Run:

```bash
npm run license:audit
```

The audit flags GPL, AGPL, LGPL, SSPL, BUSL, unknown, and missing licenses in
`license-report.json`.

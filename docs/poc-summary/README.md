# PoC summary document: source

Generates `docs/poc-summary-v2.docx`, a Word summary of the proof of concept. This folder is separate from the library: it has its own `package.json`, and nothing in `src/` imports it.

## Rebuild

```
cd docs/poc-summary
npm install
npm run build
```

Needs Google Chrome for the diagrams. If it is not at the default macOS path, set `CHROME_PATH`. No browser is downloaded.

To write somewhere else: `node build.mjs path/to/output.docx`.

## What is here

- `build.mjs`: the document text and layout. **The text states facts about the repository** (test counts, what is confirmed on a real wallet, the decision numbers). Update it when those change, then rebuild.
- `diagrams/*.mmd`: Mermaid sources for the three figures. `render-diagrams.mjs` turns them into PNGs, which are git-ignored.
- `page.html`: the page Chrome renders the diagrams in.

## Rules

- No personal data from a real credential goes in the text. The test credential's values were deliberately left out.
- Keep the Mermaid sources and the build script. Without them the document and its diagrams cannot be edited.

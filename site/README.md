# AiPBAD website

A static page with a live demo of the detector. No build step and no packages.

- `engine/` is a JavaScript copy of `code/data_generator.py`, `code/features.py` and `code/detection_model.py`. It runs in a web worker. Python's random numbers cannot be reproduced exactly in a browser, so live runs use their own data and give their own numbers.
- `app/` draws the page.
- `data/recorded.json` is built from `dashboard/alerts.json` and `dashboard/index.html`. Rebuild it with `npm run data`.
- `npm test` checks the engine against the recorded alerts, and the numbers written in the page against the recorded metrics.

To view it locally, serve this folder with any static server, for example `python3 -m http.server`, and open the address it prints.

The credit line is in `index.html`, in two places: under the title and in the footer.

Fonts: Archivo and B612 Mono, both under the SIL Open Font License (see `fonts/`).

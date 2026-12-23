import { $, int } from './lib.js';
import { ask, progress } from './worker-client.js';
import * as demo from './demo.js';
import * as bench from './bench.js';
import * as recorded from './recorded.js';

progress((text, done) => { demo.waiting(text, done); bench.stage(text, done); });

async function run(seed) {
  $('causality').disabled = true;
  $('causality-answer').textContent = '';
  demo.waiting('Writing 14 days of access logs', 0);
  const { result } = await ask('run', { seed });
  await demo.start();
  $('causality').disabled = false;
  return result;
}

$('causality').addEventListener('click', async () => {
  const r = await ask('causality');
  $('causality-answer').textContent = r.same === r.total
    ? `Deleted the last ${int(r.deleted)} events and measured again. All ${int(r.total)} values came out exactly the same.`
    : `${int(r.total - r.same)} of ${int(r.total)} values changed. That should not happen.`;
});

bench.setup(run);
run(42).then(bench.ready, (e) => { demo.failed(e.message); $('bench-state').textContent = 'The live run could not start in this browser.'; });

fetch('/data/recorded.json').then((r) => { if (!r.ok) throw new Error(r.status); return r.json(); }).then(recorded.render)
  .catch(() => { $('f-count').textContent = 'The recorded alerts could not be loaded. Reload the page to try again.'; });

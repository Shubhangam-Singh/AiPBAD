// The paper strip: one peak per event, as tall as its risk score.
import { el, svg, calm } from './lib.js';

const TOP = 34, BOTTOM = 30;

export class Strip {
  constructor(root, scroller, onPick) {
    this.root = root; this.scroller = scroller; this.onPick = onPick;
    new ResizeObserver(() => { if (this.scene && (Math.abs(this.width - scroller.clientWidth) > 2 || this.height !== root.clientHeight)) this.redraw(); }).observe(scroller);
  }

  load(scene, startLabel) { this.scene = scene; this.label = startLabel; this.shown = scene.past.length; this.picked = -1; this.redraw(); }

  all() { return [...this.scene.past, ...this.scene.live]; }
  x(i) { return this.left + (i + 0.5) * this.slot; }
  y(risk) { return this.base - (risk / 100) * (this.base - TOP); }

  redraw() {
    const { scene, scroller } = this;
    this.width = scroller.clientWidth;
    this.height = this.root.clientHeight;
    const h = this.height - 2, n = scene.past.length + scene.live.length;
    this.left = 46; this.base = h - BOTTOM;
    const slots = Math.max(n, 26);
    this.slot = Math.max(this.width < 700 ? 17 : 22, (this.width - this.left - 70) / slots);
    const w = Math.max(this.width - 1, this.left + slots * this.slot + 60);
    const line = this.y(scene.threshold);
    this.svg = svg('svg', { width: w, height: h, viewBox: `0 0 ${w} ${h}`, role: 'img', 'aria-label': 'Risk score of each event' });
    this.back = svg('g'); this.marks = svg('g'); this.hits = svg('g');
    const startX = this.left + scene.past.length * this.slot;
    this.start = svg('g', {},
      svg('line', { class: 'start', x1: startX, x2: startX, y1: TOP - 14, y2: this.base }),
      svg('text', { class: 'red', x: startX + 8, y: TOP - 8 }, this.label));
    this.start.style.display = this.shown > scene.past.length ? '' : 'none';
    this.pen = svg('g', { class: 'pen' }, svg('path', { d: 'M-7 0h14l-7 11z' }), svg('line', { x1: 0, x2: 0, y1: 10, y2: this.base }));
    this.svg.append(this.back,
      ...[0, 50, 100].map((v) => svg('text', { class: 'soft', x: 34, y: this.y(v) + 5, 'text-anchor': 'end' }, String(v))),
      svg('line', { class: 'alertline', x1: this.left, x2: w, y1: line, y2: line }),
      svg('text', { x: this.left, y: line - 8 }, `Alert line ${scene.threshold.toFixed(0)}`),
      svg('text', { class: 'soft', x: this.left, y: h - 8 }, 'Ordinary events'),
      this.start, this.marks, this.pen, this.hits);
    scroller.replaceChildren(this.svg);
    for (let i = 0; i < this.shown; i++) this.mark(i, false);
    this.movePen(this.shown - 1);
    if (this.picked >= 0) this.pick(this.picked);
  }

  mark(i, fresh) {
    const e = this.all()[i], x = this.x(i), y = this.y(e.risk), half = Math.min(this.slot * 0.42, 13), b = this.base;
    const over = e.risk >= this.scene.threshold;
    this.marks.append(svg('path', { class: 'trace', d: `M${this.x(i) - this.slot / 2} ${b}H${this.x(i) + this.slot / 2}` }));
    this.marks.append(svg('path', {
      class: `peak${e.attack ? ' atk' : ''}${e.attack && over ? ' hit' : ''}${fresh && !calm() ? ' new' : ''}`, pathLength: 1,
      d: `M${x - half} ${b}Q${x - half * 0.25} ${(b + y) / 2} ${x} ${y}Q${x + half * 0.25} ${(b + y) / 2} ${x + half} ${b}`,
    }));
    const hit = svg('rect', { class: 'hit-area', x: x - this.slot / 2, y: 0, width: this.slot, height: b + BOTTOM });
    hit.append(svg('title', {}, `Risk ${e.risk.toFixed(1)}`));
    hit.addEventListener('click', () => this.onPick(i));
    this.hits.append(hit);
  }

  movePen(i) { this.pen.style.transform = `translateX(${this.x(i)}px)`; }

  push(beat) {
    const i = this.shown++;
    this.svg.style.setProperty('--beat', `${beat}ms`);
    if (i === this.scene.past.length) this.start.style.display = '';
    this.mark(i, beat > 0);
    this.movePen(i);
    const x = this.x(i), s = this.scroller;
    if (x > s.scrollLeft + s.clientWidth - 90) s.scrollLeft = x - s.clientWidth * 0.55;
    return i;
  }

  pick(i, reveal = false) {
    this.picked = i;
    this.back.replaceChildren(svg('rect', { class: 'picked', x: this.x(i) - this.slot / 2, y: 0, width: this.slot, height: this.base }));
    const s = this.scroller, x = this.x(i);
    if (reveal && (x < s.scrollLeft + 40 || x > s.scrollLeft + s.clientWidth - 40)) s.scrollLeft = x - s.clientWidth / 2;
  }
}

// A small WebDriver BiDi client for headless Firefox (Node's built-in WebSocket; no dependency): start a browser
// with a throwaway profile, open tabs, navigate, evaluate, type with real key events, set the viewport, take
// screenshots, and collect the console.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const KEY = { Tab: '', Enter: '', Space: ' ', ArrowRight: '', ArrowLeft: '', ArrowDown: '', ArrowUp: '', Shift: '', Backspace: '' };

export async function launch({ firefox = process.env.FIREFOX || 'firefox', prefs = {} } = {}) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'hc-ff-'));
  fs.writeFileSync(path.join(profile, 'user.js'), [
    'user_pref("browser.shell.checkDefaultBrowser", false);',
    'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
    'user_pref("browser.startup.homepage_override.mstone", "ignore");',
    'user_pref("dom.security.https_only_mode", false);',
    'user_pref("permissions.default.desktop-notification", 2);',
    ...Object.entries(prefs).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`),
  ].join('\n'));
  const port = 30000 + Math.floor(Math.random() * 20000);
  const proc = spawn(firefox, ['--headless', '--no-remote', '--profile', profile, '--remote-debugging-port', String(port)], { stdio: 'ignore' });
  let ws = null;
  for (let i = 0; i < 80 && !ws; i++) {
    await new Promise((r) => setTimeout(r, 250));
    try {
      ws = await new Promise((resolve, reject) => {
        const s = new WebSocket(`ws://127.0.0.1:${port}/session`);
        s.onopen = () => resolve(s);
        s.onerror = () => reject(new Error('not yet'));
      });
    } catch { ws = null; }
  }
  if (!ws) { proc.kill(); throw new Error('Firefox did not open WebDriver BiDi'); }
  const b = new Bidi(ws, proc, profile);
  await b.send('session.new', { capabilities: { alwaysMatch: { acceptInsecureCerts: true, unhandledPromptBehavior: { default: 'accept' } } } });
  await b.send('session.subscribe', { events: ['log.entryAdded'] });
  return b;
}

class Bidi {
  constructor(ws, proc, profile) {
    this.ws = ws; this.proc = proc; this.profile = profile; this.id = 0; this.pending = new Map(); this.console = [];
    ws.onmessage = (e) => {
      const m = JSON.parse(e.data);
      if (m.id !== undefined && this.pending.has(m.id)) {
        const [res, rej] = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.type === 'error') rej(new Error(`${m.error}: ${m.message}`)); else res(m.result);
      } else if (m.method === 'log.entryAdded') {
        this.console.push({ level: m.params.level, text: m.params.text || '', source: m.params.source?.context || '' });
      }
    };
  }
  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++this.id;
      this.pending.set(id, [resolve, reject]);
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async tabs() { return (await this.send('browsingContext.getTree', {})).contexts.map((c) => c.context); }
  async newTab() { return (await this.send('browsingContext.create', { type: 'tab' })).context; }
  close(ctx) { return this.send('browsingContext.close', { context: ctx }); }
  activate(ctx) { return this.send('browsingContext.activate', { context: ctx }); }
  nav(ctx, url) { return this.send('browsingContext.navigate', { context: ctx, url, wait: 'complete' }); }
  reload(ctx) { return this.send('browsingContext.reload', { context: ctx, wait: 'complete' }); }
  viewport(ctx, width, height, dpr = 1) { return this.send('browsingContext.setViewport', { context: ctx, viewport: { width, height }, devicePixelRatio: dpr }); }
  // evaluate an expression (may await) in the page; answers its JSON value
  async ev(ctx, expr) {
    const r = await this.send('script.evaluate', { expression: `(async () => JSON.stringify(await (async () => (${expr}))() ?? null))()`, target: { context: ctx }, awaitPromise: true, resultOwnership: 'none' });
    if (r.type === 'exception') throw new Error(`page threw: ${r.exceptionDetails?.text}`);
    return r.result.type === 'string' ? JSON.parse(r.result.value) : null;
  }
  async waitFor(ctx, expr, what = expr, ms = 30000) {
    const until = Date.now() + ms;
    let last;
    while (Date.now() < until) {
      try { last = await this.ev(ctx, expr); if (last) return last; } catch (e) { last = e.message; }
      await new Promise((r) => setTimeout(r, 150));
    }
    throw new Error(`timed out waiting for ${what} (last: ${JSON.stringify(last)})`);
  }
  async keys(ctx, list) {
    const actions = [];
    for (const k of list) {
      if (Array.isArray(k)) { for (const x of k) actions.push({ type: 'keyDown', value: x }); for (const x of [...k].reverse()) actions.push({ type: 'keyUp', value: x }); } else { actions.push({ type: 'keyDown', value: k }, { type: 'keyUp', value: k }); }
    }
    await this.send('input.performActions', { context: ctx, actions: [{ type: 'key', id: 'kb', actions }] });
    await this.send('input.releaseActions', { context: ctx });
  }
  async shot(ctx, file, full = false) {
    const r = await this.send('browsingContext.captureScreenshot', { context: ctx, origin: full ? 'document' : 'viewport' });
    fs.writeFileSync(file, Buffer.from(r.data, 'base64'));
  }
  async quit() {
    try { await this.send('session.end', {}); } catch { /* gone */ }
    try { this.ws.close(); } catch { /* gone */ }
    this.proc.kill('SIGTERM');
    await new Promise((r) => { const t = setTimeout(r, 3000); this.proc.once('exit', () => { clearTimeout(t); r(); }); });
    if (this.proc.exitCode === null) this.proc.kill('SIGKILL');
    fs.rmSync(this.profile, { recursive: true, force: true });
  }
}

// Exercise the shipped bundle and real HTTPS handlers with disposable state.
// Never capture pages, request bodies, service output or Playwright errors:
// even a failed fill() could otherwise print a credential in CI.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { after, afterEach, before, beforeEach, test } from 'node:test';
import { chromium } from 'playwright';

let browser, data, server, origin;
const password = randomBytes(24).toString('hex');
const button = (p, name) => p.getByRole('button', { name, exact: true });
const heading = (p, name) => p.getByRole('heading', { name, exact: true }).waitFor();

before(async () => { browser = await chromium.launch(); });
after(async () => { await browser?.close(); });

beforeEach(async () => {
  data = await mkdtemp(join(tmpdir(), 'tikray-browser-'));
  server = spawn(process.env.TIKRAY_TEST_BINARY, ['serve'], {
    env: {
      TIKRAY_DATA: data,
      TIKRAY_LISTEN: '127.0.0.1:0',
      TIKRAY_RUNNER_URL: 'http://127.0.0.1:1',
      TIKRAY_SOCKS: '127.0.0.1:1',
      TIKRAY_XRAY_API: '127.0.0.1:1'
    },
    stdio: ['ignore', 'ignore', 'pipe']
  });
  const lines = createInterface({ input: server.stderr });
  for await (const line of lines) {
    const match = /^tikray: serving on (127\.0\.0\.1:\d+),/.exec(line);
    if (match) {
      origin = 'https://' + match[1];
      server.stderr.resume();
      return;
    }
  }
  throw new Error('test service failed to start');
}, { timeout: 15000 });

afterEach(async () => {
  if (server?.pid && server.exitCode === null && server.signalCode === null) {
    const stopped = once(server, 'exit');
    server.kill();
    await stopped;
  }
  if (data) await rm(data, { force: true, recursive: true });
});

function scenario(name, run, { firstRun = false } = {}) {
  test(name, { timeout: 30000 }, async () => {
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
    ctx.setDefaultTimeout(4500);
    let unexpected = false;
    ctx.on('page', p => p.on('pageerror', () => { unexpected = true; }));
    await ctx.route('**/*', route => {
      const url = new URL(route.request().url());
      if (url.origin !== origin) {
        unexpected = true;
        return route.abort();
      }
      // Never ask the local controller to check external release feeds.
      if (url.pathname === '/v1/core/releases') return route.fulfill({ status: 503, json: {} });
      return route.continue();
    });
    try {
      if (!firstRun) {
        const code = await readFile(join(data, 'state/setup.code'), 'utf8');
        const res = await ctx.request.post(origin + '/v1/auth/setup', {
          data: { code: code.trim(), username: 'admin', password }
        });
        assert.ok(res.ok());
        await ctx.clearCookies();
      }
      await run(await ctx.newPage());
      assert.ok(!unexpected, 'page error or external request');
    } catch (error) {
      const location = error.stack?.match(/browser\.test\.mjs:\d+:\d+/)?.[0];
      throw new Error('Browser check failed at ' + (location || 'unknown step'));
    } finally {
      await ctx.close();
    }
  });
}

async function login(p, path = '/') {
  await p.goto(origin + path);
  await p.locator('#password').fill(password);
  await button(p, 'Sign In').click();
  await p.locator('main h1').waitFor();
}

scenario('first run validates confirmation and claims the administrator', async p => {
  await p.goto(origin);
  const code = await readFile(join(data, 'state/setup.code'), 'utf8');
  await p.locator('#setup-code').fill(code.trim());
  await p.locator('#password').fill(password);
  await p.locator('#confirm').fill(password + 'x');
  await button(p, 'Create Admin Account').click();
  await p.getByText('Passwords do not match.').waitFor();
  await p.locator('#confirm').fill(password);
  await button(p, 'Create Admin Account').click();
  await heading(p, 'Dashboard');
  await p.reload();
  await heading(p, 'Dashboard');
  await button(p, 'Sign Out').click();
  await button(p, 'Sign In').waitFor();
  await p.reload();
  await button(p, 'Sign In').waitFor();
}, { firstRun: true });

scenario('initial connection failure offers retry before sign-in', async p => {
  await p.route('**/v1/auth/state', route => route.abort(), { times: 1 });
  await p.goto(origin);
  await button(p, 'Retry').click();
  await button(p, 'Sign In').waitFor();
});

scenario('all primary views fit a phone and the closed menu stays out of tab order', async p => {
  await p.setViewportSize({ width: 360, height: 740 });
  await login(p);
  for (const title of ['Servers & Subs', 'Network & Devices', 'Routing & DNS',
                       'Updates & Cores', 'Live Events', 'Settings & Security', 'Dashboard']) {
    await button(p, 'Open menu').click();
    await p.getByRole('navigation').getByRole('button', { name: title }).click();
    await heading(p, title);
    assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }
  assert.equal(await p.getByRole('navigation').count(), 0);
  await button(p, 'Toggle theme').click();
  await p.reload();
  await heading(p, 'Dashboard');
  assert.equal(await p.locator('html').getAttribute('data-theme'), 'light');
});

scenario('palette and editor support keyboard navigation and return focus', async p => {
  await login(p);
  await p.keyboard.press('Control+k');
  const search = p.getByRole('dialog').getByRole('searchbox');
  await search.fill('Routing & DNS');
  await search.press('Enter');
  await heading(p, 'Routing & DNS');
  const add = button(p, 'Add Rule');
  await add.click();
  const dialog = p.getByRole('dialog');
  await dialog.waitFor();
  for (let i = 0; i < 10; i++) {
    await p.keyboard.press('Tab');
    assert.ok(await dialog.evaluate(el => el.contains(document.activeElement)));
  }
  await p.keyboard.press('Escape');
  await dialog.waitFor({ state: 'hidden' });
  assert.ok(await add.evaluate(el => el === document.activeElement));
});

scenario('polls and conflict replies cannot advance the revision of an old edit', async p => {
  await login(p, '/routing');
  const other = await p.context().newPage();
  await other.goto(origin + '/routing');
  await other.locator('#probe-url').fill('https://one.example.org/check');
  const save = page => Promise.all([
    page.waitForResponse('**/v1/health'),
    button(page, 'Save Probe').click()
  ]).then(([res]) => res.status());
  assert.ok(await save(other) < 300);
  await p.locator('#probe-url').fill('https://two.example.org/check');
  await p.waitForResponse('**/v1/status', { timeout: 8000 });
  for (let i = 0; i < 2; i++) assert.equal(await save(p), 409);
  await button(p, 'Refresh').click();
  await p.waitForFunction(() => document.querySelector('#probe-url').value === 'https://one.example.org/check');
});

scenario('status outage is visible and retry recovers without discarding a draft', async p => {
  await login(p, '/routing');
  await p.locator('#block-list').fill('example.org');
  await p.route('**/v1/status', route => route.abort(), { times: 1 });
  await button(p, 'Retry').click({ timeout: 8500 });
  await button(p, 'Retry').waitFor({ state: 'hidden' });
  assert.equal(await p.locator('#block-list').inputValue(), 'example.org');
});

scenario('failed logout stays visible and a retry ends the session', async p => {
  await login(p);
  await p.route('**/v1/auth/logout', route => route.abort(), { times: 1 });
  await button(p, 'Sign Out').click();
  await p.getByText(/could not sign out/i).waitFor();
  await button(p, 'Sign Out').click();
  await button(p, 'Sign In').waitFor();
});

scenario('session expiry clears paused events and command palette on re-entry', async p => {
  await login(p, '/events');
  await button(p, 'Pause Auto-Poll').click();
  await p.keyboard.press('Control+k');
  await p.getByRole('dialog').waitFor();
  await p.context().clearCookies();
  await button(p, 'Sign In').waitFor({ timeout: 8500 });
  await p.locator('#password').fill(password);
  await button(p, 'Sign In').click();
  await heading(p, 'Live Events');
  await button(p, 'Pause Auto-Poll').waitFor();
  assert.equal(await p.getByRole('dialog').count(), 0);
});

scenario('a delayed refresh cannot detach the revision from the form on screen', async p => {
  await login(p, '/routing');
  let markStale, resume;
  const stale = new Promise(resolve => { markStale = resolve; });
  const release = new Promise(resolve => { resume = resolve; });
  await p.route('**/v1/state', async route => {
    const response = await route.fetch();
    markStale();
    await release;
    await route.fulfill({ response });
  }, { times: 1 });
  await button(p, 'Refresh').click();
  await stale;
  const url = 'https://three.example.org/check';
  await p.locator('#probe-url').fill(url);
  const updated = p.waitForResponse('**/v1/state');
  await button(p, 'Save Probe').click();
  await updated;
  const old = p.waitForResponse('**/v1/state');
  resume();
  await old;
  await p.locator('#probe-url').fill('https://four.example.org/check');
  const saved = p.waitForResponse('**/v1/health');
  await button(p, 'Save Probe').click();
  assert.ok((await saved).ok());
});

scenario('events recover after a controller restart and an interrupted full reload', async p => {
  let phase = 0;
  await p.route('**/v1/events*', route => {
    const after = new URL(route.request().url()).searchParams.get('after');
    const event = (seq, message) => ({ seq, message, kind: 'apply', at: new Date().toISOString() });
    const send = (boot, json) => route.fulfill({ headers: { 'X-Tikray-Boot-ID': boot }, json });
    if (phase++ === 0) return send('first', [event(90, 'Before restart')]);
    if (after) return send('second', []);
    if (phase === 3) return route.abort();
    return send('second', [event(1, 'After restart')]);
  });
  await login(p, '/events');
  await p.getByText('Before restart').waitFor();
  await p.getByText('After restart').waitFor({ timeout: 9500 });
  assert.equal(await p.getByText('Before restart').count(), 0);
});

scenario('an interrupted profile read resumes the existing session', async p => {
  await p.goto(origin);
  await p.route('**/v1/auth/session', route => route.abort(), { times: 1 });
  await p.locator('#password').fill(password);
  await button(p, 'Sign In').click();
  await button(p, 'Retry').click();
  await heading(p, 'Dashboard');
});

scenario('opening the mobile menu moves focus inside and Escape returns it', async p => {
  await p.setViewportSize({ width: 360, height: 740 });
  await login(p);
  const trigger = button(p, 'Open menu');
  await trigger.focus();
  await trigger.press('Enter');
  const menu = p.getByRole('navigation');
  await menu.waitFor();
  assert.ok(await menu.evaluate(el => el.contains(document.activeElement)));
  await p.keyboard.press('Escape');
  await menu.waitFor({ state: 'hidden' });
  assert.ok(await trigger.evaluate(el => el === document.activeElement));
});

scenario('a failed initial state read blocks edits until a snapshot is loaded', async p => {
  await p.route('**/v1/state', route => route.abort(), { times: 1 });
  await login(p, '/routing');
  await button(p, 'Retry').waitFor();
  assert.equal(await button(p, 'Save Probe').count(), 0);
  await button(p, 'Retry').click();
  await button(p, 'Save Probe').waitFor();
});

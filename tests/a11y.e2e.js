// Accessibility check (WCAG 2.2 AA via axe-core) of every page and state, in
// each built-in template, light and dark, desktop and phone (320 px).
// Needs Redis (REDIS_URL or redis-server) and Chromium: npx playwright install chromium
// Run: npm run test:a11y
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { after, before, test } from 'node:test';
import { chromium } from 'playwright';
import { createApp } from '../src/app.js';
import { loadConfig } from './defaults.js';
import { Store } from '../src/store.js';
import { loadTheme } from '../src/theme.js';
import { startMock } from './oidc-mock.js';

const require = createRequire(import.meta.url);
const AXE = readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];
// A11Y_TEMPLATES=name,name (with TEMPLATE_DIR) checks own templates instead.
const TEMPLATES = process.env.A11Y_TEMPLATES ? process.env.A11Y_TEMPLATES.split(',') : ['default', 'aurora', 'example-brand'];

/** @type {any} */ let redisProc;
/** @type {import('playwright').Browser} */ let browser;
let redisUrl = process.env.REDIS_URL || '';

before(async () => {
  if (!redisUrl) {
    assert.equal(spawnSync('redis-server', ['--version']).status, 0, 'needs REDIS_URL or redis-server');
    const port = 20000 + Math.floor(Math.random() * 20000);
    redisProc = spawn('redis-server', ['--port', String(port), '--save', '', '--appendonly', 'no'], { stdio: 'ignore' });
    redisUrl = `redis://127.0.0.1:${port}`;
    await new Promise((r) => setTimeout(r, 300));
  }
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  redisProc?.kill();
});

/**
 * Runs axe on the page and returns readable violations.
 * @param {import('playwright').Page} page
 * @param {string} where
 */
async function scan(page, where) {
  await page.addScriptTag({ content: AXE });
  const result = await page.evaluate(
    (tags) => /** @type {any} */ (window).axe.run(document, { runOnly: { type: 'tag', values: tags } }),
    TAGS,
  );
  // WCAG 1.4.10 reflow: no sideways scrolling, also at 320 px
  const wide = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  /** @type {string[]} */
  const extra = wide ? [`${where}: reflow: the page scrolls sideways`] : [];
  return extra.concat(result.violations.map(
    (/** @type {any} */ v) => `${where}: ${v.id} (${v.impact}) ${v.help}: ${v.nodes.map((/** @type {any} */ n) => n.target.join(' ')).join(', ')}`,
  ));
}

for (const template of TEMPLATES) {
  test(`WCAG 2.2 AA: template ${template}`, async () => {
    const config = loadConfig({
      REDIS_URL: redisUrl,
      REDIS_PREFIX: `a11y${process.pid}${template}:`,
      TEMPLATE: template,
      ...(process.env.TEMPLATE_DIR ? { TEMPLATE_DIR: process.env.TEMPLATE_DIR } : {}),
      CONFIRM_CHECKBOX_ENABLE: 'true',
      PASSPHRASE_MIN_LENGTH: '8',
      PASSPHRASE_COMPLEXITY: 'upper,digit',
      RATE_LIMIT_CREATE: '1000',
      RATE_LIMIT_READ: '1000',
      ACCESS_LOG_ENABLE: 'false',
    });
    const store = await Store.connect(redisUrl, config);
    // Two stand-in binaries, so /downloads shows its table.
    const downloadsDir = mkdtempSync(join(tmpdir(), 'vanishly-a11y-'));
    for (const n of ['vanishly-linux-amd64', 'vanishly-windows-arm64.exe']) writeFileSync(join(downloadsDir, n), n);
    const srv = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test', downloadsDir }).listen(0, '127.0.0.1');
    await new Promise((r) => srv.once('listening', r));
    const base = `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`;
    /** @type {string[]} */
    const problems = [];
    try {
      for (const mode of ['light', 'dark']) {
        for (const [device, viewport] of /** @type {const} */ ([['desktop', { width: 1280, height: 900 }], ['phone', { width: 320, height: 640 }]])) {
          // bypassCSP: only so the test can inject axe-core; the app's CSP stays as it is.
          const ctx = await browser.newContext({ viewport, colorScheme: /** @type {any} */ (mode), bypassCSP: true });
          await ctx.addInitScript((m) => localStorage.setItem('vanishly-mode', m), mode);
          const page = await ctx.newPage();
          const at = (/** @type {string} */ s) => `${template}/${mode}/${device}/${s}`;
          await page.goto(`${base}/`);
          problems.push(...(await scan(page, at('home'))));
          // keyboard: the first Tab reaches the skip link, Enter moves to the content
          await page.keyboard.press('Tab');
          if (!(await page.evaluate(() => document.activeElement?.classList.contains('skip-link')))) {
            problems.push(`${at('home')}: keyboard: the first Tab does not reach the skip link`);
          }
          // The secret opens large over the form, with line numbers; edits go back to the field.
          await page.click('#secret-expand');
          await page.waitForSelector('#secret-dialog[open]');
          await page.fill('#secret-large', 'correct horse\nbattery staple');
          assert.equal(await page.textContent('#secret-dialog .expand-lines'), '1\n2');
          // The generator works from the dialog too: field and dialog get the same new password.
          await page.click('#secret-generate');
          const generated = await page.inputValue('#secret-large');
          assert.ok(generated.length >= 12);
          assert.equal(await page.inputValue('#secret'), generated);
          // "Generate specific password": the pwgen options, here 3 passwords of 16 without symbols.
          await page.click('#secret-pwgen');
          await page.waitForSelector('#pwgen-dialog[open]');
          problems.push(...(await scan(page, at('home-pwgen'))));
          // The stepper buttons and arrow keys change the numbers within their limits.
          await page.fill('#pwgen-length', '15');
          await page.click('#pwgen-length-up');
          assert.equal(await page.inputValue('#pwgen-length'), '16');
          await page.fill('#pwgen-count', '1');
          await page.click('#pwgen-count-down');
          assert.equal(await page.inputValue('#pwgen-count'), '1');
          // Holding a button keeps stepping, and stops at the limit.
          await page.fill('#pwgen-count', '1');
          await page.hover('#pwgen-count-up');
          await page.mouse.down();
          await page.waitForFunction(() => Number(/** @type {HTMLInputElement} */ (document.getElementById('pwgen-count')).value) >= 4);
          await page.mouse.up();
          const held = await page.inputValue('#pwgen-count');
          await page.waitForTimeout(300);
          assert.equal(await page.inputValue('#pwgen-count'), held, 'stepping stops on release');
          await page.fill('#pwgen-length', '127');
          await page.hover('#pwgen-length-up');
          await page.mouse.down();
          await page.waitForTimeout(900);
          await page.mouse.up();
          assert.equal(await page.inputValue('#pwgen-length'), '128');
          await page.fill('#pwgen-length', '16');
          // Keyboard on the button: Enter steps once.
          await page.fill('#pwgen-count', '1');
          await page.focus('#pwgen-count-up');
          await page.keyboard.press('Enter');
          assert.equal(await page.inputValue('#pwgen-count'), '2');
          await page.fill('#pwgen-count', '1');
          await page.focus('#pwgen-count');
          await page.keyboard.press('ArrowUp');
          await page.keyboard.press('ArrowUp');
          assert.equal(await page.inputValue('#pwgen-count'), '3');
          await page.uncheck('#pwgen-symbols');
          await page.click('#pwgen-go');
          await page.waitForSelector('#pwgen-dialog:not([open])', { state: 'attached' });
          const lines = (await page.inputValue('#secret-large')).split('\n');
          assert.equal(lines.length, 3);
          for (const l of lines) assert.match(l, /^(?=.*[A-Z])(?=.*[0-9])[A-Za-z0-9]{16}$/);
          assert.equal(await page.inputValue('#secret'), lines.join('\n'));
          // Settings that cannot work show an error and keep the dialog open.
          await page.click('#secret-pwgen');
          await page.fill('#pwgen-length', '1');
          await page.click('#pwgen-go');
          await page.waitForSelector('#pwgen-error:not([hidden])');
          // Too long: the error names the limits.
          await page.fill('#pwgen-length', '999');
          await page.click('#pwgen-go');
          await page.waitForFunction(() => document.getElementById('pwgen-error')?.textContent?.includes('128'));
          await page.click('#pwgen-dialog .btn:not(.btn-primary)');
          await page.waitForSelector('#pwgen-dialog:not([open])', { state: 'attached' });
          await page.fill('#secret-large', 'correct horse\nbattery staple');
          problems.push(...(await scan(page, at('home-expanded'))));
          await page.keyboard.press('Escape');
          await page.waitForSelector('#secret-dialog:not([open])', { state: 'attached' });
          // The close event comes as a task after [open] is gone; wait for its handler to clear the copy.
          await page.waitForFunction(() => /** @type {HTMLTextAreaElement} */ (document.getElementById('secret-large')).value === '');
          assert.equal(await page.inputValue('#secret'), 'correct horse\nbattery staple');
          assert.equal(await page.inputValue('#secret-large'), '');
          assert.equal(await page.evaluate(() => document.activeElement?.id), 'secret-expand');
          // error state: weak passphrase, box not ticked
          await page.fill('#secret', 'correct horse battery staple');
          await page.fill('#passphrase', 'weak');
          await page.click('#create-submit');
          await page.waitForSelector('#create-error:not([hidden])');
          problems.push(...(await scan(page, at('home-error'))));
          if ((await page.evaluate(() => document.activeElement?.id)) !== 'passphrase') {
            problems.push(`${at('home-error')}: focus is not on the field with the error`);
          }
          await page.fill('#passphrase', 'Sunflower42');
          await page.check('#confirm');
          await page.click('#create-submit');
          await page.waitForFunction(() => !document.getElementById('created-card')?.hidden);
          problems.push(...(await scan(page, at('created'))));
          const link = await page.inputValue('#share-link');
          const receipt = await page.inputValue('#receipt-link');
          await page.goto(link);
          problems.push(...(await scan(page, at('secret'))));
          await page.fill('#reveal-passphrase', 'wrong');
          await page.click('#reveal-submit');
          await page.waitForSelector('#reveal-error:not([hidden])');
          problems.push(...(await scan(page, at('secret-error'))));
          await page.fill('#reveal-passphrase', 'Sunflower42');
          await page.click('#reveal-submit');
          await page.waitForFunction(() => !document.getElementById('revealed')?.hidden);
          problems.push(...(await scan(page, at('revealed'))));
          await page.goto(receipt);
          await page.waitForFunction(() => !document.getElementById('receipt-facts')?.hidden);
          problems.push(...(await scan(page, at('receipt'))));
          // "Burn": the app's own dialog, not the browser's confirm(); Esc and Cancel keep the secret.
          page.on('dialog', (d) => {
            problems.push(`${at('burn')}: native ${d.type()} dialog`);
            d.dismiss();
          });
          await page.goto(`${base}/`);
          await page.fill('#secret', 'to burn');
          await page.fill('#passphrase', 'Sunflower42');
          await page.check('#confirm');
          await page.click('#create-submit');
          await page.waitForFunction(() => !document.getElementById('created-card')?.hidden);
          await page.goto(await page.inputValue('#receipt-link'));
          await page.waitForSelector('#burn:not([hidden])');
          await page.click('#burn');
          await page.waitForSelector('.app-dialog[open]');
          assert.equal(await page.evaluate(() => document.activeElement?.textContent), 'Cancel');
          problems.push(...(await scan(page, at('burn-dialog'))));
          await page.keyboard.press('Escape');
          await page.waitForSelector('.app-dialog', { state: 'detached' });
          assert.equal(await page.evaluate(() => document.activeElement?.id), 'burn');
          await page.keyboard.press('Enter');
          await page.waitForSelector('.app-dialog[open]');
          await page.click('.app-dialog .btn:not(.btn-danger)');
          await page.waitForSelector('.app-dialog', { state: 'detached' });
          assert.equal(await page.isVisible('#burn'), true);
          await page.click('#burn');
          await page.keyboard.press('Tab');
          await page.keyboard.press('Enter');
          await page.waitForSelector('#burn', { state: 'hidden' });
          await page.goto(`${base}/s/${'a'.repeat(22)}`);
          problems.push(...(await scan(page, at('gone'))));
          await page.goto(`${base}/nope`);
          problems.push(...(await scan(page, at('404'))));
          await page.goto(`${base}/downloads`);
          problems.push(...(await scan(page, at('downloads'))));
          for (const docPath of ['docs', 'docs/clients']) {
            await page.goto(`${base}/${docPath}`);
            problems.push(...(await scan(page, at(docPath.replace('/', '-')))));
          }
          await ctx.close();
        }
      }
    } finally {
      srv.close();
      await store.close();
      rmSync(downloadsDir, { recursive: true, force: true });
    }
    for (const p of problems) console.log(`a11y: ${p}`);
    assert.equal(problems.length, 0, `${problems.length} accessibility problems, see the a11y: lines`);
  });
}

// Sign-in (AUTH_PROVIDER=entra, the provider stand-in): the whole browser
// flow, including the key kept across the sign-in, and its pages.
test('WCAG 2.2 AA and flow: sign-in and recipients', async () => {
  const TENANT = '11111111-2222-3333-4444-555555555555';
  const CLIENT = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
  const IT = '0f0f0f0f-1111-2222-3333-444444444444';
  const mock = await startMock({ tenant: TENANT, clientId: CLIENT, clientSecret: 'test-secret' });
  /** @type {any} */ let handler = null;
  const { createServer } = await import('node:http');
  const srv = createServer((req, res) => handler(req, res));
  await new Promise((r) => srv.listen(0, '127.0.0.1', () => r(undefined)));
  const base = `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`;
  const config = loadConfig({
    REDIS_URL: redisUrl,
    REDIS_PREFIX: `a11yauth${process.pid}:`,
    RATE_LIMIT_CREATE: '1000',
    RATE_LIMIT_READ: '1000',
    ACCESS_LOG_ENABLE: 'false',
    BASE_URL: base,
    AUTH_PROVIDER: 'entra',
    ENTRA_TENANT_ID: TENANT,
    ENTRA_CLIENT_ID: CLIENT,
    ENTRA_CLIENT_SECRET: 'test-secret',
    ENTRA_AUTHORITY: mock.base,
    AUTH_SECRET: 'x'.repeat(40),
    ENTRA_GRAPH_ENABLE: 'true',
    ENTRA_GRAPH_URL: mock.base,
    RECIPIENTS_GROUPS: `IT Admins=${IT}`,
    RECIPIENTS_USER_GROUPS: IT,
    RECEIPT_SHOW_VIEWER: 'true',
    PASSPHRASE_REQUIRED: 'unless-recipients',
    RESPONSIBLE_MODE: 'optional',
  });
  const store = await Store.connect(redisUrl, config);
  handler = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' });
  const alice = { oid: '00000000-0000-0000-0000-00000000000a', tid: TENANT, name: 'Alice Example', preferred_username: 'alice@example.com' };
  const bob = { oid: '00000000-0000-0000-0000-00000000000b', tid: TENANT, name: 'Bob Example', preferred_username: 'bob@example.com' };
  mock.members[IT] = [
    { displayName: 'Bob Example', mail: 'bob@example.com', userPrincipalName: 'bob@example.com' },
    { displayName: 'Bonnie Example', mail: 'bonnie@example.com', userPrincipalName: 'bonnie@example.com' },
  ];
  /** @type {string[]} */
  const problems = [];
  try {
    for (const mode of ['light', 'dark']) {
      for (const [device, viewport] of /** @type {const} */ ([['desktop', { width: 1280, height: 900 }], ['phone', { width: 320, height: 640 }]])) {
        const ctx = await browser.newContext({ viewport, colorScheme: /** @type {any} */ (mode), bypassCSP: true, timezoneId: 'Pacific/Auckland' });
        await ctx.addInitScript((m) => localStorage.setItem('vanishly-mode', m), mode);
        const page = await ctx.newPage();
        const at = (/** @type {string} */ s) => `auth/${mode}/${device}/${s}`;
        await page.goto(`${base}/`);
        problems.push(...(await scan(page, at('login'))));
        mock.user = alice;
        await page.click('#login-card [data-login]');
        await page.waitForSelector('#create-form');
        await page.fill('#secret', 'only for bob');
        // PASSPHRASE_REQUIRED=unless-recipients: required until a recipient is chosen.
        assert.equal(await page.getAttribute('#passphrase', 'aria-required'), 'true');
        assert.match((await page.textContent('#passphrase-label')) || '', /required/);
        // Optional recipients: folded away until opened.
        await page.click('.picker-box:has(#recipients-wrap) > summary');
        await page.fill('#recipient-email', 'not-an-address');
        await page.click('#recipient-add');
        await page.waitForSelector('#create-error:not([hidden])');
        problems.push(...(await scan(page, at('home-recipient-error'))));
        // People search: type, pick with the arrow keys and Enter.
        await page.fill('#recipient-email', 'bo');
        await page.waitForSelector('#people-results:not([hidden]) [role="option"]');
        assert.equal(await page.getAttribute('#recipient-email', 'aria-expanded'), 'true');
        await page.keyboard.press('ArrowDown');
        assert.equal(await page.getAttribute('#recipient-email', 'aria-activedescendant'), 'people-opt-0');
        problems.push(...(await scan(page, at('home-people-search'))));
        await page.keyboard.press('Enter');
        assert.equal(await page.isHidden('#people-results'), true);
        assert.equal(await page.getAttribute('#passphrase', 'aria-required'), null);
        assert.match((await page.textContent('#passphrase-label')) || '', /optional/);
        assert.match((await page.textContent('#recipient-list')) || '', /Bob Example/);
        // Group search: type, pick with the arrow keys and Enter.
        await page.fill('#group-search', 'it');
        await page.waitForSelector('#group-results:not([hidden]) [role="option"]');
        await page.keyboard.press('ArrowDown');
        assert.equal(await page.getAttribute('#group-search', 'aria-activedescendant'), 'group-opt-0');
        problems.push(...(await scan(page, at('home-group-search'))));
        await page.keyboard.press('Enter');
        assert.equal(await page.locator('#recipient-list li').count(), 2);
        problems.push(...(await scan(page, at('home-recipients'))));
        // RESPONSIBLE_MODE: the folded section with its own picker.
        await page.click('.picker-box:has(#responsible-wrap) > summary');
        // The creator is the default entry and can be removed.
        assert.equal(await page.locator('#responsible-list li').count(), 1);
        await page.click('#responsible-list .chip-remove');
        await page.fill('#responsible-group-search', 'it');
        await page.click('#responsible-group-results [role="option"]');
        assert.equal(await page.locator('#responsible-list li').count(), 1);
        problems.push(...(await scan(page, at('home-responsible'))));
        // Under the lifetime: when it would expire, in the browser's time zone.
        assert.match(await page.textContent('#ttl-at') || '', /\(Pacific\/Auckland\)$/);
        await page.click('#create-submit');
        await page.waitForFunction(() => !document.getElementById('created-card')?.hidden);
        assert.equal(await page.isVisible('#created-restricted'), true);
        // The expiry in the browser's time zone, named behind it.
        assert.match(await page.textContent('#created-info') || '', /\(Pacific\/Auckland\)/);
        problems.push(...(await scan(page, at('created'))));
        const link = await page.inputValue('#share-link');
        const receipt = await page.inputValue('#receipt-link');
        // The creator sees the recipients as a list: one entry per person and group.
        await page.goto(receipt);
        await page.waitForFunction(() => !document.getElementById('receipt-facts')?.hidden);
        assert.equal(await page.locator('#r-recipients .r-user').count(), 1);
        assert.equal(await page.locator('#r-recipients .r-group').count(), 1);
        assert.equal(await page.textContent('#r-recipients .r-count'), '2');
        assert.match(await page.textContent('#r-expires') || '', /\(Pacific\/Auckland\)$/);
        assert.match(await page.textContent('#r-created') || '', /\(Pacific\/Auckland\)$/);
        // Alice is signed in but not a recipient.
        await page.goto(link);
        await page.waitForSelector('#locked:not([hidden])');
        assert.equal(await page.isVisible('#locked-switch'), true);
        problems.push(...(await scan(page, at('secret-denied'))));
        // "Another account": out, in as Bob, back on the secret with its key.
        mock.user = bob;
        await page.click('#locked-switch button');
        await page.waitForURL(/\/s\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}$/);
        assert.equal(await page.evaluate(() => sessionStorage.length), 0);
        await page.click('#reveal-submit');
        await page.waitForFunction(() => !document.getElementById('revealed')?.hidden);
        assert.equal(await page.inputValue('#revealed-secret'), 'only for bob');
        // Read large: the same text, read-only, with a copy button; no generator here.
        await page.click('#revealed-secret-expand');
        await page.waitForSelector('#revealed-secret-dialog[open]');
        assert.equal(await page.inputValue('#revealed-secret-large'), 'only for bob');
        assert.equal(await page.getAttribute('#revealed-secret-large', 'readonly'), '');
        assert.equal(await page.locator('#revealed-secret-generate').count(), 0);
        await page.click('#revealed-secret-copy');
        await page.waitForFunction(() => document.getElementById('revealed-secret-copy')?.textContent === 'Copied');
        problems.push(...(await scan(page, at('revealed-expanded'))));
        await page.keyboard.press('Escape');
        await page.waitForSelector('#revealed-secret-dialog:not([open])', { state: 'attached' });
        await page.goto(receipt);
        await page.waitForFunction(() => !document.getElementById('receipt-facts')?.hidden);
        // Bob opened it: he sees the status, but the names only the creator and responsible.
        assert.doesNotMatch(await page.textContent('#r-log') || '', /Bob Example/);
        assert.match(await page.textContent('#r-timeline') || '', /Opened/);
        problems.push(...(await scan(page, at('receipt'))));
        await page.click('.nav-menu summary');
        problems.push(...(await scan(page, at('user-menu'))));
        await page.keyboard.press('Escape');
        // Not signed in: the sign-in prompt on a restricted secret.
        await page.click('.nav-menu summary');
        await page.click('.nav-logout button');
        await page.waitForURL(`${base}/`);
        // RECEIPT_ACCESS=signed-in: the status page asks for a sign-in.
        await page.goto(receipt);
        await page.waitForSelector('#r-locked:not([hidden])');
        problems.push(...(await scan(page, at('receipt-login'))));
        await page.goto(`${base}/`);
        mock.user = alice;
        await page.click('#login-card [data-login]');
        await page.waitForSelector('#create-form');
        await page.fill('#secret', 'second');
        await page.click('.picker-box:has(#recipients-wrap) > summary');
        await page.fill('#recipient-email', 'bob@example.com');
        await page.click('#create-submit');
        await page.waitForFunction(() => !document.getElementById('created-card')?.hidden);
        const link2 = await page.inputValue('#share-link');
        await page.click('.nav-menu summary');
        await page.click('.nav-logout button');
        await page.waitForURL(`${base}/`);
        await page.goto(link2);
        await page.waitForSelector('#locked-login:not([hidden])');
        problems.push(...(await scan(page, at('secret-login'))));
        mock.user = bob;
        await page.click('#locked-login');
        await page.waitForURL(/#[A-Za-z0-9_-]{43}$/);
        await page.click('#reveal-submit');
        await page.waitForFunction(() => !document.getElementById('revealed')?.hidden);
        assert.equal(await page.inputValue('#revealed-secret'), 'second');
        await ctx.close();
      }
    }
  } finally {
    srv.close();
    await store.close();
    await mock.close();
  }
  for (const p of problems) console.log(`a11y: ${p}`);
  assert.equal(problems.length, 0, `${problems.length} accessibility problems, see the a11y: lines`);
});

// Local accounts (AUTH_PROVIDER=local): the sign-in form with an error, the
// key kept across the sign-in, "Change password" and the admin's Users tab.
test('WCAG 2.2 AA and flow: local accounts', async () => {
  /** @type {any} */ let handler = null;
  const { createServer } = await import('node:http');
  const srv = createServer((req, res) => handler(req, res));
  await new Promise((r) => srv.listen(0, '127.0.0.1', () => r(undefined)));
  const base = `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`;
  const config = loadConfig({
    REDIS_URL: redisUrl,
    REDIS_PREFIX: `a11ylocal${process.pid}:`,
    RATE_LIMIT_CREATE: '1000',
    RATE_LIMIT_READ: '1000',
    ACCESS_LOG_ENABLE: 'false',
    BASE_URL: base,
    AUTH_PROVIDER: 'local',
    AUTH_SECRET: 'x'.repeat(40),
    LOCAL_ADMIN_USERNAME: 'admin@example.com',
    LOCAL_ADMIN_PASSWORD: 'change-me-admin-password',
    LOCAL_LOGIN_ATTEMPTS: '100',
    RECIPIENTS_GROUPS: 'Finance=finance',
    API_TOKEN_ENABLE: 'true',
    // The admins' Secrets tab (needs the audit log in Redis).
    AUDIT_LOG_ENABLE: 'true',
    AUDIT_LOG_REDIS_ENABLE: 'true',
    AUDIT_LOG_STDOUT_ENABLE: 'false',
  });
  const store = await Store.connect(redisUrl, config);
  const app = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' });
  await app.locals.users.bootstrap();
  await app.locals.users.create({ user: 'bob@example.com', name: 'Bob Example', password: 'bobs-password-123', groups: ['finance'] });
  // More audit events than fit on one page: the pager under the list.
  for (let i = 0; i < 250; i++) await app.locals.audit.log({ type: 'audit.test', actor: { type: 'system' } });
  // A service account the admin owns: "My service accounts" in the menu.
  await app.locals.tokens.saveService({ name: 'api_aap', description: 'password resets', owners: ['admin@example.com', 'bob@example.com'], ownerRights: ['issue', 'rotate', 'revoke', 'edit', 'secrets'] }, 'admin@example.com', true);
  handler = app;
  /** @type {string[]} */
  const problems = [];
  /** @param {import('playwright').Page} page @param {string} user @param {string} pw */
  const signIn = async (page, user, pw) => {
    await page.fill('#login-user', user);
    await page.fill('#login-password', pw);
    await page.click('#login-card button[type="submit"]');
  };
  try {
    for (const mode of ['light', 'dark']) {
      for (const [device, viewport] of /** @type {const} */ ([['desktop', { width: 1280, height: 900 }], ['phone', { width: 320, height: 640 }]])) {
        const ctx = await browser.newContext({ viewport, colorScheme: /** @type {any} */ (mode), bypassCSP: true });
        await ctx.addInitScript((m) => localStorage.setItem('vanishly-mode', m), mode);
        const page = await ctx.newPage();
        const at = (/** @type {string} */ s) => `local/${mode}/${device}/${s}`;
        await page.goto(`${base}/`);
        await page.click('#login-card [data-login]');
        await page.waitForSelector('#login-user');
        problems.push(...(await scan(page, at('local-login'))));
        await signIn(page, 'admin@example.com', 'wrong-password-1');
        await page.waitForSelector('.notice-error');
        problems.push(...(await scan(page, at('local-login-failed'))));
        await signIn(page, 'admin@example.com', 'change-me-admin-password');
        await page.waitForSelector('#create-form');
        await page.fill('#secret', 'for finance');
        await page.fill('#passphrase', '');
        await page.click('#create-submit');
        await page.waitForFunction(() => !document.getElementById('created-card')?.hidden);
        await page.goto(`${base}/admin/users`);
        await page.waitForSelector('#users-rows tr');
        problems.push(...(await scan(page, at('admin-users'))));
        // Search and role: the admin is found as admin, not as a user.
        await page.fill('#uf-q', 'admin@example');
        await page.selectOption('#uf-role', 'admin');
        await page.click('#users-filter button[type="submit"]');
        await page.waitForFunction(() => document.querySelectorAll('#users-rows tr').length === 1);
        await page.selectOption('#uf-role', 'user');
        await page.click('#users-filter button[type="submit"]');
        await page.waitForSelector('#users-none:not([hidden])');
        // Every list pages: "Showing 1 to 10 of N", the page buttons, the jump box and entries per page.
        await page.goto(`${base}/admin/audit-log`);
        await page.waitForSelector('.pager .pager-status');
        assert.equal(await page.locator('#audit-rows tr').count(), 10);
        problems.push(...(await scan(page, at('admin-audit-pager'))));
        await page.selectOption('.pager-size select', '100');
        await page.waitForFunction(() => document.querySelectorAll('#audit-rows tr').length === 100);
        assert.equal(await page.evaluate(() => document.activeElement?.tagName), 'SELECT', 'focus stays on the choice');
        await page.click('.pager [data-key="next"]');
        await page.waitForSelector('.pager [data-key="2"][aria-current="page"]');
        assert.ok(await page.evaluate(() => document.activeElement?.getAttribute('data-key') === 'next'), 'focus stays on Next');
        await page.fill('.pager-jump input', '1');
        await page.click('.pager-jump button');
        await page.waitForSelector('.pager [data-key="1"][aria-current="page"]');
        assert.match((await page.textContent('.pager .pager-status')) || '', /^Showing 1 to 100 of \d+ entries$/);
        await page.goto(`${base}/admin/service-accounts`);
        await page.waitForSelector('#svc-rows tr');
        problems.push(...(await scan(page, at('admin-services'))));
        // Filter by owner and last use: api_aap (owner bob, no token used) stays for "never", goes for "in the last day" and another owner.
        const svcNames = async () => (await page.locator('#svc-rows tr td:first-child').allTextContents()).join(',');
        await page.fill('#sf-q', 'bob@');
        await page.selectOption('#sf-used', 'never');
        await page.click('#svc-filter button[type="submit"]');
        await page.waitForFunction(() => !document.querySelector('#svc-none:not([hidden])'));
        assert.equal(await svcNames(), 'api_aap');
        await page.selectOption('#sf-used', '1');
        await page.click('#svc-filter button[type="submit"]');
        await page.waitForSelector('#svc-none:not([hidden])');
        await page.selectOption('#sf-used', '');
        await page.fill('#sf-q', 'nobody@');
        await page.click('#svc-filter button[type="submit"]');
        await page.waitForSelector('#svc-none:not([hidden])');
        // The search finds the name too; "Disabled" leaves none (api_aap is enabled).
        await page.fill('#sf-q', 'aap');
        await page.click('#svc-filter button[type="submit"]');
        await page.waitForFunction(() => !document.querySelector('#svc-none:not([hidden])'));
        assert.equal(await svcNames(), 'api_aap');
        await page.selectOption('#sf-state', 'off');
        await page.click('#svc-filter button[type="submit"]');
        await page.waitForSelector('#svc-none:not([hidden])');
        await page.selectOption('#sf-state', '');
        await page.fill('#sf-q', '');
        await page.click('#svc-filter button[type="submit"]');
        await page.waitForSelector('#svc-rows tr');
        // New and Edit open the form in a window over the list; Cancel, Esc and Save close it.
        await page.click('.svc-add');
        await page.waitForSelector('#svc-dialog[open]');
        problems.push(...(await scan(page, at('admin-services-new'))));
        await page.click('#svc-cancel');
        await page.waitForSelector('#svc-dialog:not([open])', { state: 'attached' });
        await page.click('#svc-rows tr:first-child td:last-child button:nth-child(2)');
        await page.waitForSelector('#svc-dialog[open]');
        assert.ok(await page.isDisabled('#svc-name'));
        await page.keyboard.press('Escape');
        await page.waitForSelector('#svc-dialog:not([open])', { state: 'attached' });
        await page.click('.svc-add');
        assert.ok(!(await page.isDisabled('#svc-name')), 'Esc after Edit leaves the form empty for a new one');
        await page.click('#svc-cancel');
        await page.click('#svc-rows tr:first-child td:last-child button:nth-child(2)');
        await page.click('#svc-save');
        await page.waitForSelector('#svc-dialog:not([open])', { state: 'attached' });
        await page.waitForSelector('#svc-ok:not([hidden])');
        // Token permissions: New and Edit open in a window too; errors show in it, Save and Cancel close it.
        await page.goto(`${base}/admin/token-permissions`);
        await page.click('#policy-new');
        await page.waitForSelector('#policy-dialog[open]');
        problems.push(...(await scan(page, at('admin-policies-new'))));
        await page.click('#policy-save');
        await page.waitForSelector('#policy-form-error:not([hidden])');
        await page.fill('#policy-subject', 'finance-lead@example.com');
        await page.click('#policy-save');
        await page.waitForSelector('#policy-dialog:not([open])', { state: 'attached' });
        await page.waitForSelector('#policy-ok:not([hidden])');
        await page.click('#policy-rows button');
        await page.waitForSelector('#policy-dialog[open]');
        assert.equal(await page.inputValue('#policy-subject'), 'finance-lead@example.com');
        await page.click('#policy-dialog .dialog-x');
        await page.waitForSelector('#policy-dialog:not([open])', { state: 'attached' });
        // Search and kind: the user permission is found, as a group it is not.
        await page.fill('#pf-q', 'finance-lead');
        await page.click('#policy-filter button[type="submit"]');
        await page.waitForFunction(() => document.querySelectorAll('#policy-rows tr').length === 1);
        await page.selectOption('#pf-type', 'group');
        await page.click('#policy-filter button[type="submit"]');
        await page.waitForSelector('#policy-none:not([hidden])');
        await page.goto(`${base}/settings/service-accounts`);
        // "Tokens" opens a page of its own with "Back"; back shows the list again.
        await page.click('#svc-rows [data-svc-tokens]');
        await page.waitForFunction(() => !document.getElementById('svc-detail')?.hidden && document.getElementById('svc-list')?.hidden);
        assert.match(page.url(), /\?account=api_aap$/);
        await page.click('#svc-back');
        await page.waitForFunction(() => document.getElementById('svc-detail')?.hidden && !document.getElementById('svc-list')?.hidden);
        await page.goForward();
        await page.waitForFunction(() => !document.getElementById('svc-detail')?.hidden);
        problems.push(...(await scan(page, at('my-services'))));
        // "Issue a token" opens in a window too; Issue closes it and shows the new token.
        await page.click('#svc-token-open');
        await page.waitForSelector('#svc-token-dialog[open]');
        problems.push(...(await scan(page, at('my-services-issue'))));
        // "Expires after" reads as on the own tokens page: "90 days", not "90d".
        const expiries = await page.$$eval('#svc-token-expires option', (o) => o.map((x) => x.textContent || ''));
        assert.ok(expiries.includes('90 days') && !expiries.some((x) => /^\d+[a-z]+$/.test(x)), expiries.join(', '));
        await page.click('#svc-token-submit');
        await page.waitForSelector('#svc-token-dialog:not([open])', { state: 'attached' });
        await page.waitForSelector('#svc-token-new:not([hidden])');
        // Rotate asks how long the old token keeps working, as a list.
        await page.click('#svc-token-rows button:text-is("Rotate")');
        await page.waitForSelector('.app-dialog select');
        // Real words, no translation keys such as "unit.h.1".
        assert.deepEqual(await page.locator('.app-dialog option').allTextContents(), ['Not at all: revoke it now', '5 minutes', '1 hour', '1 day', '7 days']);
        problems.push(...(await scan(page, at('my-services-rotate'))));
        // The × cancels like Cancel: no new token.
        await page.click('.app-dialog .dialog-x');
        await page.waitForSelector('.app-dialog', { state: 'detached' });
        await page.click('#svc-token-rows button:text-is("Rotate")');
        await page.selectOption('.app-dialog select', '3600');
        await page.click('.app-dialog button[value="ok"]');
        await page.waitForSelector('.app-dialog', { state: 'detached' });
        await page.waitForSelector('#svc-token-new:not([hidden])');
        // "Create token" on "My API tokens" opens in a window; Create closes it and shows the token.
        await page.goto(`${base}/settings/tokens`);
        await page.click('#token-open');
        await page.waitForSelector('#token-dialog[open]');
        problems.push(...(await scan(page, at('tokens-create'))));
        await page.fill('#token-name', `e2e ${mode} ${device}`);
        await page.click('#token-submit');
        await page.waitForSelector('#token-dialog:not([open])', { state: 'attached' });
        await page.waitForSelector('#token-new:not([hidden])');
        // All API tokens: kind and search narrow the list; a revoked state finds none of the new ones.
        await page.goto(`${base}/admin/api-tokens`);
        await page.waitForSelector('#admin-token-rows tr');
        await page.selectOption('#at-kind', 'service');
        await page.click('#admin-tokens-filter button[type="submit"]');
        await page.waitForSelector('#admin-token-rows tr');
        assert.equal(await page.locator('#admin-token-rows tr').count(), await page.locator('#admin-token-rows tr .badge:text-is("Service account")').count());
        await page.selectOption('#at-kind', 'user');
        await page.fill('#at-q', `e2e ${mode} ${device}`);
        await page.click('#admin-tokens-filter button[type="submit"]');
        await page.waitForFunction(() => document.querySelectorAll('#admin-token-rows tr').length === 1);
        await page.selectOption('#at-state', 'revoked');
        await page.click('#admin-tokens-filter button[type="submit"]');
        await page.waitForSelector('#admin-tokens-none:not([hidden])');
        await page.goto(`${base}/settings/password`);
        problems.push(...(await scan(page, at('password'))));
        await page.fill('#pw-current', 'nope');
        await page.fill('#pw-new', 'change-me-admin-password');
        await page.fill('#pw-repeat', 'change-me-admin-password');
        await page.click('#password-card button[type="submit"]');
        await page.waitForSelector('.notice-error');
        problems.push(...(await scan(page, at('password-failed'))));
        await ctx.close();
      }
    }
    // The key survives the sign-in round trip like with a provider.
    const ctx = await browser.newContext({ bypassCSP: true });
    const page = await ctx.newPage();
    await page.goto(`${base}/auth/login`);
    await signIn(page, 'admin@example.com', 'change-me-admin-password');
    await page.waitForSelector('#create-form');
    await page.fill('#secret', 'only for finance');
    await page.click('.picker-box:has(#recipients-wrap) > summary');
    await page.fill('#group-search', 'Fin');
    await page.waitForSelector('#group-results li');
    await page.click('#group-results li');
    await page.click('#create-submit');
    await page.waitForFunction(() => !document.getElementById('created-card')?.hidden);
    const link = await page.inputValue('#share-link');
    // A ref in the admins' Secrets tab opens its status page in a new tab.
    await page.goto(`${base}/admin/secrets`);
    const ref = page.locator('#secrets-rows a[href^="/admin/secrets/"]').first();
    assert.deepEqual([await ref.getAttribute('target'), await ref.getAttribute('rel')], ['_blank', 'noopener']);
    const [details] = await Promise.all([ctx.waitForEvent('page'), ref.click()]);
    await details.waitForSelector('#receipt-facts:not([hidden])');
    await details.close();
    await page.click('.nav-menu summary');
    await page.click('.nav-logout button');
    await page.waitForURL(`${base}/`);
    await page.goto(link);
    await page.waitForSelector('#locked-login:not([hidden])');
    await page.click('#locked-login');
    await page.waitForSelector('#login-user');
    await signIn(page, 'bob@example.com', 'bobs-password-123');
    await page.waitForURL(/#[A-Za-z0-9_-]{43}$/);
    await page.click('#reveal-submit');
    await page.waitForFunction(() => !document.getElementById('revealed')?.hidden);
    assert.equal(await page.inputValue('#revealed-secret'), 'only for finance');
    await ctx.close();
  } finally {
    srv.close();
    await store.close();
  }
  for (const p of problems) console.log(`a11y: ${p}`);
  assert.equal(problems.length, 0, `${problems.length} accessibility problems, see the a11y: lines`);
});

// "Sign out" in one tab sends the other tabs of the browser to the start page,
// also with typed text and with AUTH_SESSION_IDLE=0; a sign-out the server
// did not make (still signed in) leaves them as they are.
test('"Sign out" signs out the other tabs too', async () => {
  /** @type {any} */ let handler = null;
  const { createServer } = await import('node:http');
  const srv = createServer((req, res) => handler(req, res));
  await new Promise((r) => srv.listen(0, '127.0.0.1', () => r(undefined)));
  const base = `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`;
  const config = loadConfig({
    REDIS_URL: redisUrl,
    REDIS_PREFIX: `signout${process.pid}:`,
    ACCESS_LOG_ENABLE: 'false',
    BASE_URL: base,
    AUTH_PROVIDER: 'local',
    AUTH_SECRET: 'x'.repeat(40),
    AUTH_SESSION_IDLE: '0',
    LOCAL_ADMIN_USERNAME: 'admin@example.com',
    LOCAL_ADMIN_PASSWORD: 'change-me-admin-password',
  });
  const store = await Store.connect(redisUrl, config);
  const app = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' });
  await app.locals.users.bootstrap();
  handler = app;
  const ctx = await browser.newContext();
  try {
    const a = await ctx.newPage();
    await a.goto(`${base}/`);
    await a.click('#login-card [data-login]');
    await a.fill('#login-user', 'admin@example.com');
    await a.fill('#login-password', 'change-me-admin-password');
    await a.click('#login-card button[type="submit"]');
    await a.waitForSelector('#create-form');
    const b = await ctx.newPage();
    await b.goto(`${base}/`);
    await b.fill('#secret', 'typed, not sent');
    // Only the signal, no sign-out: b stays.
    await a.evaluate(() => localStorage.setItem('vanishly-sign-out', String(Date.now())));
    await b.waitForTimeout(5500);
    assert.equal(await b.inputValue('#secret'), 'typed, not sent');
    await a.click('.nav-menu summary');
    await a.click('.nav-logout button');
    await a.waitForURL(`${base}/`);
    await b.waitForSelector('#login-card');
    assert.equal(await b.locator('.nav-logout').count(), 0);
  } finally {
    await ctx.close();
    srv.close();
    await store.close();
  }
});

// GENERATOR_EXTENDED_ENABLE switches "Generate specific password" on its own; GENERATOR_* are only its starting values.
test('"Generate specific password": own switch, generator settings only as defaults', async () => {
  /** @param {Record<string, string>} env */
  const serve = async (env) => {
    const config = loadConfig({ REDIS_URL: redisUrl, REDIS_PREFIX: `pwgen${process.pid}:`, ACCESS_LOG_ENABLE: 'false', ...env });
    const store = await Store.connect(redisUrl, config);
    const srv = createApp({ config, store, theme: loadTheme(config, 'test'), version: 'test' }).listen(0, '127.0.0.1');
    await new Promise((r) => srv.once('listening', r));
    return { base: `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`, close: async () => { srv.close(); await store.close(); } };
  };
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  // GENERATOR_ENABLE=false no longer takes the dialog away; the defaults come from GENERATOR_*, the limits do not.
  let s = await serve({ GENERATOR_ENABLE: 'false', GENERATOR_LENGTH: '12', GENERATOR_COMPLEXITY: 'lower,digit' });
  try {
    await page.goto(`${s.base}/`);
    await page.click('#secret-expand');
    assert.equal(await page.locator('#secret-generate').count(), 0);
    await page.click('#secret-pwgen');
    await page.waitForSelector('#pwgen-dialog[open]');
    assert.equal(await page.inputValue('#pwgen-length'), '12');
    assert.deepEqual(
      [await page.isChecked('#pwgen-upper'), await page.isChecked('#pwgen-digits'), await page.isChecked('#pwgen-symbols')],
      [false, true, false],
    );
    // The other options start like the "Generate" button: one password, completely random, no look-alikes.
    assert.equal(await page.inputValue('#pwgen-count'), '1');
    assert.deepEqual(
      [await page.isChecked('#pwgen-secure'), await page.isChecked('#pwgen-ambiguous'), await page.isChecked('#pwgen-vowels'), await page.inputValue('#pwgen-remove')],
      [true, true, false, ''],
    );
    await page.fill('#pwgen-length', '100');
    await page.fill('#pwgen-count', '2');
    await page.check('#pwgen-upper');
    await page.check('#pwgen-symbols');
    await page.click('#pwgen-go');
    await page.waitForSelector('#pwgen-dialog:not([open])', { state: 'attached' });
    const pws = (await page.inputValue('#secret')).split('\n');
    assert.deepEqual(pws.map((p) => p.length), [100, 100]);
    assert.ok(pws.every((p) => /[A-Z]/.test(p) && /[^A-Za-z0-9]/.test(p)));
  } finally {
    await s.close();
  }
  // GENERATOR_EXTENDED_*: the dialog starts from them.
  s = await serve({
    GENERATOR_EXTENDED_LENGTH: '33', GENERATOR_EXTENDED_COUNT: '4', GENERATOR_EXTENDED_COMPLEXITY: 'upper,symbol', GENERATOR_EXTENDED_PRONOUNCEABLE: 'true',
    GENERATOR_EXTENDED_NO_AMBIGUOUS: 'false', GENERATOR_EXTENDED_NO_VOWELS: 'true', GENERATOR_EXTENDED_EXCLUDE: '<x>"&',
  });
  try {
    await page.goto(`${s.base}/`);
    await page.click('#secret-expand');
    await page.click('#secret-pwgen');
    await page.waitForSelector('#pwgen-dialog[open]');
    assert.deepEqual([await page.inputValue('#pwgen-length'), await page.inputValue('#pwgen-count'), await page.inputValue('#pwgen-remove')], ['33', '4', '<x>"&']);
    assert.deepEqual(
      await Promise.all(['upper', 'digits', 'symbols', 'secure', 'ambiguous', 'vowels'].map((id) => page.isChecked(`#pwgen-${id}`))),
      [true, false, true, false, false, true],
    );
  } finally {
    await s.close();
  }
  // GENERATOR_EXTENDED_ENABLE=false: no "Generate specific password", the "Generate" button stays.
  s = await serve({ GENERATOR_EXTENDED_ENABLE: 'false' });
  try {
    await page.goto(`${s.base}/`);
    assert.ok(await page.isVisible('#generate'));
    // A generated password can be copied, in the field and in the large view; empty, the buttons are off.
    await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: s.base });
    assert.ok(await page.isDisabled('#secret-copy-quick'));
    await page.click('#generate');
    const pw = await page.inputValue('#secret');
    await page.click('#secret-copy-quick');
    await page.waitForFunction(() => document.getElementById('secret-copy-quick')?.textContent === '\u2713');
    await page.waitForFunction(() => document.getElementById('sr-status')?.textContent === 'Copied to the clipboard');
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), pw);
    assert.equal(await page.getAttribute('#secret-copy-quick', 'aria-label'), 'Copy');
    await page.fill('#secret', '');
    assert.ok(await page.isDisabled('#secret-copy-quick'));
    await page.fill('#secret', 'typed by hand');
    await page.click('#secret-expand');
    await page.click('#secret-generate');
    const pw2 = await page.inputValue('#secret-large');
    await page.click('#secret-copy');
    await page.waitForFunction(() => document.getElementById('secret-copy')?.textContent === 'Copied');
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), pw2);
    await page.fill('#secret-large', '');
    assert.ok(await page.isDisabled('#secret-copy'));
    await page.keyboard.press('Escape');
    await page.click('#secret-expand');
    assert.equal(await page.locator('#secret-generate').count(), 1);
    assert.equal(await page.locator('#secret-pwgen').count(), 0);
    assert.equal(await page.locator('#pwgen-dialog').count(), 0);
  } finally {
    await s.close();
    await ctx.close();
  }
});

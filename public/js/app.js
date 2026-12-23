// Vanishly - browser side: encrypts before sending, decrypts after the
// reveal. The key only lives in the URL fragment (#...), which the browser
// never sends to the server.

import { decryptSecret, encryptSecret, unlockKey, verifierFor } from './vanishly-crypto.js';
import { missingClasses } from './rules.js';
import { MAX_COUNT, MAX_LENGTH, pwgen } from './pwgen.js';

/** @type {Record<string, string>} */
const T = JSON.parse(document.getElementById('i18n')?.textContent || '{}');
/** @param {string} k @param {Record<string, string | number>} [vars] */
const t = (k, vars = {}) => (T[k] || k).replace(/\{(\w+)\}/g, (_, v) => String(vars[v] ?? ''));
/** @param {string} id */
const $ = (id) => /** @type {any} */ (document.getElementById(id));
const lang = document.documentElement.lang || 'en';
/** @param {string} name a switched-off feature, see the body classes */
const off = (name) => document.body.classList.contains(`no-${name}`);
/** The browser's time zone: every time on the pages is in it and names it. */
const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
/** A time with the browser's time zone behind it: 23.12.2026, 09:15 (Europe/Berlin). @param {string | number} d */
const fmt = (d) => `${new Date(d).toLocaleString(lang, { dateStyle: 'medium', timeStyle: 'short' })} (${zone})`;
// Date filters take times in the browser's time zone: their labels say which.
for (const input of document.querySelectorAll('input[type="datetime-local"]')) document.querySelector(`label[for="${input.id}"]`)?.append(` (${zone})`);

/**
 * Shows (or clears) an error. The element has role="alert", so screen readers
 * read it out; the field it is about gets aria-invalid and the focus.
 * @param {HTMLElement} el
 * @param {string} text
 * @param {HTMLElement | null} [field]
 */
function showError(el, text, field = null) {
  el.hidden = !text;
  el.textContent = text;
  if (!text) {
    for (const f of document.querySelectorAll('[aria-invalid]')) f.removeAttribute('aria-invalid');
  } else if (field) {
    field.setAttribute('aria-invalid', 'true');
    field.setAttribute('aria-errormessage', el.id);
    field.closest('details')?.setAttribute('open', '');
    field.focus();
  }
}

/**
 * A new API token is shown once: on leaving the page its fields are emptied
 * and its panel hidden, so Back (back/forward cache) or a reload does not
 * show it again.
 * @param {string} panel @param {string[]} fields
 */
function forgetOnLeave(panel, fields) {
  addEventListener('pagehide', () => {
    for (const id of fields) /** @type {HTMLInputElement} */ ($(id)).value = '';
    $(panel).hidden = true;
  });
}

/**
 * The page's own confirm() / prompt(): a modal dialog in the app's style
 * instead of the browser's. Esc, Cancel or a click on the backdrop give
 * null; the confirm button gives the text field's value (with value) or ''.
 * The focus starts on Cancel for a dangerous action and goes back to the
 * button that opened it.
 * @param {string} text the question
 * @param {{ ok?: string, danger?: boolean, value?: string, choices?: string[][] }} [o] ok: the confirm button's label; value: show a text field with this start; choices: a list to pick from instead ([value, label], the first one picked)
 * @returns {Promise<string | null>}
 */
function ask(text, { ok = t('dialog.ok'), danger = false, value, choices } = {}) {
  const back = /** @type {HTMLElement | null} */ (document.activeElement);
  const dlg = document.createElement('dialog');
  dlg.className = 'pwgen-dialog app-dialog';
  dlg.setAttribute('role', 'alertdialog');
  dlg.setAttribute('aria-labelledby', 'app-dialog-text');
  closeX(dlg);
  const form = document.createElement('form');
  form.method = 'dialog';
  const p = document.createElement('p');
  p.id = 'app-dialog-text';
  p.textContent = text;
  form.append(p);
  /** @type {HTMLInputElement | HTMLSelectElement | null} */ let input = null;
  if (choices) {
    input = document.createElement('select');
    input.append(...choices.map(([v, label]) => Object.assign(document.createElement('option'), { value: v, textContent: label })));
  } else if (value !== undefined) {
    input = document.createElement('input');
    input.value = value;
  }
  if (input) {
    input.setAttribute('aria-labelledby', 'app-dialog-text');
    form.append(input);
  }
  const buttons = document.createElement('div');
  buttons.className = 'expand-actions pwgen-actions';
  // Cancel is no submit button, so Enter in the field confirms.
  const cancel = document.createElement('button');
  cancel.type = 'button';
  cancel.className = 'btn';
  cancel.textContent = t('dialog.cancel');
  cancel.addEventListener('click', () => dlg.close());
  const yes = document.createElement('button');
  yes.value = 'ok';
  yes.className = danger ? 'btn btn-danger' : 'btn btn-primary';
  yes.textContent = ok;
  buttons.append(cancel, yes);
  form.append(buttons);
  dlg.append(form);
  dlg.addEventListener('click', (e) => e.target === dlg && dlg.close());
  document.body.append(dlg);
  dlg.showModal();
  (input || (danger ? cancel : yes)).focus();
  return new Promise((resolve) =>
    dlg.addEventListener('close', () => {
      resolve(dlg.returnValue === 'ok' ? (input ? input.value : '') : null);
      dlg.remove();
      back?.focus();
    }),
  );
}
/**
 * An × in the top right corner of a small window: closes it like Cancel.
 * @param {HTMLElement} dlg a <dialog>
 */
function closeX(dlg) {
  const x = document.createElement('button');
  x.type = 'button';
  x.className = 'dialog-x';
  x.textContent = '\u00D7';
  x.setAttribute('aria-label', t('dialog.close'));
  x.addEventListener('click', () => /** @type {HTMLDialogElement} */ (dlg).close());
  dlg.prepend(x);
}
/** @param {string} text @param {{ ok?: string, danger?: boolean }} [o] */
const confirmed = async (text, o) => (await ask(text, o)) !== null;

/**
 * The secret's field opens large over the page: a button in its corner shows
 * a modal dialog with the same text and line numbers (no wrapping, so a
 * number is a line). The field itself is not resizable (base.css), so the
 * form keeps its layout. Edits go back to the field; the copy in the dialog
 * is cleared when it closes and when the page is left.
 * @param {HTMLTextAreaElement | null} field
 */
function expandable(field) {
  if (!field || typeof HTMLDialogElement !== 'function') return;
  const title = document.querySelector(`label[for="${field.id}"]`)?.textContent?.trim() || '';
  const wrap = document.createElement('div');
  wrap.className = 'expand-wrap';
  field.replaceWith(wrap);
  const open = document.createElement('button');
  open.type = 'button';
  open.className = 'expand-btn';
  open.id = `${field.id}-expand`;
  open.title = t('home.expand');
  open.setAttribute('aria-label', t('home.expand'));
  open.setAttribute('aria-haspopup', 'dialog');
  open.textContent = '\u2922';
  wrap.append(field, open);
  // Creating: a copy button in the field too (e.g. for a generated password); off while it is empty.
  if (!field.readOnly) {
    const quick = document.createElement('button');
    quick.type = 'button';
    quick.className = 'expand-btn copy-btn';
    quick.id = `${field.id}-copy-quick`;
    quick.dataset.copy = field.id;
    quick.title = t('created.copy');
    quick.setAttribute('aria-label', t('created.copy'));
    quick.textContent = '\u29C9';
    quick.disabled = !field.value;
    field.addEventListener('input', () => (quick.disabled = !field.value));
    wrap.append(quick);
  }

  const dlg = document.createElement('dialog');
  dlg.className = 'expand-dialog';
  dlg.id = `${field.id}-dialog`;
  const head = document.createElement('div');
  head.className = 'expand-head';
  const h = document.createElement('h2');
  h.id = `${field.id}-dialog-title`;
  h.textContent = title;
  dlg.setAttribute('aria-labelledby', h.id);
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'btn btn-small';
  close.textContent = t('home.expandClose');
  const actions = document.createElement('div');
  actions.className = 'expand-actions';
  // The create form's generator, also from here (it fills the field; the dialog follows).
  const gen = /** @type {HTMLButtonElement | null} */ (document.getElementById('generate'));
  if (gen && !field.readOnly && !off('generator')) {
    const again = document.createElement('button');
    again.type = 'button';
    again.className = 'btn btn-small';
    again.id = `${field.id}-generate`;
    again.textContent = gen.textContent?.trim() || t('home.generate');
    again.addEventListener('click', () => {
      gen.click();
      big.value = field.value;
      number();
      big.focus();
    });
    actions.append(again);
  }
  // "Generate specific password" (GENERATOR_EXTENDED_ENABLE, apart from GENERATOR_ENABLE): a small dialog with
  // the options of pwgen; GENERATOR_LENGTH / _COMPLEXITY are only its starting values.
  if (gen && !field.readOnly && !off('generator-extended')) {
    const special = document.createElement('button');
    special.type = 'button';
    special.className = 'btn btn-small';
    special.id = `${field.id}-pwgen`;
    special.textContent = t('home.pwgen');
    special.setAttribute('aria-haspopup', 'dialog');
    /** @type {Partial<PwgenStart>} the GENERATOR_EXTENDED_* starting values (an own home.html may lack them) */
    let start = {};
    try {
      start = JSON.parse(gen.dataset.extended || '{}');
    } catch {}
    const sets = (gen.dataset.sets || '').split(',').filter(Boolean);
    const options = pwgenDialog({ length: Number(gen.dataset.length || 20), count: 1, classes: sets, pronounceable: false, noAmbiguous: true, noVowels: false, exclude: '', ...start }, (/** @type {string[]} */ pws) => {
      big.value = pws.join('\n');
      field.value = big.value;
      field.dispatchEvent(new Event('input', { bubbles: true }));
      number();
      big.focus();
    });
    special.addEventListener('click', () => options.showModal());
    actions.append(special);
  }
  // Copy it from here (the page's copy handler, data-copy); while creating, off while it is empty.
  const copy = document.createElement('button');
  copy.type = 'button';
  copy.className = field.readOnly ? 'btn btn-small btn-primary' : 'btn btn-small';
  copy.id = `${field.id}-copy`;
  copy.dataset.copy = field.id;
  copy.textContent = t('created.copy');
  actions.append(copy);
  actions.append(close);
  head.append(h, actions);
  const editor = document.createElement('div');
  editor.className = 'expand-editor';
  const lines = document.createElement('pre');
  lines.className = 'expand-lines';
  lines.setAttribute('aria-hidden', 'true');
  const big = document.createElement('textarea');
  big.className = 'expand-text';
  big.id = `${field.id}-large`;
  big.wrap = 'off';
  big.spellcheck = false;
  big.readOnly = field.readOnly;
  if (field.maxLength > 0) big.maxLength = field.maxLength;
  big.setAttribute('aria-label', title);
  editor.append(lines, big);
  dlg.append(head, editor);
  document.body.append(dlg);

  const number = () => {
    const n = big.value.split('\n').length;
    lines.textContent = Array.from({ length: n }, (_, i) => i + 1).join('\n');
    copy.disabled = !big.value;
    lines.scrollTop = big.scrollTop;
  };
  big.addEventListener('input', () => {
    field.value = big.value;
    field.dispatchEvent(new Event('input', { bubbles: true }));
    number();
  });
  big.addEventListener('scroll', () => (lines.scrollTop = big.scrollTop));
  open.addEventListener('click', () => {
    big.value = field.value;
    number();
    dlg.showModal();
    // Start at the top, not at the end of a long text.
    big.setSelectionRange(0, 0);
    big.focus();
    big.scrollTop = 0;
    number();
  });
  close.addEventListener('click', () => dlg.close());
  // A click on the backdrop (outside the dialog's box) closes it too.
  dlg.addEventListener('click', (e) => e.target === dlg && dlg.close());
  dlg.addEventListener('close', () => {
    big.value = '';
    lines.textContent = '';
    open.focus();
  });
  addEventListener('pagehide', () => dlg.open && dlg.close());
}

/**
 * @typedef {object} PwgenStart
 * @property {number} length
 * @property {number} count
 * @property {string[]} classes
 * @property {boolean} pronounceable
 * @property {boolean} noAmbiguous
 * @property {boolean} noVowels
 * @property {string} exclude
 */

/**
 * The options dialog of "Generate specific password" (public/js/pwgen.js):
 * length, how many, capitals, numerals, symbols, completely random or
 * easier to pronounce, no ambiguous characters, no vowels, characters to
 * leave out. Hands the passwords to done and closes.
 * @param {PwgenStart} start the starting values (GENERATOR_EXTENDED_*); the user may change every one
 * @param {(pws: string[]) => void} done
 */
function pwgenDialog(start, done) {
  /** @param {string} c */
  const has = (c) => !start.classes.length || start.classes.includes(c);
  const dlg = document.createElement('dialog');
  dlg.className = 'pwgen-dialog';
  dlg.id = 'pwgen-dialog';
  dlg.setAttribute('aria-labelledby', 'pwgen-title');
  closeX(dlg);
  const form = document.createElement('form');
  form.noValidate = true;
  const h = document.createElement('h2');
  h.id = 'pwgen-title';
  h.textContent = t('home.pwgenTitle');
  /** @param {string} id @param {string} label @param {number} value @param {number} max */
  const num = (id, label, value, max) => {
    const wrap = document.createElement('div');
    wrap.className = 'field';
    const l = Object.assign(document.createElement('label'), { htmlFor: id, textContent: label });
    const i = Object.assign(document.createElement('input'), { type: 'text', id, value: String(value), required: true, maxLength: String(max).length, autocomplete: 'off' });
    i.inputMode = 'numeric';
    // Up/down buttons (and the arrow keys) step the number within 1..max.
    /** @param {number} d */
    const step = (d) => {
      const n = Math.trunc(Number(i.value));
      i.value = String(Math.min(max, Math.max(1, (Number.isFinite(n) ? n : 0) + d)));
    };
    i.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
      e.preventDefault();
      step(e.key === 'ArrowUp' ? 1 : -1);
    });
    const stepper = document.createElement('div');
    stepper.className = 'pwgen-stepper';
    for (const [d, sign, key] of /** @type {[number, string, string][]} */ ([[1, '\u25B2', 'home.pwgenMore'], [-1, '\u25BC', 'home.pwgenLess']])) {
      const b = Object.assign(document.createElement('button'), { type: 'button', className: 'pwgen-step', id: `${id}-${d > 0 ? 'up' : 'down'}`, textContent: sign });
      b.setAttribute('aria-label', t(key, { field: label }));
      // Press and hold repeats: first after 400 ms, then faster down to every 40 ms.
      /** @type {number | undefined} */
      let timer;
      const stop = () => clearTimeout(timer);
      /** @param {number} wait */
      const repeat = (wait) => { step(d); timer = window.setTimeout(() => repeat(Math.max(40, wait * 0.8)), wait); };
      b.addEventListener('pointerdown', (e) => {
        if (e.button !== 0) return;
        b.setPointerCapture?.(e.pointerId);
        stop();
        repeat(400);
      });
      for (const ev of ['pointerup', 'pointercancel', 'lostpointercapture', 'blur']) b.addEventListener(ev, stop);
      b.addEventListener('contextmenu', (e) => e.preventDefault());
      // Pointer presses already stepped on pointerdown; a keyboard click (Enter, Space) has detail 0.
      b.addEventListener('click', (e) => { if (e.detail === 0) step(d); });
      stepper.append(b);
    }
    const box = document.createElement('div');
    box.className = 'pwgen-number';
    box.append(i, stepper);
    wrap.append(l, box);
    return { wrap, input: i };
  };
  /** @param {string} id @param {string} label @param {boolean} on */
  const box = (id, label, on) => {
    const wrap = document.createElement('div');
    wrap.className = 'check';
    const i = Object.assign(document.createElement('input'), { type: 'checkbox', id, checked: on });
    wrap.append(i, Object.assign(document.createElement('label'), { htmlFor: id, textContent: label }));
    return { wrap, input: i };
  };
  const len = num('pwgen-length', t('home.pwgenLength'), Math.min(Math.max(start.length, 1), MAX_LENGTH), MAX_LENGTH);
  const cnt = num('pwgen-count', t('home.pwgenCount'), Math.min(Math.max(start.count, 1), MAX_COUNT), MAX_COUNT);
  const row = document.createElement('div');
  row.className = 'pwgen-row';
  row.append(len.wrap, cnt.wrap);
  const upper = box('pwgen-upper', t('home.pwgenUpper'), has('upper'));
  const digits = box('pwgen-digits', t('home.pwgenDigits'), has('digit'));
  const symbols = box('pwgen-symbols', t('home.pwgenSymbols'), has('symbol'));
  const secure = box('pwgen-secure', t('home.pwgenSecure'), !start.pronounceable);
  const ambiguous = box('pwgen-ambiguous', t('home.pwgenAmbiguous'), start.noAmbiguous);
  const vowels = box('pwgen-vowels', t('home.pwgenVowels'), start.noVowels);
  const remove = document.createElement('div');
  remove.className = 'field';
  const removeInput = Object.assign(document.createElement('input'), { type: 'text', id: 'pwgen-remove', value: start.exclude, maxLength: 200, spellcheck: false, autocomplete: 'off' });
  remove.append(Object.assign(document.createElement('label'), { htmlFor: 'pwgen-remove', textContent: t('home.pwgenRemove') }), removeInput);
  const err = Object.assign(document.createElement('p'), { className: 'notice notice-error', id: 'pwgen-error', hidden: true });
  err.setAttribute('role', 'alert');
  const buttons = document.createElement('div');
  buttons.className = 'expand-actions pwgen-actions';
  const cancel = Object.assign(document.createElement('button'), { type: 'button', className: 'btn', textContent: t('home.pwgenCancel') });
  const go = Object.assign(document.createElement('button'), { type: 'submit', className: 'btn btn-primary', id: 'pwgen-go', textContent: t('home.pwgenGo') });
  buttons.append(cancel, go);
  form.append(h, row, upper.wrap, digits.wrap, symbols.wrap, secure.wrap, ambiguous.wrap, vowels.wrap, remove, err, buttons);
  dlg.append(form);
  document.body.append(dlg);
  cancel.addEventListener('click', () => dlg.close());
  dlg.addEventListener('click', (e) => e.target === dlg && dlg.close());
  dlg.addEventListener('close', () => showError(err, ''));
  form.addEventListener('submit', (/** @type {Event} */ e) => {
    e.preventDefault();
    let pws;
    try {
      pws = pwgen({
        length: Number(len.input.value),
        count: Number(cnt.input.value),
        capitalize: upper.input.checked,
        numerals: digits.input.checked,
        symbols: symbols.input.checked,
        secure: secure.input.checked,
        ambiguous: ambiguous.input.checked,
        noVowels: vowels.input.checked,
        remove: removeInput.value,
      });
    } catch (e) {
      // Say which limit was hit (length 1-128, count 1-50) rather than the generic message.
      if (/** @type {any} */ (e).code === 'pwgen_range') {
        const badLen = !(Number(len.input.value) >= 1 && Number(len.input.value) <= MAX_LENGTH);
        return showError(err, t('home.pwgenRange', { length: MAX_LENGTH, count: MAX_COUNT }), badLen ? len.input : cnt.input);
      }
      return showError(err, t('home.pwgenError'), len.input);
    }
    dlg.close();
    done(pws);
  });
  return dlg;
}

/** Tells screen readers about a change that has no visible message (e.g. "Copied"). @param {string} text */
function announce(text) {
  const s = $('sr-status');
  if (!s) return;
  s.textContent = '';
  setTimeout(() => (s.textContent = text), 50);
}

/**
 * @param {string} url
 * @param {any} [body]
 */
async function api(url, body) {
  const res = await fetch(url, {
    method: body === undefined ? 'GET' : 'POST',
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
    cache: 'no-store',
  });
  let data = {};
  try {
    data = await res.json();
  } catch {}
  return { status: res.status, data: /** @type {any} */ (data) };
}

/** @param {number} status */
function errorText(status) {
  if (status === 429) return t('error.ratelimit');
  if (status === 413) return t('error.tooLong');
  return t('error.generic');
}

// Light/dark switch, remembered in localStorage. aria-pressed = dark mode on.
const modeToggle = $('mode-toggle');
modeToggle?.setAttribute('aria-pressed', String(document.documentElement.getAttribute('data-theme') === 'dark'));
modeToggle?.addEventListener('click', () => {
  const root = document.documentElement;
  const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
  root.setAttribute('data-theme', next);
  modeToggle.setAttribute('aria-pressed', String(next === 'dark'));
  try {
    localStorage.setItem('vanishly-mode', next);
  } catch {}
});

// Copy buttons: data-copy="<id of the input or textarea>", or of an element with the text (a checksum).
document.addEventListener('click', async (e) => {
  const btn = /** @type {HTMLElement | null} */ (/** @type {HTMLElement} */ (e.target).closest('[data-copy]'));
  if (!btn) return;
  const field = $(btn.dataset.copy || '');
  if (!field) return;
  try {
    await navigator.clipboard.writeText(field.value ?? field.textContent);
  } catch {
    if (!field.select) return;
    field.select();
    document.execCommand('copy');
  }
  const old = btn.textContent;
  // A round icon button (.copy-btn) shows a tick; its label stays "Copy", the live region says "Copied".
  btn.textContent = btn.classList.contains('copy-btn') ? '\u2713' : t('created.copied');
  announce(t('a11y.copied'));
  setTimeout(() => (btn.textContent = old), 1500);
});

/** Character sets of the generator, without look-alikes (0/O, 1/l/I). */
const GEN_SETS = /** @type {Record<string, string>} */ ({
  upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
  lower: 'abcdefghijkmnopqrstuvwxyz',
  digit: '23456789',
  symbol: '-_!?%+=#',
});

/** Uniform random index below n, from crypto.getRandomValues (no modulo bias). @param {number} n */
function randomIndex(n) {
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < Math.floor(0x100000000 / n) * n) return buf[0] % n;
  }
}

/**
 * Random password with at least one character of every chosen set
 * (GENERATOR_LENGTH, GENERATOR_COMPLEXITY).
 * @param {number} length
 * @param {string[]} sets
 */
function generatePassword(length, sets) {
  const use = sets.filter((s) => GEN_SETS[s]);
  if (!use.length) use.push(...Object.keys(GEN_SETS));
  const all = use.map((s) => GEN_SETS[s]).join('');
  for (;;) {
    const out = Array.from({ length }, () => all[randomIndex(all.length)]);
    // Retry until every set appears: still uniform over the valid passwords.
    if (use.every((s) => out.some((c) => GEN_SETS[s].includes(c)))) return out.join('');
  }
}

// Before a sign-in from a secret page, the key (after #) is kept in this
// tab's sessionStorage: the redirect to the sign-in provider and back loses
// the fragment. It never goes to the server and is removed when the page
// comes back, and on any page of the tab after 10 minutes (the sign-in's own
// limit) if the person never came back. Only this tab and this origin can read it.
/** @param {string} id */
const keySlot = (id) => `vanishly-key:${id}`;
const KEY_KEPT_MS = 600000;
try {
  for (let i = sessionStorage.length - 1; i >= 0; i--) {
    const k = sessionStorage.key(i) || '';
    if (k.startsWith('vanishly-key:') && !(Number((sessionStorage.getItem(k) || '').split('.')[0]) > Date.now() - KEY_KEPT_MS)) sessionStorage.removeItem(k);
  }
} catch {}
/** The key kept for this secret before the sign-in, once. @param {string} id */
function takeKey(id) {
  try {
    const kept = sessionStorage.getItem(keySlot(id));
    if (!kept) return;
    sessionStorage.removeItem(keySlot(id));
    const key = kept.split('.')[1] || '';
    if (!location.hash && /^[A-Za-z0-9_-]{43}$/.test(key)) history.replaceState(null, '', `${location.pathname}#${key}`);
  } catch {}
}
document.addEventListener('click', (e) => remember(/** @type {HTMLElement} */ (e.target).closest('a[data-login]')));
document.addEventListener('submit', (e) => remember(/** @type {HTMLElement} */ (e.target).closest('form[data-login]')));
/** @param {Element | null} el */
function remember(el) {
  const id = $('reveal-card')?.dataset.id || $('receipt-card')?.dataset.id;
  const key = location.hash.slice(1);
  if (!el || !id || !/^[A-Za-z0-9_-]{43}$/.test(key)) return;
  try {
    sessionStorage.setItem(keySlot(id), `${Date.now()}.${key}`);
  } catch {}
}

// The menus in the header (user, language) close on Escape and on a click elsewhere.
for (const menu of /** @type {NodeListOf<HTMLDetailsElement>} */ (document.querySelectorAll('details.nav-menu'))) {
  document.addEventListener('click', (e) => {
    if (menu.open && !menu.contains(/** @type {Node} */ (e.target))) menu.open = false;
  });
  menu.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && menu.open) {
      menu.open = false;
      /** @type {HTMLElement | null} */ (menu.querySelector('summary'))?.focus();
    }
  });
}

// AUTH_AUTO_LOGIN_ENABLE: once per tab, a silent sign-in (prompt=none). The
// provider signs in whoever is still signed in there, or sends the visitor
// straight back; the flag in sessionStorage stops a loop and keeps a
// sign-out in this tab from being undone.
let leaving = false;
if (document.body.classList.contains('auto-login')) {
  let tried = true;
  try {
    tried = sessionStorage.getItem('vanishly-auto-login') === '1';
    if (!tried) sessionStorage.setItem('vanishly-auto-login', '1');
  } catch {}
  const path = location.pathname;
  if (!tried && /^\/((s|r)\/[A-Za-z0-9_-]{22})?$/.test(path)) {
    remember(document.body);
    // The page is left at once: its own setup would take the kept key back.
    leaving = true;
    location.replace(`/auth/login?silent=1&return=${encodeURIComponent(path)}`);
  }
}

// AUTH_SESSION_IDLE: sign out after that long without use (keys, clicks,
// scrolling) in any tab of this site. Use without a request is reported to
// the server (/auth/alive), which ends idle sessions itself too. A page that
// holds something it cannot show again (an opened secret, a new link or
// token, typed text) is not left: the sign-out then happens in the background.
const idleForm = /** @type {HTMLFormElement | null} */ (document.querySelector('form.nav-logout[data-idle]'));
if (idleForm && !leaving) {
  const idle = Number(idleForm.dataset.idle) * 1000;
  const ping = Math.min(60_000, idle / 2);
  const read = (/** @type {string} */ k) => {
    try {
      return Number(localStorage.getItem(k)) || 0;
    } catch {
      return 0;
    }
  };
  const write = (/** @type {string} */ k, /** @type {number} */ v) => {
    try {
      localStorage.setItem(k, String(v));
    } catch {}
  };
  let active = Date.now();
  let told = active;
  write('vanishly-active', active);
  const use = () => {
    const now = Date.now();
    if (now - active > 5000) write('vanishly-active', now);
    active = now;
    if (now - told > ping) {
      told = now;
      fetch('/auth/alive', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
    }
  };
  for (const e of ['keydown', 'pointerdown', 'pointermove', 'scroll', 'wheel', 'touchstart']) window.addEventListener(e, use, { passive: true, capture: true });
  const check = window.setInterval(() => {
    const last = Math.max(active, read('vanishly-active'));
    if (Date.now() - last < idle) return;
    window.clearInterval(check);
    // A silent sign-in (AUTH_AUTO_LOGIN_ENABLE) must not undo it.
    try {
      sessionStorage.setItem('vanishly-auto-login', '1');
    } catch {}
    const keep = [...document.querySelectorAll('main textarea, main input:not([type=hidden]):not([type=checkbox]):not([type=radio])')].some((el) => /** @type {HTMLInputElement} */ (el).value);
    // Another tab signed out already: only follow it.
    const gone = read('vanishly-idle-out') >= last;
    if (!gone) write('vanishly-idle-out', Date.now());
    if (keep) {
      if (!gone) fetch('/auth/logout', { method: 'POST', credentials: 'same-origin', redirect: 'manual' }).catch(() => {});
      // The user menu goes: it would offer what no longer works.
      const menu = idleForm.closest('details');
      if (menu) menu.hidden = true;
    } else if (gone) location.assign('/');
    else idleForm.submit();
  }, 10_000);
}

// "Sign out" (and "another account") in one tab signs out the other tabs of
// this browser too: they go to the start page, unlike the idle sign-out also
// with an opened secret or typed text. A tab first asks the server, so a
// refused sign-out clears nothing; tabs without a sign-in are not touched.
// (form.submit() of the idle sign-out sends no submit event.)
document.addEventListener('submit', (e) => {
  if (!(/** @type {HTMLElement} */ (e.target).closest('form.nav-logout, form.nav-switch'))) return;
  try {
    localStorage.setItem('vanishly-sign-out', String(Date.now()));
  } catch {}
});
if (document.querySelector('form.nav-logout') && !leaving) {
  const loaded = Date.now();
  let asking = false;
  const follow = async () => {
    if (asking) return;
    asking = true;
    // The sign-out may still be on its way to the server.
    for (let i = 0; i < 5; i++) {
      const r = await fetch('/auth/alive', { method: 'POST', credentials: 'same-origin' }).catch(() => null);
      if (r?.status === 401) {
        // A silent sign-in (AUTH_AUTO_LOGIN_ENABLE) must not undo it.
        try {
          sessionStorage.setItem('vanishly-auto-login', '1');
        } catch {}
        return location.replace('/');
      }
      await new Promise((ok) => setTimeout(ok, 1000));
    }
    asking = false;
  };
  window.addEventListener('storage', (e) => {
    if (e.key === 'vanishly-sign-out' && e.newValue) follow();
  });
  // Back from the back/forward cache after a sign-out (in this tab or another).
  window.addEventListener('pageshow', (e) => {
    let at = 0;
    try {
      at = Number(localStorage.getItem('vanishly-sign-out')) || 0;
    } catch {}
    if (e.persisted && at > loaded) follow();
  });
}

/** The people search (RECIPIENTS_USER_GROUPS). */
const PEOPLE = {
  kind: /** @type {'user'} */ ('user'),
  /** @param {string} q */
  url: (q) => `/api/v1/people?q=${encodeURIComponent(q)}`,
  /** @param {any} data @returns {{ id: string, name: string, detail: string }[]} */
  list: (data) => data.people.map((/** @type {any} */ p) => ({ id: p.user, name: p.name, detail: p.user })),
  none: 'home.peopleNone',
  // A full address is typed, not searched.
  skip: /** @param {string} q */ (q) => /@.*\./.test(q),
};
/** The group search (RECIPIENTS_GROUPS). */
const GROUPS = {
  kind: /** @type {'group'} */ ('group'),
  /** @param {string} q */
  url: (q) => `/api/v1/groups?q=${encodeURIComponent(q)}`,
  /** @param {any} data @returns {{ id: string, name: string, detail: string }[]} */
  list: (data) => data.groups.map((/** @type {any} */ g) => ({ id: g.id, name: g.name, detail: '' })),
  none: 'home.groupNone',
  skip: () => false,
};
/** The service account search (API_SERVICE_ACCOUNT_RECIPIENTS_ENABLE). */
const SERVICES = {
  kind: /** @type {'service'} */ ('service'),
  /** @param {string} q */
  url: (q) => `/api/v1/people/service-accounts?q=${encodeURIComponent(q)}`,
  /** @param {any} data @returns {{ id: string, name: string, detail: string }[]} */
  list: (data) => data.serviceAccounts.map((/** @type {any} */ s) => ({ id: s.name, name: s.name, detail: t('svc.badge') })),
  none: 'home.svcNone',
  skip: () => false,
};

/**
 * The "Only for" field: e-mail addresses and groups as a list of chips.
 * @returns {{ users: () => string[], groups: () => string[], flush: () => string, clear: () => void } | null}
 */
/**
 * A search field with suggestions (ARIA combobox with a listbox): people
 * for the address field (RECIPIENTS_USER_GROUPS), groups (RECIPIENTS_GROUPS).
 * @param {HTMLInputElement} input
 * @param {(kind: 'user' | 'group' | 'service', id: string, name: string) => boolean} add
 * @param {() => void} clearError
 * @param {{ results: string, status: string, opt: string }} [ids] the element ids (responsible: prefixed)
 * @param {typeof PEOPLE | typeof GROUPS | typeof SERVICES} [src] what is searched
 */
function initPeople(input, add, clearError, ids = { results: 'people-results', status: 'people-status', opt: 'people-opt' }, src = PEOPLE) {
  const box = $(ids.results);
  const status = $(ids.status);
  /** @type {{ id: string, name: string, detail: string }[]} */
  let found = [];
  let active = -1;
  /** @type {any} */ let timer;
  const close = () => {
    found = [];
    active = -1;
    box.hidden = true;
    box.replaceChildren();
    input.setAttribute('aria-expanded', 'false');
    input.removeAttribute('aria-activedescendant');
  };
  /** @param {number} i */
  const mark = (i) => {
    active = i;
    [...box.children].forEach((li, n) => li.setAttribute('aria-selected', n === i ? 'true' : 'false'));
    if (i < 0) return input.removeAttribute('aria-activedescendant');
    input.setAttribute('aria-activedescendant', `${ids.opt}-${i}`);
    box.children[i]?.scrollIntoView({ block: 'nearest' });
  };
  /** @param {number} i */
  const pick = (i) => {
    const p = found[i];
    if (!p) return;
    clearError();
    if (add(src.kind, p.id, p.name)) {
      input.value = '';
      status.textContent = '';
      close();
    }
    input.focus();
  };
  /** @param {string} state @param {string} text */
  const say = (state, text) => {
    status.dataset.state = state;
    status.textContent = text;
  };
  input.addEventListener('input', () => {
    clearTimeout(timer);
    const q = input.value.trim();
    if (q.length < 2 || src.skip(q)) {
      say('', '');
      return close();
    }
    timer = setTimeout(async () => {
      say('loading', '');
      const { status: code, data } = await api(src.url(q));
      if (input.value.trim() !== q) return;
      close();
      if (code !== 200) return say('error', errorText(code));
      found = src.list(data);
      if (!found.length) return say('empty', t(src.none));
      box.replaceChildren(
        ...found.map((p, i) => {
          const li = document.createElement('li');
          li.id = `${ids.opt}-${i}`;
          li.className = 'suggestion';
          li.setAttribute('role', 'option');
          li.setAttribute('aria-selected', 'false');
          const name = document.createElement('span');
          name.className = 'suggestion-name';
          name.textContent = p.name;
          const detail = document.createElement('span');
          detail.className = 'suggestion-detail';
          detail.textContent = p.detail;
          li.append(name, ...(p.detail ? [detail] : []));
          // mousedown, not click: the field keeps the focus.
          li.addEventListener('mousedown', (e) => {
            e.preventDefault();
            pick(i);
          });
          return li;
        }),
      );
      box.hidden = false;
      input.setAttribute('aria-expanded', 'true');
      say('results', t('home.peopleCount', { n: found.length }));
    }, 250);
  });
  input.addEventListener('blur', () => setTimeout(close, 150));
  return {
    /** Arrow keys, Enter and Escape while suggestions are open; true = handled. @param {KeyboardEvent} e */
    key(e) {
      if (box.hidden || !found.length) return false;
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const n = found.length;
        mark(e.key === 'ArrowDown' ? (active + 1) % n : (active - 1 + n) % n);
        return true;
      }
      if (e.key === 'Enter' && active >= 0) {
        e.preventDefault();
        pick(active);
        return true;
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        close();
        return true;
      }
      return false;
    },
  };
}

/** The element ids of a picker; src/app.js (pickerIds) builds the same. @param {'recipients' | 'responsible' | 'owners'} kind */
function pickerIds(kind) {
  const r = kind === 'recipients';
  const p = r ? '' : kind === 'responsible' ? 'responsible-' : 'owner-';
  return {
    wrap: r ? 'recipients-wrap' : `${p}wrap`,
    email: r ? 'recipient-email' : `${p}email`,
    add: r ? 'recipient-add' : `${p}add`,
    results: `${p}people-results`,
    status: `${p}people-status`,
    list: r ? 'recipient-list' : `${p}list`,
    groupSearch: `${p}group-search`,
    groupResults: `${p}group-results`,
    groupStatus: `${p}group-status`,
    groupOpt: `${p}group-opt`,
    groupAdd: `${p}group-add`,
    svcSearch: `${p}svc-search`,
    svcResults: `${p}svc-results`,
    svcStatus: `${p}svc-status`,
    svcOpt: `${p}svc-opt`,
    opt: r ? 'people-opt' : `${p}opt`,
  };
}

/** @param {'recipients' | 'responsible' | 'owners'} [kind] */
function initRecipients(kind = 'recipients') {
  const ids = pickerIds(kind);
  const wrap = $(ids.wrap);
  if (!wrap) return null;
  const list = $(ids.list);
  const email = $(ids.email);
  // Owners (API_SERVICE_ACCOUNT_OWNER_TYPES=groups): no address field, the group field takes the focus.
  const field = email || $(ids.groupSearch);
  const err = $(kind === 'owners' ? 'svc-form-error' : 'create-error');
  // The searches know which field asks (its filters).
  const forKind = kind === 'recipients' ? '' : `&for=${kind}`;
  const max = Number(wrap.dataset.max || 10);
  // Responsible: the signed-in creator is the default entry; it can be removed.
  const self = wrap.dataset.self;
  /** @returns {{ kind: 'user' | 'group' | 'service', id: string, name: string }[]} */
  const initial = () => (self ? [{ kind: 'user', id: self, name: wrap.dataset.selfName || self }] : []);
  let items = initial();
  const draw = () => {
    list.replaceChildren(
      ...items.map((it, i) => {
        const li = document.createElement('li');
        li.className = `chip chip-${it.kind}`;
        const label = document.createElement('span');
        label.textContent = it.name;
        if (it.kind === 'user' && it.name !== it.id) {
          const detail = document.createElement('span');
          detail.className = 'chip-detail';
          detail.textContent = it.id;
          label.append(' ', detail);
        }
        if (it.kind === 'service') label.append(' ', svcBadge());
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'chip-remove';
        btn.textContent = '\u00d7';
        btn.setAttribute('aria-label', t('home.recipientRemove', { name: it.name }));
        btn.addEventListener('click', () => {
          items.splice(i, 1);
          draw();
          announce(t('home.recipientRemove', { name: it.name }));
          field.focus();
        });
        li.append(label, btn);
        return li;
      }),
    );
    // PASSPHRASE_REQUIRED=unless-recipients: the form follows the list.
    if (kind === 'recipients') wrap.dispatchEvent(new CustomEvent('recipients-change', { detail: items.length }));
  };
  /** @param {'user' | 'group' | 'service'} kind @param {string} id @param {string} name */
  const add = (kind, id, name) => {
    if (items.some((it) => it.kind === kind && it.id === id)) return true;
    if (items.length >= max) {
      showError(err, t('error.recipientsMax', { n: max }), field);
      return false;
    }
    items.push({ kind, id, name });
    draw();
    announce(name);
    return true;
  };
  // Returns an error text, or '' when the field is empty or was added.
  const flush = () => {
    if (!email) return '';
    const v = email.value.trim().toLowerCase();
    if (!v) return '';
    if (!/^[^\s@<>"',;]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(v)) return t('error.recipientInvalid', { name: v });
    if (!add('user', v, v)) return t('error.recipientsMax', { n: max });
    email.value = '';
    return '';
  };
  const addEmail = () => {
    showError(err, '');
    const e = flush();
    if (e) showError(err, e, email);
    email.focus();
  };
  $(ids.add)?.addEventListener('click', addEmail);
  const people = wrap.dataset.people === '1' && email ? initPeople(email, add, () => showError(err, ''), ids, { ...PEOPLE, url: (/** @type {string} */ q) => PEOPLE.url(q) + forKind }) : null;
  email?.addEventListener('keydown', (/** @type {KeyboardEvent} */ e) => {
    if (people?.key(e)) return;
    if (e.key === 'Enter') {
      e.preventDefault();
      addEmail();
    }
  });
  const search = /** @type {HTMLInputElement | null} */ ($(ids.groupSearch));
  // Owner groups without a group search: typed as the sign-in knows them.
  const groupAdd = $(ids.groupAdd);
  if (search && groupAdd) {
    const addGroup = () => {
      const v = search.value.trim();
      if (v && add('group', v, v)) search.value = '';
      search.focus();
    };
    groupAdd.addEventListener('click', addGroup);
    search.addEventListener('keydown', (/** @type {KeyboardEvent} */ e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        addGroup();
      }
    });
  } else if (search) {
    const groups = initPeople(search, add, () => showError(err, ''), { results: ids.groupResults, status: ids.groupStatus, opt: ids.groupOpt }, { ...GROUPS, url: (/** @type {string} */ q) => GROUPS.url(q) + forKind });
    search.addEventListener('keydown', (/** @type {KeyboardEvent} */ e) => {
      // Enter only picks a suggestion; it never sends the form.
      if (!groups.key(e) && e.key === 'Enter') e.preventDefault();
    });
  }
  const svcSearch = /** @type {HTMLInputElement | null} */ ($(ids.svcSearch));
  if (svcSearch) {
    const svcs = initPeople(svcSearch, add, () => showError(err, ''), { results: ids.svcResults, status: ids.svcStatus, opt: ids.svcOpt }, SERVICES);
    svcSearch.addEventListener('keydown', (/** @type {KeyboardEvent} */ e) => {
      if (!svcs.key(e) && e.key === 'Enter') e.preventDefault();
    });
  }
  if (items.length) draw();
  return {
    users: () => items.filter((it) => it.kind === 'user').map((it) => it.id),
    groups: () => items.filter((it) => it.kind === 'group').map((it) => it.id),
    services: () => items.filter((it) => it.kind === 'service').map((it) => it.id),
    flush,
    clear: () => {
      items = initial();
      draw();
    },
    /** Shows the given people and groups (editing). @param {string[]} users @param {string[]} groups @param {string[]} [names] of the groups @param {string[]} [userNames] of the people ("" unknown) */
    set: (users, groups, names = [], userNames = []) => {
      items = [...users.map((id, i) => ({ kind: /** @type {const} */ ('user'), id, name: userNames[i] || id })), ...groups.map((id, i) => ({ kind: /** @type {const} */ ('group'), id, name: names[i] || id }))];
      draw();
    },
  };
}

function initHome() {
  const form = $('create-form');
  const recipients = initRecipients();
  const responsible = initRecipients('responsible');
  const secret = $('secret');
  const count = $('char-count');
  expandable(secret);
  const err = $('create-error');
  // Under the lifetime: when the secret would expire if created now, in the browser's time zone.
  const ttl = $('ttl');
  const ttlAt = () => { $('ttl-at').textContent = `${t('created.expires')}: ${fmt(Date.now() + Number(ttl.value) * 1000)}`; };
  ttl.addEventListener('change', ttlAt);
  setInterval(ttlAt, 30000);
  ttlAt();
  // Passphrase required: always ('1'), or while no recipient is chosen
  // ('unless-recipients'); label and aria-required follow.
  const passLabel = $('passphrase-label');
  let passRequired = form.dataset.passRequired === '1';
  const setPassRequired = (/** @type {boolean} */ on) => {
    passRequired = on;
    if (on) $('passphrase').setAttribute('aria-required', 'true');
    else $('passphrase').removeAttribute('aria-required');
    if (passLabel?.dataset.required) passLabel.textContent = on ? passLabel.dataset.required : passLabel.dataset.optional || '';
  };
  if (form.dataset.passRequired === 'unless-recipients') {
    setPassRequired(true);
    $('recipients-wrap')?.addEventListener('recipients-change', (/** @type {any} */ ev) => setPassRequired(!ev.detail));
  } else if (passRequired) setPassRequired(true);
  const update = () => (count.textContent = String(secret.value.length));
  secret.addEventListener('input', update);
  // DEMO_MODE_ENABLE: the field starts with the test secret, and saving always stores it.
  const demo = form.dataset.demo || '';
  if (demo) {
    secret.value = demo;
    secret.setAttribute('aria-describedby', 'secret-hint demo-notice');
    secret.dispatchEvent(new Event('input', { bubbles: true }));
  }
  $('generate').addEventListener('click', () => {
    const gen = /** @type {HTMLElement} */ ($('generate'));
    secret.value = generatePassword(Number(gen.dataset.length || 20), (gen.dataset.sets || '').split(',').filter(Boolean));
    secret.dispatchEvent(new Event('input', { bubbles: true }));
    secret.focus();
  });
  form.addEventListener('submit', async (/** @type {Event} */ e) => {
    e.preventDefault();
    showError(err, '');
    const passField = $('passphrase');
    if (demo) {
      secret.value = demo;
      secret.dispatchEvent(new Event('input', { bubbles: true }));
    }
    if (!secret.value) return showError(err, t('error.empty'), secret);
    const minChars = Number(form.dataset.minChars || 1);
    const minPass = Number(form.dataset.minPass || 0);
    const pass = off('passphrase') ? '' : $('passphrase').value;
    if (secret.value.length < minChars) return showError(err, t('error.tooShort', { n: minChars }), secret);
    // Recipients first: an address typed but not yet added counts (and so
    // decides PASSPHRASE_REQUIRED=unless-recipients).
    if (recipients) {
      const e = recipients.flush();
      if (e) return showError(err, e, $('recipient-email'));
      if ($('recipients-wrap').dataset.required === '1' && !recipients.users().length && !recipients.groups().length && !recipients.services().length) {
        return showError(err, t('error.recipientsRequired'), $('recipient-email'));
      }
    }
    if (responsible) {
      const e = responsible.flush();
      if (e) return showError(err, e, $('responsible-email'));
      if ($('responsible-wrap').dataset.required === '1' && !responsible.users().length && !responsible.groups().length && !responsible.services().length) {
        return showError(err, t('error.responsibleRequired'), $('responsible-email'));
      }
    }
    if (passRequired && !pass) {
      return showError(err, t(form.dataset.passRequired === 'unless-recipients' ? 'error.passRequiredNoRecipients' : 'error.passRequired'), passField);
    }
    if (pass && pass.length < minPass) return showError(err, t('error.passTooShort', { n: minPass }), passField);
    const missing = pass ? missingClasses(pass, (form.dataset.passClasses || '').split(',').filter(Boolean)) : [];
    if (missing.length) {
      return showError(err, t('error.passWeak', { list: missing.map((c) => t(`rule.${c}`)).join(', ') }), passField);
    }
    // AUDIT_COMMENT_MODE: what the secret is for (into the audit log, not the secret).
    const commentField = $('comment');
    const comment = commentField ? commentField.value.trim() : '';
    if (commentField?.dataset.required === '1' && !comment) return showError(err, t('error.commentRequired'), commentField);
    const confirmBox = $('confirm');
    if (confirmBox && !confirmBox.checked) return showError(err, t('error.confirm'), confirmBox);
    const submit = $('create-submit');
    submit.disabled = true;
    try {
      const { key, payload } = await encryptSecret(secret.value, pass);
      const { status, data } = await api('/api/v1/secrets', {
        ...payload,
        ttl: Number($('ttl').value),
        views: off('views') ? 1 : Number($('views').value),
        ...(confirmBox ? { confirmed: true } : {}),
        ...(comment ? { comment } : {}),
        ...(recipients ? { recipients: recipients.users(), recipientGroups: recipients.groups(), ...(recipients.services().length ? { recipientServiceAccounts: recipients.services() } : {}) } : {}),
        ...(responsible ? { responsible: responsible.users(), responsibleGroups: responsible.groups(), ...(responsible.services().length ? { responsibleServiceAccounts: responsible.services() } : {}) } : {}),
      });
      if (status !== 201) {
        if (status === 401) return showError(err, t('error.loginRequired'));
        if (data.error === 'invalid_recipient') return showError(err, t('error.recipientInvalid', { name: data.recipient }), $('recipient-email'));
        if (data.error === 'recipient_domain') return showError(err, t('error.recipientDomain', { list: data.domains.join(', ') }), $('recipient-email'));
        if (data.error === 'unknown_recipient') return showError(err, t('error.recipientUnknown', { name: data.recipient }), $('recipient-email'));
        if (data.error === 'recipients_required') return showError(err, t('error.recipientsRequired'), $('recipient-email'));
        if (data.error === 'too_many_recipients') return showError(err, t('error.recipientsMax', { n: data.max }), $('recipient-email'));
        if (data.error === 'responsibles_required') return showError(err, t('error.responsibleRequired'), $('responsible-email'));
        if (data.error === 'invalid_responsible') return showError(err, t('error.recipientInvalid', { name: data.responsible }), $('responsible-email'));
        if (data.error === 'responsible_domain') return showError(err, t('error.recipientDomain', { list: data.domains.join(', ') }), $('responsible-email'));
        if (data.error === 'responsible_not_allowed') return showError(err, t('error.responsibleNotAllowed', { name: data.responsible }), $('responsible-email'));
        if (data.error === 'unknown_responsible') return showError(err, t('error.recipientUnknown', { name: data.responsible }), $('responsible-email'));
        if (data.error === 'too_many_responsibles') return showError(err, t('error.recipientsMax', { n: data.max }), $('responsible-email'));
        if (data.error === 'too_short') return showError(err, t('error.tooShort', { n: minChars }), secret);
        if (data.error === 'confirmation_required') return showError(err, t('error.confirm'), confirmBox);
        if (data.error === 'comment_required') return showError(err, t('error.commentRequired'), commentField);
        if (data.error === 'passphrase_required') {
          return showError(err, t(form.dataset.passRequired === 'unless-recipients' ? 'error.passRequiredNoRecipients' : 'error.passRequired'), passField);
        }
        return showError(err, errorText(status));
      }
      const origin = location.origin;
      $('share-link').value = `${origin}${data.secretPath}#${key}`;
      // The receipt link has no key: status and burn only. With RECEIPT_SHARE_LINK_ENABLE
      // a second one carries the key, so the sender can copy the share link again later.
      if (data.receiptPath) {
        $('receipt-link').value = `${origin}${data.receiptPath}`;
        const withKey = $('receipt-key-link');
        if (withKey && !off('receipt-key')) withKey.value = `${origin}${data.receiptPath}#${key}`;
      }
      // Templates with an own home.html may lack the wrapper.
      const receiptWrap = $('receipt-wrap') || $('receipt-link')?.closest('.copy-row');
      if (receiptWrap) receiptWrap.hidden = !data.receiptPath;
      // One view (the default) needs no counter.
      $('created-info').textContent =
        `${t('created.expires')}: ${fmt(data.expires)}` + (data.views > 1 ? ` · ${t('views.n', { n: data.views })}` : '');
      const restricted = $('created-restricted');
      if (restricted) restricted.hidden = !data.restricted;
      recipients?.clear();
      responsible?.clear();
      secret.value = '';
      secret.dispatchEvent(new Event('input', { bubbles: true }));
      if (confirmBox) confirmBox.checked = false;
      if (commentField) commentField.value = '';
      $('passphrase').value = '';
      $('create-card').hidden = true;
      $('created-card').hidden = false;
      // Focus on the link field: screen readers read its label, keyboard users can copy at once.
      $('share-link').focus();
      $('share-link').select();
      announce(t('a11y.created'));
    } catch {
      showError(err, t('error.generic'));
    } finally {
      submit.disabled = false;
    }
  });
}

function initSecret() {
  const card = $('reveal-card');
  expandable($('revealed-secret'));
  const id = card.dataset.id;
  const needsPass = card.dataset.passphrase === '1';
  // Back from the sign-in: the key was kept in sessionStorage (see remember()).
  takeKey(id);
  const key = location.hash.slice(1);
  const err = $('reveal-error');
  const submit = $('reveal-submit');
  const locked = card.dataset.locked || '';
  if (locked) {
    // Not signed in, or not a recipient: no reveal form, no view used.
    $('reveal-form').hidden = true;
    $('locked').hidden = false;
    $('locked-login').hidden = locked !== 'login';
    $('locked-switch').hidden = locked !== 'denied';
    return;
  }
  if (!/^[A-Za-z0-9_-]{43}$/.test(key)) {
    showError(err, t('reveal.nokey'));
    submit.disabled = true;
    return;
  }
  if (needsPass) $('passphrase-field').hidden = false;
  // The reveal needs a click, so link previews in chat apps do not burn it.
  $('reveal-form').addEventListener('submit', async (/** @type {Event} */ e) => {
    e.preventDefault();
    showError(err, '');
    submit.disabled = true;
    const label = submit.textContent;
    submit.textContent = t('reveal.working');
    try {
      /** @type {Uint8Array | undefined} */
      let pk;
      /** @type {Record<string, string>} */
      const body = {};
      if (needsPass) {
        // Salt and iterations come with the page; a view of an own template
        // without them falls back to GET /v1/secrets/{id}.
        let params = card.dataset.salt ? { salt: card.dataset.salt, iterations: Number(card.dataset.iterations) } : null;
        if (!params) {
          const meta = await api(`/api/v1/secrets/${id}`);
          if (meta.status !== 200) return gone(meta.status);
          params = meta.data;
        }
        pk = await unlockKey($('reveal-passphrase').value, params);
        body.verifier = await verifierFor(pk, params);
      }
      const { status, data } = await api(`/api/v1/secrets/${id}/reveal`, body);
      if (status === 401 || data.error === 'not_recipient') {
        $('reveal-form').hidden = true;
        return showError(err, status === 401 ? t('reveal.lockedLogin') : t('reveal.notRecipient'));
      }
      if (status === 403) return showError(err, t('reveal.badpass', { n: data.attemptsLeft }), $('reveal-passphrase'));
      if (status === 410) {
        $('reveal-form').hidden = true;
        return showError(err, t('reveal.burnedByAttempts'));
      }
      if (status !== 200) return gone(status);
      let text;
      try {
        text = await decryptSecret(data, key, pk);
      } catch {
        $('reveal-form').hidden = true;
        return showError(err, t('reveal.badkey'));
      }
      // Drop the key from the address bar and the history entry.
      history.replaceState(null, '', location.pathname);
      $('reveal-form').hidden = true;
      $('revealed').hidden = false;
      $('revealed-secret').value = text;
      $('revealed-secret').focus();
      $('revealed-info').textContent = data.viewsLeft > 0 ? t('reveal.doneLeft', { n: data.viewsLeft }) : t('reveal.done');
    } catch {
      showError(err, t('error.generic'));
    } finally {
      submit.disabled = false;
      submit.textContent = label;
    }
  });

  /** @param {number} status */
  function gone(status) {
    if (status === 404) {
      $('reveal-form').hidden = true;
      showError(err, `${t('gone.title')}. ${t('gone.text')}`);
    } else showError(err, errorText(status));
  }
}

/** "Name · address" of a person, or one of them. @param {string | null | undefined} name @param {string | null | undefined} user */
function person(name, user) {
  return name && user && name !== user ? `${name} · ${user}` : name || user || '';
}
/** A service account's name when it created the secret (audit actor "svc:<name>"), else ''. @param {any} c */
const svcName = (c) => (c?.type === 'service_account' ? c.name || String(c.user || '').replace(/^svc:/, '') : '');
/** The badge "Service account". */
const svcBadge = () => Object.assign(document.createElement('span'), { className: 'badge', textContent: t('svc.badge') });
/** "Name · address" of each address (names in the same order, "" unknown), groups after them as they are. @param {string[]} list @param {string[]} [names] */
const persons = (list, names = []) => list.map((u, i) => person(names[i], u));
/** A list of chips: one per person ("Name · address"), one per group (dashed), one per service account (with its badge). @param {{ users?: string[], names?: string[], groups?: string[], serviceAccounts?: string[] } | undefined} p */
function peopleList(p) {
  const list = document.createElement('ul');
  list.className = 'plain r-list';
  for (const [kind, names] of [['user', persons(p?.users || [], p?.names)], ['group', p?.groups || []], ['service', p?.serviceAccounts || []]]) {
    for (const name of names) {
      const li = document.createElement('li');
      li.className = `r-entry r-${kind === 'service' ? 'user' : kind}`;
      li.textContent = name;
      if (kind === 'service') li.append(' ', svcBadge());
      list.append(li);
    }
  }
  return list;
}

async function initReceipt() {
  const card = $('receipt-card');
  const id = card.dataset.id;
  // Back from the sign-in: the key of the share link was kept (see remember()).
  takeKey(id);
  const key = location.hash.slice(1);
  const err = $('receipt-error');
  // MY_SECRETS_DETAILS_ENABLE: the same page from "My secrets" (/secrets/<ref>) and the admins' Secrets tab (/admin/secrets/<ref>), without link and key.
  const base = location.pathname.startsWith('/secrets/') ? '/api/v1/me/secrets' : location.pathname.startsWith('/admin/secrets/') ? '/api/v1/admin/secrets' : '/api/v1/receipts';
  const load = async () => {
    const { status, data } = await api(`${base}/${id}`);
    $('r-locked').hidden = true;
    if (status !== 200) {
      $('receipt-facts').hidden = true;
      $('r-people').hidden = true;
      $('r-timeline-box').hidden = true;
      $('burn').hidden = true;
      $('r-share').hidden = true;
      // RECEIPT_ACCESS=signed-in: sign in, or not for this account.
      if (status === 401 || status === 403) {
        $('r-locked').hidden = false;
        $('r-locked-text').textContent = status === 401 ? t('receipt.loginText') : t('receipt.notAllowed');
        $('r-login').hidden = status !== 401;
        return showError(err, '');
      }
      return showError(err, status === 404 ? t('receipt.notfound') : errorText(status));
    }
    showError(err, '');
    // Who created it and who is responsible (RECEIPT_ACCESS=signed-in).
    const resp = peopleList(data.responsible);
    $('r-creator-row').hidden = !data.creator && !data.service;
    if (data.creator) $('r-creator').textContent = person(data.creator.name, data.creator.user);
    // Owner right "secrets": the service account that created it, by its name and a badge.
    if (data.service) $('r-creator').replaceChildren(data.service, ' ', svcBadge());
    // One entry per person ("Name · address") and per group, as the recipients.
    $('r-responsible-row').hidden = !resp.children.length;
    $('r-responsible').replaceChildren(resp);
    $('r-people').hidden = !data.creator && !data.service && !resp.children.length;
    $('receipt-facts').hidden = false;
    const state = $('r-state');
    state.textContent = t(`receipt.state.${data.state}`);
    state.className = `badge badge-${data.state}`;
    $('r-created').textContent = fmt(data.created);
    $('r-expires').textContent = fmt(data.expires);
    $('r-views').textContent = `${data.viewsLeft} / ${data.maxViews}`;
    // One-view secrets: the state badge says it all, no "views left" row.
    for (const el of document.querySelectorAll('.r-views-row')) /** @type {HTMLElement} */ (el).hidden = data.maxViews === 1;
    $('r-pass').textContent = data.passphrase ? t('receipt.yes') : t('receipt.no');
    for (const el of document.querySelectorAll('.r-recipients-row')) /** @type {HTMLElement} */ (el).hidden = !data.recipients;
    // The count, and for the creator one entry per person or group (a long comma line is hard to read).
    const rec = $('r-recipients');
    if (rec) {
      const count = document.createElement('span');
      count.className = 'r-count';
      count.textContent = String(data.recipients || 0);
      const list = peopleList(data.recipientNames);
      rec.replaceChildren(count, ...(list.children.length ? [list] : []));
    }
    for (const el of document.querySelectorAll('.r-comment-row')) /** @type {HTMLElement} */ (el).hidden = !data.comment;
    if ($('r-comment')) $('r-comment').textContent = data.comment || '';
    const log = $('r-log');
    log.replaceChildren(
      ...(data.views.length ? data.views : [null]).map((/** @type {string | null} */ v, /** @type {number} */ i) => {
        const li = document.createElement('li');
        const by = person(data.viewedBy?.[i], data.viewedByUser?.[i]);
        li.textContent = v ? (by ? t('receipt.viewedBy', { time: fmt(v), name: by }) : fmt(v)) : t('receipt.none');
        return li;
      }),
    );
    // The history: created, each opening (with name and address), burned, expiry.
    /** @type {[string, string, string][]} time, what, who */
    const events = [[data.created, t('receipt.event.created'), data.creator ? person(data.creator.name, data.creator.user) : '']];
    data.views.forEach((/** @type {string} */ v, /** @type {number} */ i) => events.push([v, t('receipt.event.viewed'), person(data.viewedBy?.[i], data.viewedByUser?.[i])]));
    if (data.burned) events.push([data.burned, t('receipt.event.burned'), '']);
    const timeline = $('r-timeline');
    timeline.replaceChildren(
      ...events.map(([time, what, who]) => {
        const li = document.createElement('li');
        const tm = document.createElement('time');
        tm.dateTime = time;
        tm.textContent = fmt(time);
        const w = document.createElement('span');
        w.className = 'tl-what';
        w.textContent = what;
        li.append(tm, w);
        if (who) {
          const p = document.createElement('span');
          p.className = 'tl-who';
          p.textContent = who;
          li.append(p);
        }
        return li;
      }),
    );
    $('r-timeline-box').hidden = false;
    const alive = data.state === 'new' || data.state === 'viewed';
    $('burn').hidden = !alive || off('burn') || data.mayBurn === false;
    $('burn-not-allowed').hidden = !alive || off('burn') || data.mayBurn !== false;
    $('r-share').hidden = !(alive && data.secretPath && /^[A-Za-z0-9_-]{43}$/.test(key));
    if (!$('r-share').hidden) $('r-share-link').value = `${location.origin}${data.secretPath}#${key}`;
  };
  $('burn').addEventListener('click', async () => {
    if (!(await confirmed(t('receipt.burnConfirm'), { ok: t('receipt.burn'), danger: true }))) return;
    const { status } = await api(`${base}/${id}/burn`, {});
    if (status !== 200 && status !== 409) showError(err, errorText(status));
    await load();
  });
  await load();
}

/**
 * A table cell with text (never HTML); a list goes one item per line.
 * @param {string | string[]} text @param {string} [cls]
 */
function cell(text, cls = '') {
  const td = document.createElement('td');
  if (Array.isArray(text)) td.append(...text.filter(Boolean).map((x) => Object.assign(document.createElement('div'), { textContent: x })));
  else td.textContent = text;
  if (cls) td.className = cls;
  return td;
}

/**
 * A cell with people or groups as chips, like the picker shows them.
 * @param {string[]} list @param {'user' | 'group'} kind
 */
function chipCell(list, kind) {
  const td = document.createElement('td');
  if (!list.length) return td;
  const ul = document.createElement('ul');
  ul.className = 'chips chips-static';
  ul.append(...list.map((x) => Object.assign(document.createElement('li'), { className: `chip chip-${kind}`, textContent: x })));
  td.append(ul);
  return td;
}

/**
 * Names every cell after its column (data-label), so narrow screens can show
 * each row as a card with labels (base.css). An empty value cell says "Not
 * set": every entry shows every field, so each field keeps its place in the
 * card (an empty cell would vanish and move the ones after it). The buttons
 * column (its heading only for screen readers) stays as it is.
 * @param {HTMLElement} tbody
 */
function labelCells(tbody) {
  const heads = [...(tbody.closest('table')?.querySelectorAll('thead th') || [])].map((th) => ({ label: th.textContent?.trim() || '', buttons: Boolean(th.querySelector('.sr-only')) }));
  for (const tr of tbody.querySelectorAll('tr'))
    [...tr.children].forEach((td, i) => {
      if (!heads[i]?.label) return;
      td.setAttribute('data-label', heads[i].label);
      if (!heads[i].buttons && !td.hasChildNodes()) td.append(Object.assign(document.createElement('span'), { className: 'cell-none', textContent: t('pager.notSet') }));
    });
}

/** The choices of rows per page; the first is the default. */
const PAGE_SIZES = [10, 50, 100];
/** Rows per page of every list, as chosen under a list (kept in this browser). */
const pageSize = () => {
  const n = Number(localStorage.getItem('vanishly-page-size'));
  return PAGE_SIZES.includes(n) ? n : PAGE_SIZES[0];
};

/**
 * Page controls under the table of tbody: "Showing 1 to 10 of N entries",
 * « ‹ 1 2 3 4 5 … N › », "Page [n] of N Go" and "Entries per page" (10, 50, 100);
 * hidden while the smallest page holds all, the page buttons while this one does.
 * go(offset) shows that page and calls the returned function with (offset, total).
 * @param {HTMLElement} tbody @param {(offset: number) => void} go
 */
function pager(tbody, go) {
  const wrap = /** @type {HTMLElement} */ (tbody.closest('.table-wrap') || tbody.closest('table'));
  const nav = document.createElement('nav');
  nav.className = 'pager';
  nav.setAttribute('aria-label', t('pager.label'));
  wrap.after(nav);
  const num = (/** @type {number} */ n) => n.toLocaleString(document.documentElement.lang || undefined);
  let focusKey = '';
  /** @param {number} offset @param {number} total */
  return (offset, total) => {
    const size = pageSize();
    const pages = Math.max(1, Math.ceil(total / size));
    const page = Math.min(Math.floor(offset / size) + 1, pages);
    nav.hidden = total <= PAGE_SIZES[0];
    if (nav.hidden) return void nav.replaceChildren();
    /** @param {string} key @param {string} text @param {number} to @param {string} label */
    const btn = (key, text, to, label) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'btn btn-small';
      b.textContent = text;
      b.dataset.key = key;
      b.setAttribute('aria-label', label);
      if (to === page) {
        if (/^\d+$/.test(key)) b.setAttribute('aria-current', 'page');
        else b.disabled = true;
      }
      b.addEventListener('click', () => {
        focusKey = key;
        go((to - 1) * size);
      });
      return b;
    };
    const list = document.createElement('div');
    list.className = 'pager-pages';
    list.append(btn('first', '«', 1, t('pager.first')), btn('prev', '‹', Math.max(1, page - 1), t('pager.prev')));
    const from = Math.max(1, Math.min(page - 2, pages - 4));
    const to = Math.min(pages, from + 4);
    const gap = () => Object.assign(document.createElement('span'), { className: 'pager-gap', textContent: '…' });
    if (from > 1) list.append(btn('1', num(1), 1, t('pager.page', { n: num(1) })), ...(from > 2 ? [gap()] : []));
    for (let n = from; n <= to; n++) list.append(btn(String(n), num(n), n, t('pager.page', { n: num(n) })));
    if (to < pages) list.append(...(to < pages - 1 ? [gap()] : []), btn(String(pages), num(pages), pages, t('pager.page', { n: num(pages) })));
    list.append(btn('next', '›', Math.min(pages, page + 1), t('pager.next')), btn('last', '»', pages, t('pager.last')));
    const form = document.createElement('form');
    form.className = 'pager-jump';
    const id = `${tbody.id}-page`;
    const input = Object.assign(document.createElement('input'), { type: 'text', id, value: String(page), inputMode: 'numeric', size: 6, autocomplete: 'off' });
    form.append(Object.assign(document.createElement('label'), { htmlFor: id, textContent: t('pager.pageInput') }), input, ` ${t('pager.of', { n: num(pages) })} `, Object.assign(document.createElement('button'), { type: 'submit', className: 'btn btn-small', textContent: t('pager.go') }));
    form.addEventListener('submit', (/** @type {Event} */ e) => {
      e.preventDefault();
      const n = Math.min(Math.max(Number.parseInt(input.value, 10) || 1, 1), pages);
      focusKey = 'input';
      go((n - 1) * size);
    });
    const status = Object.assign(document.createElement('p'), { className: 'hint pager-status', textContent: t('pager.showing', { from: num(offset + 1), to: num(Math.min(offset + size, total)), total: num(total) }) });
    status.setAttribute('role', 'status');
    // Entries per page: the same choice for every list; the first entry shown stays on the page.
    const sizeWrap = document.createElement('div');
    sizeWrap.className = 'pager-size';
    const select = Object.assign(document.createElement('select'), { id: `${tbody.id}-size` });
    select.append(...PAGE_SIZES.map((n) => Object.assign(document.createElement('option'), { value: String(n), textContent: String(n), selected: n === size })));
    select.addEventListener('change', () => {
      localStorage.setItem('vanishly-page-size', select.value);
      focusKey = 'size';
      go(Math.floor(offset / Number(select.value)) * Number(select.value));
    });
    sizeWrap.append(Object.assign(document.createElement('label'), { htmlFor: select.id, textContent: t('pager.size') }), select);
    nav.replaceChildren(status, ...(pages > 1 ? [list, form] : []), sizeWrap);
    // The used control was redrawn: focus its new copy (the current page where it is now disabled).
    if (focusKey) {
      const el = /** @type {HTMLButtonElement | HTMLInputElement | HTMLSelectElement | null} */ (focusKey === 'size' ? select : focusKey === 'input' ? input : list.querySelector(`[data-key="${focusKey}"]`));
      /** @type {HTMLElement | null} */ (el && !el.disabled ? el : list.querySelector('[aria-current]'))?.focus();
      focusKey = '';
    }
  };
}

/** @type {WeakMap<HTMLElement, (rows: HTMLElement[], first?: boolean) => void>} */
const pagedLists = new WeakMap();
/**
 * Shows rows in tbody one page at a time (the lists the browser gets whole);
 * a reload keeps the page it was on, a new filter (first) starts at the first.
 * @param {HTMLElement} tbody @param {HTMLElement[]} rows @param {boolean} [first]
 */
function showRows(tbody, rows, first) {
  let put = pagedLists.get(tbody);
  if (!put) {
    let all = /** @type {HTMLElement[]} */ ([]);
    let offset = 0;
    const show = (/** @type {number} */ off) => {
      const size = pageSize();
      offset = Math.max(0, Math.min(off, Math.floor(Math.max(all.length - 1, 0) / size) * size));
      tbody.replaceChildren(...all.slice(offset, offset + size));
      labelCells(tbody);
      draw(offset, all.length);
    };
    const draw = pager(tbody, show);
    put = (r, first) => {
      all = r;
      show(first ? 0 : offset);
    };
    pagedLists.set(tbody, put);
  }
  put(rows, first);
}

/**
 * The filter of a list the browser gets whole (admin API tokens, service
 * accounts, token permissions, users): fits(texts, fields) says whether an
 * entry stays. The field "q" searches the texts; every select compares with
 * fields[its name] (one value or a list), "used" with usedFits. onChange runs
 * on "Show". Without the form every entry stays.
 * @param {HTMLFormElement | null} form @param {() => void} onChange
 */
function listFilter(form, onChange) {
  form?.addEventListener('submit', (/** @type {Event} */ e) => {
    e.preventDefault();
    onChange();
  });
  /** @param {(string | null | undefined)[]} texts @param {Record<string, string | string[] | null | undefined>} [fields] */
  return (texts, fields = {}) => {
    if (!form) return true;
    const q = /** @type {HTMLInputElement} */ (form.elements.namedItem('q')).value.trim().toLowerCase();
    if (q && !texts.some((x) => x?.toLowerCase().includes(q))) return false;
    return [...form.querySelectorAll('select')].every(({ name, value }) => {
      const have = fields[name];
      if (!value) return true;
      if (name === 'used') return usedFits(/** @type {string | null} */ (have ?? null), value);
      return Array.isArray(have) ? have.includes(value) : have === value;
    });
  };
}

/**
 * Whether a last use fits the "Last used" choice: '' any, '1'/'7'/'30' within
 * that many days, 'older' used but not in the last 30 days, 'never' never used.
 * @param {string | null} lastUsed @param {string} used @param {number} [now]
 */
function usedFits(lastUsed, used, now = Date.now()) {
  if (!used) return true;
  if (used === 'never' || !lastUsed) return used === 'never' && !lastUsed;
  const age = now - Date.parse(lastUsed);
  return used === 'older' ? age > 30 * 864e5 : age <= Number(used) * 864e5;
}

/**
 * A row of the token tables, with a "Revoke" button while it is active.
 * @param {any} tok @param {boolean} admin @param {() => void} reload @param {string} [revokeUrl] '' for none
 */
function tokenRow(tok, admin, reload, revokeUrl = `/api/v1/${admin ? 'admin/' : ''}tokens/${tok.id}/revoke`) {
  const tr = document.createElement('tr');
  if (admin) {
    // A service account's token: its name and a badge, not the internal "svc:" owner.
    const td = cell(tok.service || (tok.ownerName && tok.ownerName !== tok.owner ? [tok.ownerName, tok.owner] : tok.owner));
    if (tok.service) td.append(' ', Object.assign(document.createElement('span'), { className: 'badge', textContent: t('svc.badge') }));
    tr.append(td);
  }
  tr.append(cell(tok.name), cell(`${tok.prefix}…`, 'mono'), cell(tok.expires ? fmt(tok.expires) : t('tokens.never')), cell(tok.lastUsed ? fmt(tok.lastUsed) : t('tokens.unused')), cell(tok.ips.length ? tok.ips : t('tokens.anyIp'), 'mono'));
  // What it may do; a scope the owner's policy took away since is marked.
  tr.append(
    cell(
      tok.scopes
        .map((/** @type {string} */ s) => (tok.allowedNow && !tok.allowedNow.includes(s) ? t('tokens.scopeBlocked', { scope: t(`tokens.scope.${s}`) }) : t(`tokens.scope.${s}`))),
    ),
  );
  const st = document.createElement('td');
  const badge = document.createElement('span');
  badge.className = `badge badge-${tok.state === 'active' ? 'new' : 'burned'}`;
  badge.textContent = t(`tokens.state.${tok.state}`);
  st.append(badge);
  const act = document.createElement('td');
  // revokeUrl '': no "Revoke" (owners without that right).
  if (tok.state === 'active' && revokeUrl) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn btn-small btn-danger';
    b.textContent = t('tokens.revoke');
    b.setAttribute('aria-label', `${t('tokens.revoke')}: ${tok.name}`);
    b.addEventListener('click', async () => {
      if (!(await confirmed(t('tokens.revokeConfirm', { name: tok.name }), { ok: t('tokens.revoke'), danger: true }))) return;
      b.disabled = true;
      await api(revokeUrl, {});
      reload();
    });
    act.append(b);
  }
  tr.append(st, act);
  return tr;
}

function initTokens() {
  const card = $('tokens-card');
  const form = $('token-form');
  const err = $('token-error');
  // "Create token" opens the form in a window; Cancel, × and Esc close it, it opens empty.
  const dlg = $('token-dialog');
  $('token-open').addEventListener('click', () => {
    dlg.showModal();
    $('token-name').focus();
  });
  $('token-cancel').addEventListener('click', () => dlg.close());
  dlg.addEventListener('close', () => {
    form.reset();
    showError(err, '');
  });
  forgetOnLeave('token-new', ['token-value', 'token-example']);
  if (card.dataset.allowed !== '1') {
    $('tokens-not-allowed').hidden = false;
    $('token-open').hidden = true;
  }
  const load = async () => {
    const { status, data } = await api('/api/v1/tokens');
    if (status !== 200) return showError($('token-list-error'), errorText(status));
    showRows($('token-rows'), data.tokens.map((/** @type {any} */ tok) => tokenRow(tok, false, load)));
    $('token-none').hidden = data.tokens.length > 0;
    $('token-table').hidden = !data.tokens.length;
    // API_TOKEN_MAX_PER_USER: "2 of 3 active tokens"; at the limit no form, a notice instead.
    const max = Number(card.dataset.max || 0);
    const active = Number(data.active || 0);
    $('token-count').textContent = max ? t('tokens.count', { n: active, max }) : t('tokens.countUnlimited', { n: active });
    const full = Boolean(max) && active >= max && card.dataset.allowed === '1';
    $('token-limit').hidden = !full;
    $('token-limit').textContent = full ? t('tokens.limitReached', { max }) : '';
    if (card.dataset.allowed === '1') $('token-open').hidden = full;
  };
  form.addEventListener('submit', async (/** @type {Event} */ e) => {
    e.preventDefault();
    showError(err, '');
    const name = $('token-name').value.trim();
    if (!name) return showError(err, t('tokens.errorName'), $('token-name'));
    const ips = $('token-ips').value.split(/[\s,;]+/).filter(Boolean);
    if (card.dataset.ipsRequired === '1' && !ips.length) return showError(err, t('tokens.errorIps'), $('token-ips'));
    // "Only create", "only read (pull)", "both", plus the status box.
    const access = /** @type {HTMLInputElement | null} */ (form.querySelector('input[name="access"]:checked'))?.value || '';
    const scopes = [...(access === 'both' ? ['create', 'read'] : access && access !== 'none' ? [access] : []), ...[...form.querySelectorAll('input[name="scopes"]:checked')].map((el) => /** @type {HTMLInputElement} */ (el).value)];
    if (!scopes.length) return showError(err, t('tokens.errorScopes'), form.querySelector('input[name="access"], input[name="scopes"]'));
    $('token-submit').disabled = true;
    try {
      const { status, data } = await api('/api/v1/tokens', { name, expires: $('token-expires').value, ips, scopes });
      if (data.error === 'too_many_tokens') {
        showError(err, t('tokens.limitReached', { max: data.max }));
        return void (await load());
      }
      if (status !== 201) return showError(err, status === 400 || status === 403 ? t('tokens.error', { message: data.message || '' }) : errorText(status));
      $('token-value').value = data.token;
      const origin = card.dataset.origin || location.origin;
      $('token-example').value =
        `curl -X POST ${origin}/api/v1/share \\\n` +
        `  -H "Authorization: Bearer ${data.token}" \\\n` +
        `  -H "Content-Type: application/json" \\\n` +
        `  -H "X-Run-Id: <your run id>" -H "X-Audit-Comment: reset a user pw" \\\n` +
        `  -d '{"secret":"...","ttl":3600}'`;
      $('token-new').hidden = false;
      dlg.close();
      $('token-value').focus();
      $('token-value').select();
      announce(t('tokens.created'));
      await load();
    } finally {
      $('token-submit').disabled = false;
    }
  });
  load();
}

function initAdmin() {
  const card = $('admin-card');
  // One tab at a time (each tab has its own path, /admin/<tab>).
  const tab = card.dataset.tab;
  if (tab) $(`tab-${tab}`).hidden = false;
  if (tab === 'secrets') return initSecrets('/api/v1/admin/secrets');
  if (tab === 'services') return initServices();
  if (tab === 'users') return initUsers();
  if (tab === 'policies') return initPolicies();
  if (tab === 'audit') {
    $('audit-verify').hidden = card.dataset.verify !== '1';
    const form = $('audit-filter');
    const query = () => {
      const p = new URLSearchParams();
      for (const el of form.querySelectorAll('input, select')) {
        const v = /** @type {HTMLInputElement} */ (el).value.trim();
        if (!v) continue;
        // datetime-local is local time: send it as ISO with the zone.
        p.set(el.name, el.type === 'datetime-local' ? new Date(v).toISOString() : v);
      }
      return p;
    };
    // One page at a time from the server (offset, limit); the filter starts at the first.
    const load = async (offset = 0) => {
      showError($('audit-error'), '');
      const p = query();
      p.set('offset', String(offset));
      p.set('limit', String(pageSize()));
      const { status, data } = await api(`/api/v1/admin/audit?${p}`);
      if (status !== 200) return showError($('audit-error'), data.message || errorText(status));
      $('audit-count').textContent = data.total ? t('admin.count', { n: data.total, source: data.source }) : t('admin.none');
      $('audit-rows').replaceChildren(
        ...data.events.map((/** @type {any} */ e) => {
          const tr = document.createElement('tr');
          tr.className = `outcome-${e.outcome}`;
          const who = e.actor.token ? `${e.actor.user} (${e.actor.token})` : e.actor.user || e.actor.name || e.actor.type;
          const what = document.createElement('td');
          const code = document.createElement('code');
          code.textContent = e.type;
          what.append(code);
          if (e.outcome !== 'success') {
            const b = document.createElement('span');
            b.className = 'badge badge-burned';
            b.textContent = e.reason ? `${e.outcome}: ${e.reason}` : e.outcome;
            what.append(' ', b);
          }
          tr.append(cell(fmt(e.ts)), what, cell(e.actor.onBehalfOf ? [who, `→ ${e.actor.onBehalfOf}`] : who), cell(persons(e.recipients, e.recipientNames)), cell(e.comment, 'wide'), cell(e.runId, 'mono wide'), cell([e.ip, e.route, e.userAgent], 'mono wide'));
          return tr;
        }),
      );
      labelCells($('audit-rows'));
      pages(data.offset, data.total);
    };
    const pages = pager($('audit-rows'), load);
    form.addEventListener('submit', (/** @type {Event} */ e) => {
      e.preventDefault();
      load();
    });
    /** @param {string} format */
    const download = (format) => {
      const p = query();
      p.set('format', format);
      p.set('limit', '5000');
      location.href = `/api/v1/admin/audit?${p}`;
    };
    $('export-csv').addEventListener('click', () => download('csv'));
    $('export-jsonl').addEventListener('click', () => download('jsonl'));
    $('audit-verify').addEventListener('click', async () => {
      const { status, data } = await api('/api/v1/admin/audit/verify');
      const out = $('verify-result');
      out.hidden = false;
      if (status !== 200) {
        out.className = 'notice notice-error';
        out.textContent = errorText(status);
        return;
      }
      out.className = `notice ${data.ok ? 'notice-ok' : 'notice-error'}`;
      out.textContent = data.ok ? t('admin.verifyOk', { n: data.entries }) : t('admin.verifyBad', { n: data.errors.length, line: data.errors[0].line, problem: data.errors[0].problem });
    });
    load();
  }
  if (tab === 'tokens') {
    /** @type {any[]} */ let all = [];
    const show = (first = false) => {
      const rows = all.filter((tok) => fits([tok.owner, tok.ownerName, tok.service, tok.name, tok.prefix, ...tok.ips], { used: tok.lastUsed, state: tok.state, scope: tok.scopes, kind: tok.kind }));
      showRows($('admin-token-rows'), rows.map((tok) => tokenRow(tok, true, loadTokens)), first);
      $('admin-tokens-none').hidden = rows.length > 0;
    };
    const fits = listFilter(/** @type {HTMLFormElement | null} */ ($('admin-tokens-filter')), () => show(true));
    const loadTokens = async () => {
      const { status, data } = await api('/api/v1/admin/tokens');
      if (status !== 200) return showError($('admin-tokens-error'), errorText(status));
      all = data.tokens;
      show();
    };
    loadTokens();
  }
}

/**
 * The short ref of a secret; a link to its status page when there is one (MY_SECRETS_DETAILS_ENABLE).
 * From the admins' Secrets tab the page opens in a new tab, so the filtered list stays.
 * @param {any} s @param {string} href @param {boolean} [newTab]
 */
function refCell(s, href, newTab) {
  const td = cell(href ? '' : s.ref.slice(0, 10), 'mono');
  if (href) {
    const a = document.createElement('a');
    a.href = href;
    a.textContent = s.ref.slice(0, 10);
    a.setAttribute('aria-label', t(newTab ? 'secrets.detailsNewTab' : 'secrets.details', { ref: s.ref.slice(0, 10) }));
    if (newTab) {
      a.target = '_blank';
      a.rel = 'noopener';
    }
    td.append(a);
  }
  return td;
}

/**
 * The secrets as the audit log knows them (metadata only): all of them for
 * admins, the user's own and those for their groups on "My secrets".
 * @param {string} url
 */
function initSecrets(url) {
  const form = $('secrets-filter');
  // The burn column only on /admin ("My secrets" has none).
  const admin = $('admin-card');
  const canBurn = admin?.dataset.burn === '1';
  /** @param {any} s */
  const who = (s) => (s.creator.token ? `${svcName(s.creator) || s.creator.user} (${s.creator.token})` : person(s.creator.name, s.creator.user) || t(`secrets.anonymous`));
  let shown = 0;
  // One page at a time from the server; the filter starts at the first, a burn reloads this one.
  const load = async (offset = 0) => {
    const p = new URLSearchParams();
    for (const el of form.querySelectorAll('input, select')) {
      const v = /** @type {HTMLInputElement} */ (el).value.trim();
      if (v) p.set(el.name, el.type === 'datetime-local' ? new Date(v).toISOString() : v);
    }
    p.set('offset', String(offset));
    p.set('limit', String(pageSize()));
    const { status, data } = await api(`${url}?${p}`);
    if (status !== 200) return showError($('secrets-error'), data.message || errorText(status));
    showError($('secrets-error'), '');
    shown = data.offset;
    $('secrets-count').textContent = data.total ? t('secrets.count', { n: data.total }) : t('admin.none');
    $('secrets-rows').replaceChildren(
      ...data.secrets.map((/** @type {any} */ s) => {
        const tr = document.createElement('tr');
        const st = document.createElement('td');
        const b = document.createElement('span');
        b.className = `badge badge-${s.status === 'open' || s.status === 'partly_opened' ? 'new' : 'burned'}`;
        b.textContent = t(`secrets.status.${s.status}`);
        st.append(b);
        // Every opening on its own line; where from (admins only) small below it.
        const opened = cell(s.views.length ? '' : s.denied ? t('secrets.denied', { n: s.denied }) : '', 'wide');
        for (const v of s.views) {
          const line = document.createElement('div');
          // The mail address too, where it differs from the sign-in address (Entra).
          const by = [person(v.name, v.by), v.email].filter(Boolean).join(' · ');
          line.textContent = `${fmt(v.at)} · ${v.token ? `${v.by} (${v.token})` : by || t('secrets.anonymous')} · ${t(`secrets.via.${v.via}`)}`;
          const from = [v.ip, v.userAgent].filter(Boolean).join(' · ');
          if (from) line.append(Object.assign(document.createElement('small'), { className: 'cell-note', textContent: from }));
          opened.append(line);
        }
        const created = s.encrypted ? `${t(`secrets.via.${s.creator.token ? 'token' : s.encrypted === 'server' ? 'api' : 'browser'}`)}` : '';
        const act = document.createElement('td');
        if (canBurn && (s.status === 'open' || s.status === 'partly_opened')) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'btn btn-small btn-danger';
          btn.textContent = t('secrets.burn');
          btn.setAttribute('aria-label', `${t('secrets.burn')}: ${s.ref.slice(0, 10)}`);
          btn.addEventListener('click', async () => {
            if (!(await confirmed(t('secrets.burnConfirm', { ref: s.ref.slice(0, 10) }), { ok: t('secrets.burn'), danger: true }))) return;
            btn.disabled = true;
            const r = await api(`/api/v1/admin/secrets/${encodeURIComponent(s.ref)}/burn`, {});
            if (r.status !== 200) {
              btn.disabled = false;
              return showError($('secrets-error'), r.data.message || errorText(r.status));
            }
            load(shown);
          });
          act.append(btn);
        }
        const by = cell(who(s));
        if (svcName(s.creator)) by.append(' ', svcBadge());
        if (created) by.append(` · ${created}`);
        tr.append(cell(fmt(s.created)), by, cell(s.recipients.length ? persons(s.recipients, s.recipientNames) : t('secrets.anyone')), cell(s.comment, 'wide'), cell(s.expires ? fmt(s.expires) : ''), st, opened, refCell(s, data.details && s.receiptRef ? `${admin ? '/admin' : ''}/secrets/${encodeURIComponent(s.ref)}` : '', admin), ...(admin ? [act] : []));
        return tr;
      }),
    );
    labelCells($('secrets-rows'));
    pages(data.offset, data.total);
  };
  const pages = pager($('secrets-rows'), load);
  form.addEventListener('submit', (/** @type {Event} */ e) => {
    e.preventDefault();
    load();
  });
  load();
}

/**
 * Admins: service accounts (API only) and their tokens. owner: "My service
 * accounts", the ones this person owns (no create, delete, enable, owners, limit).
 */
function initServices(owner = false) {
  const base = owner ? '/api/v1/service-accounts' : '/api/v1/admin/service-accounts';
  const err = $('svc-error');
  const ok = $('svc-ok');
  forgetOnLeave('svc-token-new', ['svc-token-value']);
  /** @type {string} */ let editing = '';
  /** @type {string} */ let current = '';
  /** @param {string} text */
  const done = (text) => {
    showError(err, '');
    ok.hidden = !text;
    ok.textContent = text;
  };
  const dlg = $('svc-dialog');
  const tokDlg = $('svc-token-dialog');
  /** @param {string} url @param {any} body */
  const post = async (url, body) => {
    const r = await api(url, body);
    if (r.status >= 300) {
      ok.hidden = true;
      // While a form's window is open, the message shows in it.
      const text = r.data.error === 'invalid_expiry' && r.data.maxExpiry ? t('tokens.errorExpiry', { max: r.data.maxExpiry }) : r.data.message || errorText(r.status);
      showError(dlg.open ? $('svc-form-error') : tokDlg.open ? $('svc-token-error') : err, text);
    }
    return r;
  };
  // Save, Cancel and Esc close the form's window; it opens empty for the next new one.
  dlg.addEventListener('close', () => {
    editing = '';
    $('svc-form').reset();
    owners?.clear();
    $('svc-name').disabled = false;
    $('svc-form-title').textContent = t('svc.new');
    showError($('svc-form-error'), '');
  });
  for (const b of document.querySelectorAll('.svc-add'))
    b.addEventListener('click', () => {
      dlg.showModal();
      $('svc-name').focus();
    });
  // The owners' people and group picker (admins only, API_SERVICE_ACCOUNT_OWNERS_ENABLE).
  const owners = owner ? null : initRecipients('owners');
  /** @param {any} s */
  const edit = (s) => {
    editing = s.name;
    $('svc-name').value = s.name;
    $('svc-name').disabled = true;
    $('svc-description').value = s.note;
    $('svc-ips').value = s.ips.join('\n');
    if (!owner) {
      owners?.set(s.owners, s.ownerGroups, s.ownerGroupNames, s.ownerNames);
      for (const x of RIGHTS) $(`svc-right-${x}`).checked = s.ownerRights.includes(x);
      $('svc-max').value = s.max === null ? '' : String(s.max);
      $('svc-enabled').checked = s.enabled;
    }
    $('svc-form-title').textContent = t('svc.edit', { name: s.name });
    dlg.showModal();
    $('svc-description').focus();
  };
  /** @param {string} name */
  const detail = async (name) => {
    // Another account's tokens start on their first page; a reload after revoke or rotate keeps it.
    const fresh = current !== name;
    current = name;
    $('svc-detail-title').textContent = t('svc.tokensOf', { name });
    $('svc-token-new').hidden = true;
    const { status, data } = await api(`${base}/${encodeURIComponent(name)}/tokens`);
    if (status !== 200) return showError(err, errorText(status));
    const svc = list.find((/** @type {any} */ x) => x.name === name);
    // Owners: only what they may do with this service account.
    const may = (/** @type {string} */ right) => !owner || Boolean(svc?.rights.includes(right));
    showRows($('svc-token-rows'), [
      ...data.tokens.map((/** @type {any} */ tok) => {
        // A service account's token: revoked through the admin API (the personal one finds only your own).
        const revokeUrl = owner ? `${base}/${encodeURIComponent(name)}/tokens/${tok.id}/revoke` : `/api/v1/admin/tokens/${tok.id}/revoke`;
        const tr = tokenRow(tok, false, () => detail(name), may('revoke') ? revokeUrl : '');
        if (tok.state === 'active' && may('rotate')) {
          const rot = document.createElement('button');
          rot.type = 'button';
          rot.className = 'btn btn-small';
          rot.textContent = t('svc.rotate');
          rot.setAttribute('aria-label', `${t('svc.rotate')}: ${tok.name}`);
          rot.addEventListener('click', async () => {
            // How long the old token keeps working: now, or a few common spans (the server allows up to 7 days).
            const spans = /** @type {const} */ ([[300, 'm', 5], [3600, 'h', 1], [86400, 'd', 1], [604800, 'd', 7]]);
            const grace = await ask(t('svc.rotateGrace', { name: tok.name }), {
              ok: t('svc.rotate'),
              choices: [['0', t('svc.graceNow')], ...spans.map(([s, u, n]) => [String(s), t(`unit.${u}.${n === 1 ? '1' : 'n'}`, { n })])],
            });
            if (grace === null) return;
            const r = await post(`${base}/${encodeURIComponent(name)}/tokens/${tok.id}/rotate`, { graceSeconds: Number(grace) || 0 });
            if (r.status === 201) {
              await detail(name);
              showNew(r.data.token);
            }
          });
          /** @type {HTMLElement} */ (tr.lastElementChild).prepend(rot, ' ');
        }
        return tr;
      }),
    ], fresh);
    $('svc-token-ips').value = svc ? svc.ips.join('\n') : '';
    $('svc-token-open').hidden = !svc?.enabled || !may('issue');
  };
  /**
   * One account's tokens instead of the list (?account=<name>), with "Back";
   * '' shows the list again, its page and filter as they were.
   * @param {string} name
   */
  const show = async (name) => {
    const was = current;
    $('svc-list').hidden = Boolean(name);
    $('svc-detail').hidden = !name;
    $('svc-token-new').hidden = true;
    $('svc-token-value').value = '';
    if (name) {
      window.scrollTo(0, 0);
      $('svc-detail-title').focus();
      return detail(name);
    }
    current = '';
    await load();
    /** @type {HTMLElement | null} */ (document.querySelector(`[data-svc-tokens="${CSS.escape(was)}"]`))?.focus();
  };
  $('svc-back').addEventListener('click', (/** @type {MouseEvent} */ e) => {
    e.preventDefault();
    // Came here by a click in the list: the browser's own back; opened by its address: to the list.
    if (history.state?.svc) history.back();
    else {
      history.pushState(null, '', location.pathname);
      show('');
    }
  });
  addEventListener('popstate', () => show(new URLSearchParams(location.search).get('account') || ''));
  /** @param {string} token */
  const showNew = (token) => {
    $('svc-token-new').hidden = false;
    $('svc-token-value').value = token;
    $('svc-token-value').focus();
    $('svc-token-value').select();
    announce(t('tokens.created'));
  };
  /** @type {any[]} */ let list = [];
  // The lifetimes to offer; a token with "admin" or "services" only up to API_ADMIN_TOKEN_MAX_EXPIRY, and with networks (API_ADMIN_TOKEN_REQUIRE_IP).
  const expiry = { all: /** @type {string[]} */ ([]), def: '', admin: { max: '', options: /** @type {string[]} */ ([]) }, ips: false };
  const privileged = () => ['admin', 'services'].some((s) => /** @type {HTMLInputElement | null} */ ($(`svc-scope-${s}`))?.checked);
  // "90d" as "90 days", as on the own tokens page (src/app.js expirySelect).
  /** @param {string} o */
  const expiryLabel = (o) => {
    const [, n, u] = /^(\d+)(\D+)$/.exec(o) || [];
    return o === 'never' ? t('tokens.never') : u ? t(`tokens.unit.${u === 'mo' ? 'm' : u}.${n === '1' ? 1 : 'n'}`, { n }) : o;
  };
  const fitToken = () => {
    const p = privileged();
    const opts = p ? expiry.admin.options : expiry.all;
    const sel = /** @type {HTMLSelectElement} */ ($('svc-token-expires'));
    const keep = opts.includes(sel.value) ? sel.value : p ? opts[opts.length - 1] : expiry.def;
    sel.replaceChildren(...opts.map((o) => Object.assign(document.createElement('option'), { value: o, textContent: expiryLabel(o), selected: o === keep })));
    const hint = $('svc-token-expires-hint');
    if (hint) {
      hint.hidden = !p;
      hint.textContent = p ? t('svc.adminExpiryHint', { max: expiryLabel(expiry.admin.max) }) : '';
    }
    const label = $('svc-token-ips-label');
    if (label) label.textContent = t(p && expiry.ips ? 'tokens.ipsRequired' : 'tokens.ips');
  };
  // "admin" holds everything "services" may do: one or the other.
  for (const [a, b] of [['admin', 'services'], ['services', 'admin']])
    $(`svc-scope-${a}`)?.addEventListener('change', () => {
      if ($(`svc-scope-${a}`).checked) $(`svc-scope-${b}`).checked = false;
      fitToken();
    });
  let ownersOn = false;
  /** @type {string[]} */ let ownerTypes = [];
  const RIGHTS = ['issue', 'rotate', 'revoke', 'edit', 'secrets'];
  // Admins only (no form on "My service accounts"): search, last use of its tokens and state.
  const fits = listFilter(/** @type {HTMLFormElement | null} */ ($('svc-filter')), () => load(true));
  const load = async (first = false) => {
    const { status, data } = await api(base);
    if (status !== 200) return showError(err, errorText(status));
    list = data.services;
    if (!owner) {
      $('svc-scope-admin-wrap').hidden = !data.adminScope;
      $('svc-scope-services-wrap').hidden = !data.adminScope;
      expiry.admin = data.adminExpiry;
      expiry.ips = data.adminRequireIp;
      ownersOn = data.owners.enabled;
      // An empty field means the server default: show it.
      $('svc-max').placeholder = t('policy.maxPlaceholder', { n: data.maxPerUser || t('policy.unlimited') });
      $('svc-owners-wrap').hidden = !ownersOn;
      // API_SERVICE_ACCOUNT_OWNER_TYPES: users, groups or both.
      ownerTypes = data.owners.types;
      // Only the rights API_SERVICE_ACCOUNT_OWNER_RIGHTS allows can be given.
      for (const x of RIGHTS) /** @type {HTMLElement} */ ($(`svc-right-${x}`).parentElement).hidden = !data.owners.rights.includes(x);
      // API_SERVICE_ACCOUNT_OWNER_DEFAULT_RIGHTS: ticked for a new one, also after the form is reset.
      for (const x of RIGHTS) /** @type {HTMLInputElement} */ ($(`svc-right-${x}`)).defaultChecked = data.owners.defaultRights.includes(x);
    }
    expiry.all = data.expiry;
    expiry.def = data.defaultExpiry;
    fitToken();
    const shown = list.filter((s) => fits([s.name, s.note, ...s.owners, ...s.ownerNames, ...s.ownerGroups, ...s.ownerGroupNames, s.by, s.byName, ...s.ips], { used: s.lastUsed ?? null, state: s.enabled ? 'on' : 'off' }));
    showRows($('svc-rows'), [
      ...shown.map((/** @type {any} */ s) => {
        const tr = document.createElement('tr');
        const st = document.createElement('td');
        const b = document.createElement('span');
        b.className = `badge badge-${s.enabled ? 'new' : 'burned'}`;
        b.textContent = t(s.enabled ? 'svc.on' : 'svc.off');
        st.append(b);
        const act = document.createElement('td');
        /** @param {string} label @param {string} cls @param {() => void} fn */
        const btn = (label, cls, fn) => {
          const x = document.createElement('button');
          x.type = 'button';
          x.className = `btn btn-small ${cls}`;
          x.textContent = label;
          x.setAttribute('aria-label', `${label}: ${s.name}`);
          x.addEventListener('click', fn);
          act.append(x, ' ');
        };
        // The tokens on a page of their own (?account=<name>): a link, also for a new tab.
        const tok = document.createElement('a');
        tok.className = 'btn btn-small';
        tok.href = `?account=${encodeURIComponent(s.name)}`;
        tok.textContent = t('svc.tokens');
        tok.setAttribute('aria-label', `${t('svc.tokens')}: ${s.name}`);
        tok.dataset.svcTokens = s.name;
        tok.addEventListener('click', (/** @type {MouseEvent} */ e) => {
          if (e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
          e.preventDefault();
          history.pushState({ svc: s.name }, '', tok.href);
          show(s.name);
        });
        act.append(tok, ' ');
        if (!owner || s.rights.includes('edit')) btn(t('policy.edit'), '', () => edit(s));
        if (!owner) btn(t(s.enabled ? 'svc.disable' : 'svc.enable'), '', async () => {
          if (s.enabled && !(await confirmed(t('svc.disableConfirm', { name: s.name }), { ok: t('svc.disable'), danger: true }))) return;
          const r = await post(`${base}/${encodeURIComponent(s.name)}`, { enabled: !s.enabled });
          if (r.status === 200) done(t(s.enabled ? 'svc.disabled' : 'svc.enabledDone', { name: s.name, n: r.data.revoked.length }));
          await load();
        });
        if (!owner) btn(t('policy.delete'), 'btn-danger', async () => {
          if (!(await confirmed(t('svc.deleteConfirm', { name: s.name }), { ok: t('policy.delete'), danger: true }))) return;
          const r = await post(`${base}/${encodeURIComponent(s.name)}/delete`, {});
          if (r.status === 200) done(t('svc.deleted', { name: s.name, n: r.data.revoked.length }));
          if (current === s.name) $('svc-detail').hidden = true;
          await load();
        });
        // The creator: "Name · address" of a person, or a service account (admin API token, "svc:<name>") by its name and a badge.
        const bySvc = s.by.startsWith('svc:') ? s.by.slice(4) : '';
        const by = cell([bySvc || person(s.byName, s.by) || t('svc.creatorUnknown'), fmt(s.created)]);
        if (bySvc) by.firstElementChild?.append(' ', Object.assign(document.createElement('span'), { className: 'badge', textContent: t('svc.badge') }));
        tr.append(cell(s.name, 'mono'), cell(s.note, 'wide'), chipCell(persons(s.owners, s.ownerNames), 'user'), chipCell(s.ownerGroupNames, 'group'), by, cell(s.ips.length ? s.ips : t('tokens.anyIp'), 'mono'), cell(String(s.activeTokens)), ...(owner ? [] : [cell(s.lastUsed ? fmt(s.lastUsed) : t('tokens.unused'))]), st, act);
        return tr;
      }),
    ], first);
    $('svc-none').hidden = shown.length > 0;
    if (current) await detail(current);
  };
  $('svc-cancel').addEventListener('click', () => dlg.close());
  $('svc-form').addEventListener('submit', async (/** @type {Event} */ e) => {
    e.preventDefault();
    // An address still in the owners' field counts too.
    const typed = owners?.flush();
    if (typed) return showError($('svc-form-error'), typed, $('owner-email'));
    const body = {
      name: $('svc-name').value.trim(),
      note: $('svc-description').value.trim(),
      ips: $('svc-ips').value.split(/[\s,;]+/).filter(Boolean),
      ...(owner
        ? {}
        : {
            ...(ownersOn
              ? {
                  ...(ownerTypes.includes('users') ? { owners: owners?.users() || [] } : {}),
                  ...(ownerTypes.includes('groups') ? { ownerGroups: owners?.groups() || [] } : {}),
                  // Rights the server does not allow stay as they were (hidden boxes keep their state).
                  ownerRights: RIGHTS.filter((x) => $(`svc-right-${x}`).checked),
                }
              : {}),
            max: $('svc-max').value.trim() === '' ? null : Number($('svc-max').value),
            enabled: $('svc-enabled').checked,
          }),
    };
    const r = await post(editing ? `${base}/${encodeURIComponent(editing)}` : base, body);
    if (r.status < 300) {
      done(t(editing ? 'svc.saved' : 'svc.created', { name: r.data.service.name }));
      dlg.close();
      await load();
    }
  });
  $('svc-token-open').addEventListener('click', () => {
    fitToken();
    tokDlg.showModal();
    $('svc-token-name').focus();
  });
  $('svc-token-cancel').addEventListener('click', () => tokDlg.close());
  tokDlg.addEventListener('close', () => showError($('svc-token-error'), ''));
  $('svc-token-form').addEventListener('submit', async (/** @type {Event} */ e) => {
    e.preventDefault();
    const access = /** @type {HTMLInputElement | null} */ (document.querySelector('input[name="svc-access"]:checked'))?.value || 'create';
    // "none": no secrets, only the boxes below (e.g. just "services" for a pipeline).
    const scopes = [...(access === 'both' ? ['create', 'read'] : access === 'none' ? [] : [access]), ...['status', 'burn'].filter((s) => $(`svc-scope-${s}`).checked), ...['admin', 'services'].filter((s) => $(`svc-scope-${s}`)?.checked)];
    if (!scopes.length) return showError($('svc-token-error'), t('tokens.errorScopes'), $('svc-access-create'));
    const ips = $('svc-token-ips').value.split(/[\s,;]+/).filter(Boolean);
    if (privileged() && expiry.ips && !ips.length) return showError($('svc-token-error'), t('tokens.errorIps'), $('svc-token-ips'));
    const r = await post(`${base}/${encodeURIComponent(current)}/tokens`, {
      name: $('svc-token-name').value.trim() || current,
      expires: $('svc-token-expires').value,
      scopes,
      ips,
    });
    if (r.status === 201) {
      done('');
      tokDlg.close();
      await detail(current);
      showNew(r.data.token);
    }
  });
  const opened = new URLSearchParams(location.search).get('account') || '';
  load().then(() => opened && show(opened));
}

/** Admins: the local accounts (AUTH_PROVIDER=local). */
function initUsers() {
  const err = $('users-error');
  const ok = $('users-ok');
  /** @type {string} */ let editing = '';
  /** @type {string} */ let me = '';
  /** @param {string} text */
  const done = (text) => {
    showError(err, '');
    ok.hidden = !text;
    ok.textContent = text;
  };
  /** @param {string} url @param {any} body */
  const post = async (url, body) => {
    const r = await api(url, body);
    if (r.status >= 300) {
      ok.hidden = true;
      showError(err, r.data.message || errorText(r.status));
    }
    return r;
  };
  /** Your own role and state cannot change here. @param {boolean} own */
  const lockOwn = (own) => {
    $('users-role').disabled = own;
    $('users-enabled').disabled = own;
  };
  /** @param {string} user */
  const path = (user) => `/api/v1/admin/users/${encodeURIComponent(user)}`;
  const resetForm = () => {
    editing = '';
    $('users-form').reset();
    $('users-user').disabled = false;
    $('users-form-title').textContent = t('users.new');
    $('users-password-label').textContent = t('users.password');
    $('users-cancel').hidden = true;
    lockOwn(false);
  };
  /** @param {any} u */
  const edit = (u) => {
    editing = u.user;
    $('users-user').value = u.user;
    $('users-user').disabled = true;
    $('users-name').value = u.name;
    $('users-role').value = u.role;
    $('users-groups').value = u.groups.join(', ');
    $('users-password').value = '';
    $('users-enabled').checked = !u.disabled;
    $('users-form-title').textContent = t('users.edit', { name: u.user });
    $('users-password-label').textContent = t('users.passwordEdit');
    $('users-cancel').hidden = false;
    lockOwn(u.user === me);
    $('users-name').focus();
  };
  const fits = listFilter(/** @type {HTMLFormElement | null} */ ($('users-filter')), () => load(true));
  const load = async (first = false) => {
    const { status, data } = await api('/api/v1/admin/users');
    if (status !== 200) return showError(err, errorText(status));
    me = data.me;
    const shown = data.users.filter((/** @type {any} */ u) => fits([u.user, u.name, ...u.groups], { role: u.role, state: u.disabled ? 'off' : 'on' }));
    showRows($('users-rows'), [
      ...shown.map((/** @type {any} */ u) => {
        const tr = document.createElement('tr');
        const st = document.createElement('td');
        const b = document.createElement('span');
        b.className = `badge badge-${u.disabled ? 'burned' : 'new'}`;
        b.textContent = t(u.disabled ? 'svc.off' : 'svc.on');
        st.append(b);
        const act = document.createElement('td');
        /** @param {string} label @param {string} cls @param {() => void} fn */
        const btn = (label, cls, fn) => {
          const x = document.createElement('button');
          x.type = 'button';
          x.className = `btn btn-small ${cls}`;
          x.textContent = label;
          x.setAttribute('aria-label', `${label}: ${u.user}`);
          x.addEventListener('click', fn);
          act.append(x, ' ');
        };
        btn(t('policy.edit'), '', () => edit(u));
        // No "Disable" and "Remove" for yourself: the server refuses both.
        if (u.user !== me) btn(t(u.disabled ? 'svc.enable' : 'svc.disable'), '', async () => {
          if (!u.disabled && !(await confirmed(t('users.disableConfirm', { name: u.user }), { ok: t('svc.disable'), danger: true }))) return;
          const r = await post(path(u.user), { disabled: !u.disabled });
          if (r.status === 200) done(t(u.disabled ? 'users.enabledDone' : 'users.disabled', { name: u.user, n: r.data.revoked.length }));
          await load();
        });
        if (u.user !== me) btn(t('policy.delete'), 'btn-danger', async () => {
          if (!(await confirmed(t('users.deleteConfirm', { name: u.user }), { ok: t('policy.delete'), danger: true }))) return;
          const r = await post(`${path(u.user)}/delete`, {});
          if (r.status === 200) done(t('users.deleted', { name: u.user, n: r.data.revoked.length }));
          if (editing === u.user) resetForm();
          await load();
        });
        tr.append(cell(u.user, 'mono'), cell(u.name), cell(t(`users.role.${u.role}`)), cell(u.groups), st, act);
        return tr;
      }),
    ], first);
    $('users-none').hidden = shown.length > 0;
  };
  $('users-cancel').addEventListener('click', resetForm);
  $('users-form').addEventListener('submit', async (/** @type {Event} */ e) => {
    e.preventDefault();
    const fields = {
      name: $('users-name').value.trim(),
      groups: $('users-groups').value.split(',').map((/** @type {string} */ g) => g.trim()).filter(Boolean),
      ...(editing && editing === me ? {} : { role: $('users-role').value, disabled: !$('users-enabled').checked }),
    };
    const password = $('users-password').value;
    $('users-save').disabled = true;
    try {
      if (!editing) {
        const r = await post('/api/v1/admin/users', { user: $('users-user').value.trim(), password, ...fields });
        if (r.status !== 201) return;
        done(t('users.created', { name: r.data.user.user }));
      } else {
        const r = await post(path(editing), fields);
        if (r.status !== 200) return;
        if (password) {
          const p = await post(`${path(editing)}/password`, { password });
          if (p.status !== 200) return;
        }
        done(t(password ? 'users.passwordReset' : 'users.saved', { name: editing }));
      }
      resetForm();
      await load();
    } finally {
      $('users-save').disabled = false;
    }
  });
  load();
}

/** Admins: token permissions per user and group (API_TOKEN_ADMIN_POLICY_ENABLE). */
function initPolicies() {
  const form = $('policy-form');
  const err = $('policy-error');
  const ok = $('policy-ok');
  // New and Edit open the form in a window over the list; its errors show in it.
  const dlg = $('policy-dialog');
  const formErr = $('policy-form-error');
  /** @type {any} */ let info = {};
  /** @param {string[]} sc */
  const scopeText = (sc) => (sc.length ? sc.map((s) => t(`tokens.scope.${s}`)).join(', ') : t('policy.noScopes'));
  /** @param {number | null} m */
  const maxText = (m) => (m === null ? t('policy.maxDefault', { n: info.defaults.maxPerUser || t('policy.unlimited') }) : m === 0 ? t('policy.unlimited') : String(m));
  /** @param {any} p */
  const fill = (p) => {
    $('policy-type').value = p.type;
    $('policy-subject').value = p.subject;
    for (const el of form.querySelectorAll('input[name="pol-scope"]')) /** @type {HTMLInputElement} */ (el).checked = p.scopes.includes(/** @type {HTMLInputElement} */ (el).value);
    $('policy-max').value = p.max === null ? '' : String(p.max);
    $('policy-subject-label').textContent = t(p.type === 'user' ? 'policy.subjectUser' : 'policy.subjectGroup');
    $('policy-form-title').textContent = t('policy.editTitle', { subject: p.subject });
    dlg.showModal();
    $('policy-subject').focus();
  };
  $('policy-new').addEventListener('click', () => {
    dlg.showModal();
    $('policy-type').focus();
  });
  $('policy-cancel').addEventListener('click', () => dlg.close());
  // Save, Cancel and Esc close it; it opens empty for the next new one.
  dlg.addEventListener('close', () => {
    form.reset();
    $('policy-subject-label').textContent = t('policy.subjectUser');
    $('policy-form-title').textContent = t('policy.new');
    showError(formErr, '');
  });
  /** @param {any} body */
  const save = async (body) => {
    showError(err, '');
    showError(formErr, '');
    ok.hidden = true;
    const { status, data } = await api('/api/v1/admin/token-policies', body);
    if (status !== 200) return showError(dlg.open ? formErr : err, data.message || errorText(status));
    if (dlg.open) dlg.close();
    ok.hidden = false;
    ok.textContent = body.remove ? t('policy.deleted', { subject: body.subject }) : t('policy.saved', { subject: body.subject }) + (data.revoked?.length ? ` ${t('policy.revokedN', { n: data.revoked.length })}` : '');
    await load();
  };
  const fits = listFilter(/** @type {HTMLFormElement | null} */ ($('policy-filter')), () => load(true));
  const load = async (first = false) => {
    const { status, data } = await api('/api/v1/admin/token-policies');
    if (status !== 200) return showError(err, errorText(status));
    info = data;
    const d = data.defaults;
    $('policy-max').placeholder = t('policy.maxPlaceholder', { n: d.maxPerUser || t('policy.unlimited') });
    $('policy-defaults').textContent =
      t('policy.defaults', { scopes: scopeText(d.allowedScopes), max: d.maxPerUser || t('policy.unlimited') }) +
      (d.scopesByGroup.length ? ` ${t('policy.byGroup', { list: d.scopesByGroup.map((/** @type {any} */ g) => `${g.group}: ${scopeText(g.scopes)}`).join('; ') })}` : '');
    const shown = data.policies.filter((/** @type {any} */ p) => fits([p.subject, p.by], { type: p.type, scope: p.scopes }));
    showRows($('policy-rows'), [
      ...shown.map((/** @type {any} */ p) => {
        const tr = document.createElement('tr');
        const actions = document.createElement('td');
        const edit = document.createElement('button');
        edit.type = 'button';
        edit.className = 'btn btn-small';
        edit.textContent = t('policy.edit');
        edit.setAttribute('aria-label', `${t('policy.edit')}: ${p.subject}`);
        edit.addEventListener('click', () => fill(p));
        const del = document.createElement('button');
        del.type = 'button';
        del.className = 'btn btn-small btn-danger';
        del.textContent = t('policy.delete');
        del.setAttribute('aria-label', `${t('policy.delete')}: ${p.subject}`);
        del.addEventListener('click', async () => (await confirmed(t('policy.deleteConfirm', { subject: p.subject }), { ok: t('policy.delete'), danger: true })) && save({ type: p.type, subject: p.subject, remove: true }));
        actions.append(edit, ' ', del);
        tr.append(cell(`${t(`policy.type.${p.type}`)}: ${p.subject}`), cell(scopeText(p.scopes)), cell(maxText(p.max)), cell(p.at ? `${fmt(p.at)} · ${p.by}` : p.by), actions);
        return tr;
      }),
    ], first);
    $('policy-none').hidden = shown.length > 0;
    suggest();
  };
  // Suggestions: the configured groups, or the people / group search of the directory.
  /** @type {ReturnType<typeof setTimeout> | undefined} */ let timer;
  const suggest = () => {
    const list = $('policy-suggest');
    const type = $('policy-type').value;
    const q = $('policy-subject').value.trim();
    clearTimeout(timer);
    if (type === 'group' && !info.groupSearch) {
      list.replaceChildren(...(info.groups || []).map((/** @type {any} */ g) => Object.assign(document.createElement('option'), { value: g.id, label: g.name })));
      return;
    }
    if (q.length < 2 || (type === 'user' && !info.peopleSearch)) return void list.replaceChildren();
    timer = setTimeout(async () => {
      const { status, data } = await api(`/api/v1/${type === 'user' ? 'people' : 'groups'}?q=${encodeURIComponent(q)}`);
      if (status !== 200) return;
      const items = type === 'user' ? data.people.map((/** @type {any} */ p) => [p.user, p.name]) : data.groups.map((/** @type {any} */ g) => [g.id, g.name]);
      list.replaceChildren(...items.map(([value, label]) => Object.assign(document.createElement('option'), { value, label })));
    }, 250);
  };
  $('policy-type').addEventListener('change', () => {
    $('policy-subject-label').textContent = t($('policy-type').value === 'user' ? 'policy.subjectUser' : 'policy.subjectGroup');
    suggest();
  });
  $('policy-subject').addEventListener('input', suggest);
  form.addEventListener('submit', async (/** @type {Event} */ e) => {
    e.preventDefault();
    const subject = $('policy-subject').value.trim();
    if (!subject) return showError(formErr, t('policy.errorSubject'), $('policy-subject'));
    const max = $('policy-max').value.trim();
    if (max && !/^\d{1,4}$/.test(max)) return showError(formErr, t('policy.errorMax'), $('policy-max'));
    $('policy-save').disabled = true;
    try {
      await save({
        type: $('policy-type').value,
        subject,
        scopes: [...form.querySelectorAll('input[name="pol-scope"]:checked')].map((el) => /** @type {HTMLInputElement} */ (el).value),
        max: max === '' ? null : Number(max),
        revokeExceeding: $('policy-revoke').checked,
      });
    } finally {
      $('policy-save').disabled = false;
    }
  });
  $('policy-subject-label').textContent = t('policy.subjectUser');
  load();
}

// The windows in the page itself (forms over the lists) get their × too.
for (const d of document.querySelectorAll('dialog.pwgen-dialog')) closeX(/** @type {HTMLElement} */ (d));
const page = leaving ? '' : document.body.dataset.page;
if (page === 'home') initHome();
else if (page === 'secret') initSecret();
else if (page === 'receipt') initReceipt();
else if (page === 'tokens') initTokens();
else if (page === 'admin') initAdmin();
else if (page === 'services') initServices(true);
else if (page === 'mysecrets') initSecrets('/api/v1/me/secrets');

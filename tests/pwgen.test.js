import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AMBIGUOUS, DIGITS, pwgen, SYMBOLS, UPPER, VOWELS } from '../public/js/pwgen.js';

const has = (/** @type {string} */ pw, /** @type {string} */ set) => [...pw].some((c) => set.includes(c));

test('pwgen: length, count and the required kinds (-c -n -y)', () => {
  for (const secure of [true, false]) {
    const pws = pwgen({ length: 12, count: 20, capitalize: true, numerals: true, symbols: true, secure });
    assert.equal(pws.length, 20);
    for (const pw of pws) {
      assert.equal(pw.length, 12);
      assert.ok(has(pw, UPPER) && has(pw, DIGITS) && has(pw, SYMBOLS), pw);
    }
  }
});

test('pwgen: -A -0 and no symbols leave only small letters', () => {
  for (const pw of pwgen({ length: 30, count: 10, capitalize: false, numerals: false, symbols: false, secure: true })) {
    assert.match(pw, /^[a-z]{30}$/);
  }
});

test('pwgen: -B -v and -r leave those characters out', () => {
  const pws = pwgen({ length: 64, count: 10, capitalize: true, numerals: true, symbols: true, secure: true, ambiguous: true, noVowels: true, remove: 'xyz#' });
  for (const pw of pws) {
    for (const c of `${AMBIGUOUS}${VOWELS}xyz#`) assert.ok(!pw.includes(c), `${c} in ${pw}`);
  }
});

test('pwgen: easier to pronounce takes turns of consonants and vowels', () => {
  for (const pw of pwgen({ length: 20, count: 10, capitalize: false, numerals: false, symbols: false, secure: false })) {
    assert.match(pw, /^([b-df-hj-np-tv-z][aeiou])+$/);
  }
});

test('pwgen: settings that cannot make a password are refused', () => {
  const no = (/** @type {any} */ o) => assert.throws(() => pwgen(o), { code: 'pwgen_impossible' });
  no({ length: 2, capitalize: true, numerals: true, symbols: true });
  no({ length: 10, numerals: true, remove: DIGITS });
  const range = (/** @type {any} */ o) => assert.throws(() => pwgen(o), { code: 'pwgen_range' });
  range({ length: 0 });
  range({ length: 129 });
  range({ length: 999 });
  range({ length: 8, count: 51 });
});

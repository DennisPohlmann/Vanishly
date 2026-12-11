// Vanishly - "Generate specific password": passwords with the options of
// pwgen (capitals, numerals, symbols, remove characters, secure,
// ambiguous, no vowels, length, count). Runs in the browser; the random
// numbers come from crypto.getRandomValues (no modulo bias).

export const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
export const LOWER = 'abcdefghijklmnopqrstuvwxyz';
export const DIGITS = '0123456789';
export const SYMBOLS = '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~';
/** pwgen -B: characters that are easy to mix up */
export const AMBIGUOUS = 'B8G6I1l0OQDS5Z2';
/** pwgen -v */
export const VOWELS = 'aeiouAEIOU';
export const MAX_LENGTH = 128;
export const MAX_COUNT = 50;

/**
 * @typedef {object} PwgenOptions
 * @property {number} length         pw_length
 * @property {number} [count]        num_pw (one password per line)
 * @property {boolean} [capitalize]  true: at least one capital (-c); false: none (-A)
 * @property {boolean} [numerals]    true: at least one digit (-n); false: none (-0)
 * @property {boolean} [symbols]     at least one symbol (-y)
 * @property {string} [remove]       characters to leave out (-r)
 * @property {boolean} [secure]      completely random (-s); else easier to pronounce
 * @property {boolean} [ambiguous]   leave out ambiguous characters (-B)
 * @property {boolean} [noVowels]    leave out vowels (-v)
 */

/** Uniform random index below n. @param {number} n */
export function randomIndex(n) {
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < Math.floor(0x100000000 / n) * n) return buf[0] % n;
  }
}

/**
 * The passwords for these options. Throws an Error with code
 * "pwgen_impossible" when no password can meet them (a required kind of
 * character is all removed, or the length is too short for them).
 * @param {PwgenOptions} o
 * @param {(n: number) => number} [rand]
 * @returns {string[]}
 */
export function pwgen(o, rand = randomIndex) {
  const length = Math.trunc(Number(o.length));
  const count = Math.trunc(Number(o.count ?? 1));
  if (!(length >= 1 && length <= MAX_LENGTH) || !(count >= 1 && count <= MAX_COUNT)) throw Object.assign(new Error('pwgen_range'), { code: 'pwgen_range' });
  const drop = new Set([...(o.remove || ''), ...(o.ambiguous ? AMBIGUOUS : ''), ...(o.noVowels ? VOWELS : '')]);
  /** @param {string} s */
  const keep = (s) => [...s].filter((c) => !drop.has(c)).join('');
  const sets = {
    lower: keep(LOWER),
    upper: o.capitalize === false ? '' : keep(UPPER),
    digit: o.numerals === false ? '' : keep(DIGITS),
    symbol: o.symbols ? keep(SYMBOLS) : '',
  };
  /** @type {string[]} the kinds that must appear at least once */
  const need = [];
  if (o.capitalize !== false) need.push('upper');
  if (o.numerals !== false) need.push('digit');
  if (o.symbols) need.push('symbol');
  const pool = sets.lower + sets.upper + sets.digit + sets.symbol;
  if (!pool || need.length > length || need.some((k) => !sets[/** @type {keyof typeof sets} */ (k)])) throw impossible();
  /** @param {string} s */
  const pick = (s) => s[rand(s.length)];
  const vowels = [...sets.lower].filter((c) => 'aeiou'.includes(c)).join('');
  const consonants = [...sets.lower].filter((c) => !'aeiou'.includes(c)).join('');
  const pronounceable = !o.secure && vowels && consonants;
  const one = () => {
    if (!pronounceable) {
      // Completely random: draw again until every required kind is in it (uniform over the valid ones).
      for (let i = 0; i < 100000; i++) {
        const pw = Array.from({ length }, () => pick(pool));
        if (need.every((k) => pw.some((c) => sets[/** @type {keyof typeof sets} */ (k)].includes(c)))) return pw.join('');
      }
      throw impossible();
    }
    // Easier to pronounce: consonants and vowels in turn, then the required
    // kinds put in at random places (each place at most once).
    const pw = Array.from({ length }, (_, i) => pick(i % 2 ? vowels : consonants));
    const free = Array.from({ length }, (_, i) => i);
    for (const k of need) {
      const at = free.splice(rand(free.length), 1)[0];
      const set = sets[/** @type {keyof typeof sets} */ (k)];
      const up = k === 'upper' ? pw[at].toUpperCase() : '';
      pw[at] = up && set.includes(up) ? up : pick(set);
    }
    return pw.join('');
  };
  return Array.from({ length: count }, one);
}

function impossible() {
  return Object.assign(new Error('pwgen_impossible'), { code: 'pwgen_impossible' });
}

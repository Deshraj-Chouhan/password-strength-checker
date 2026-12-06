/* ============================================================
 * password-generator.js
 * Cryptographically secure password generator.
 *
 * SECURITY NOTES
 *  - Randomness comes ONLY from window.crypto.getRandomValues().
 *    Math.random() is never used here.
 *  - Random indexes use REJECTION SAMPLING so every character in the
 *    pool is equally likely (no modulo bias).
 *  - One character is guaranteed from every selected category, then
 *    the result is shuffled with Fisher–Yates (also CSPRNG-driven).
 *  - The generated password lives only in this page's memory. It is
 *    never saved, logged, put in a URL or sent anywhere.
 * ============================================================ */
const PasswordGenerator = (function () {
  'use strict';

  const CATEGORIES = [
    { key: 'upper', label: 'Uppercase letters', chars: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' },
    { key: 'lower', label: 'Lowercase letters', chars: 'abcdefghijklmnopqrstuvwxyz' },
    { key: 'digits', label: 'Numbers', chars: '0123456789' },
    { key: 'symbols', label: 'Special characters', chars: '!@#$%^&*' }
  ];

  /* Characters that are easy to confuse when read aloud or copied by hand. */
  const AMBIGUOUS = new Set(['O', '0', 'I', 'l', '1']);

  const MIN_LENGTH = 8;
  const MAX_LENGTH = 64;
  const DEFAULTS = { length: 20, upper: true, lower: true, digits: true, symbols: true, excludeAmbiguous: false, noRepeat: false };

  /**
   * Returns a uniformly distributed integer in [0, maxExclusive) using
   * rejection sampling on 32-bit values from the Web Crypto API.
   * Values >= limit are discarded so that every residue class has the same size.
   */
  function randomInt(maxExclusive) {
    if (!Number.isInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0x100000000) {
      throw new RangeError('randomInt: invalid range');
    }
    const range = 0x100000000;
    const limit = range - (range % maxExclusive); // largest multiple of maxExclusive ≤ 2^32
    const buf = new Uint32Array(1);
    for (;;) {
      window.crypto.getRandomValues(buf);
      if (buf[0] < limit) return buf[0] % maxExclusive;
    }
  }

  /** Fisher–Yates shuffle driven by the CSPRNG. */
  function shuffle(arr) {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      const tmp = arr[i];
      arr[i] = arr[j];
      arr[j] = tmp;
    }
    return arr;
  }

  /** Builds the active character pools for the selected categories. */
  function buildPools(options) {
    return CATEGORIES
      .filter((c) => options[c.key])
      .map((c) => ({
        key: c.key,
        label: c.label,
        chars: [...c.chars].filter((ch) => !(options.excludeAmbiguous && AMBIGUOUS.has(ch)))
      }))
      .filter((p) => p.chars.length > 0);
  }

  /** Entropy in bits of the generation process (approximate upper bound for the chosen options). */
  function generatedEntropy(length, poolSize, noRepeat) {
    if (!noRepeat) return Entropy.theoreticalBits(length, poolSize);
    // Without repetition the number of outcomes is P! / (P − L)! → sum of log2(P − i)
    let bits = 0;
    for (let i = 0; i < length; i++) bits += Math.log2(poolSize - i);
    return bits;
  }

  /**
   * Generates a password from the options. Throws an Error with a user-friendly
   * message when the options are invalid. Returns the password and metadata.
   */
  function generatePassword(options) {
    const length = Math.trunc(Number(options.length));
    if (!Number.isInteger(length) || length < MIN_LENGTH || length > MAX_LENGTH) {
      throw new RangeError(`Length must be between ${MIN_LENGTH} and ${MAX_LENGTH} characters.`);
    }

    const pools = buildPools(options);
    if (pools.length === 0) {
      throw new Error('Select at least one character category.');
    }

    // Categories are disjoint, so the combined pool has no duplicate characters.
    const combined = pools.flatMap((p) => p.chars);
    if (options.noRepeat && combined.length < length) {
      throw new Error(`Avoiding repeats needs at least ${length} unique characters, but the selected options provide ${combined.length}. Shorten the password or select more categories.`);
    }

    const used = new Set();
    const available = (chars) => (options.noRepeat ? chars.filter((c) => !used.has(c)) : chars);
    const out = [];

    // 1) Guarantee at least one character from every selected category.
    pools.forEach((pool) => {
      const list = available(pool.chars);
      const ch = list[randomInt(list.length)];
      used.add(ch);
      out.push(ch);
    });

    // 2) Fill the remaining positions from the combined pool.
    while (out.length < length) {
      const list = available(combined);
      const ch = list[randomInt(list.length)];
      used.add(ch);
      out.push(ch);
    }

    // 3) Shuffle so the guaranteed characters are not always at the start.
    shuffle(out);

    return {
      password: out.join(''),
      length,
      poolSize: combined.length,
      categories: pools.map((p) => p.label),
      entropyBits: generatedEntropy(length, combined.length, !!options.noRepeat),
      noRepeat: !!options.noRepeat
    };
  }

  /* ---------- UI ---------- */

  let els = null;
  let current = null; // the password currently displayed (memory only)
  let copyTimer = null;

  function readOptions() {
    return {
      length: Number(els.length.value),
      upper: els.upper.checked,
      lower: els.lower.checked,
      digits: els.digits.checked,
      symbols: els.symbols.checked,
      excludeAmbiguous: els.exclude.checked,
      noRepeat: els.noRepeat.checked
    };
  }

  function writeOptions(opts) {
    els.length.value = String(opts.length);
    els.lengthValue.textContent = String(opts.length);
    els.upper.checked = opts.upper;
    els.lower.checked = opts.lower;
    els.digits.checked = opts.digits;
    els.symbols.checked = opts.symbols;
    els.exclude.checked = opts.excludeAmbiguous;
    els.noRepeat.checked = opts.noRepeat;
  }

  function showError(message) {
    els.error.textContent = message;
    els.error.hidden = false;
  }

  function hideError() {
    els.error.hidden = true;
    els.error.textContent = '';
  }

  function showResult(result) {
    current = result.password;
    // Analyse the generated password with the same heuristic checker (in memory only).
    const analysis = PasswordChecker.analyze(result.password);

    els.output.textContent = result.password;
    els.output.classList.remove('placeholder');
    els.card.dataset.level = analysis.level;
    els.level.textContent = PasswordChecker.LEVEL_LABELS[analysis.level];
    els.meter.style.width = analysis.score + '%';
    els.infoLength.textContent = String(result.length);
    els.infoPool.textContent = String(result.poolSize);
    els.infoEntropy.textContent = Entropy.formatBits(result.entropyBits);
    els.copy.disabled = false;

    const items = result.categories.map((label) => {
      const li = window.SecurePassUI.el('li', 'comp-pill on');
      li.append(window.SecurePassUI.icon('check'), document.createTextNode(label));
      return li;
    });
    if (result.noRepeat) {
      const li = window.SecurePassUI.el('li', 'comp-pill on', 'No repeated characters');
      items.push(li);
    }
    els.categories.replaceChildren(...items);
  }

  function generate(showToast) {
    try {
      const result = generatePassword(readOptions());
      hideError();
      showResult(result);
      if (showToast) window.SecurePassUI.toast('New password generated');
    } catch (err) {
      // Keep the previous password visible; explain why the new one could not be created.
      showError(err.message);
    }
  }

  async function copyCurrent() {
    if (!current) return;
    const ok = await window.SecurePassUI.copyText(current);
    if (ok) {
      window.SecurePassUI.toast('Password copied to clipboard', 'success');
      els.copy.querySelector('span').textContent = 'Copied!';
      clearTimeout(copyTimer);
      copyTimer = setTimeout(() => { els.copy.querySelector('span').textContent = 'Copy password'; }, 2000);
    } else {
      window.SecurePassUI.toast('Copy failed – select the password and copy it manually', 'error');
    }
  }

  function init() {
    const $ = (id) => document.getElementById(id);
    els = {
      length: $('gen-length'),
      lengthValue: $('gen-length-value'),
      upper: $('gen-upper'),
      lower: $('gen-lower'),
      digits: $('gen-digits'),
      symbols: $('gen-symbols'),
      exclude: $('gen-exclude'),
      noRepeat: $('gen-norepeat'),
      generate: $('gen-generate'),
      regenerate: $('gen-regenerate'),
      reset: $('gen-reset'),
      copy: $('gen-copy'),
      output: $('gen-output'),
      card: $('gen-card'),
      level: $('gen-level'),
      meter: $('gen-meter'),
      infoLength: $('gen-info-length'),
      infoPool: $('gen-info-pool'),
      infoEntropy: $('gen-info-entropy'),
      categories: $('gen-categories'),
      error: $('gen-error')
    };
    if (!els.length) return;

    writeOptions(DEFAULTS);

    els.length.addEventListener('input', () => {
      els.lengthValue.textContent = els.length.value;
      generate(false);
    });

    [els.upper, els.lower, els.digits, els.symbols, els.exclude, els.noRepeat].forEach((cb) => {
      cb.addEventListener('change', () => generate(false));
    });

    els.generate.addEventListener('click', () => generate(true));
    els.regenerate.addEventListener('click', () => generate(true));
    els.copy.addEventListener('click', copyCurrent);

    els.reset.addEventListener('click', () => {
      writeOptions(DEFAULTS);
      generate(false);
      window.SecurePassUI.toast('Generator reset to defaults');
    });

    // Produce an initial password so visitors immediately see the output.
    generate(false);
  }

  return { generatePassword, randomInt, init, AMBIGUOUS, DEFAULTS, MIN_LENGTH, MAX_LENGTH };
})();

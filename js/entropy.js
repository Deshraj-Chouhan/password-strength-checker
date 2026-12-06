/* ============================================================
 * entropy.js
 * Pure entropy mathematics + the interactive entropy explainer.
 *
 *   Entropy = L × log2(R)
 *     L = password length (number of characters)
 *     R = size of the character pool (possible symbols per position)
 *
 * IMPORTANT: these are THEORETICAL values. They assume every character
 * is chosen independently and uniformly at random (what a good generator
 * does). Human-chosen passwords have lower real entropy.
 * No password is read, stored or transmitted by this file.
 * ============================================================ */
const Entropy = (function () {
  'use strict';

  /** Human-readable bands for a theoretical entropy value (in bits). */
  const BANDS = [
    { max: 40, cls: 'weak', label: 'Weak – can be guessed or brute-forced relatively quickly' },
    { max: 60, cls: 'medium', label: 'Moderate – acceptable only for low-value accounts' },
    { max: 80, cls: 'strong', label: 'Strong – good protection for most accounts' },
    { max: Infinity, cls: 'very-strong', label: 'Very strong – resistant to brute force when truly random' }
  ];

  /** Bits contributed by ONE character drawn uniformly from a pool of size R: log2(R). */
  function bitsPerChar(poolSize) {
    return poolSize > 1 ? Math.log2(poolSize) : 0;
  }

  /** Theoretical entropy = L × log2(R). Invalid input returns 0 (never NaN). */
  function theoreticalBits(length, poolSize) {
    if (!Number.isFinite(length) || !Number.isFinite(poolSize)) return 0;
    if (length <= 0 || poolSize <= 1) return 0;
    return length * Math.log2(poolSize);
  }

  /**
   * Pool size implied by the character classes PRESENT in a password.
   * Lowercase 26 + uppercase 26 + digits 10 + ASCII symbols 32 (space counted as a symbol)
   * + an allowance of 100 for any non-ASCII characters (rough approximation).
   */
  function poolSizeFor(password) {
    if (!password) return 0;
    let pool = 0;
    if (/[a-z]/.test(password)) pool += 26;
    if (/[A-Z]/.test(password)) pool += 26;
    if (/[0-9]/.test(password)) pool += 10;
    if (/[\x20-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]/.test(password)) pool += 32;
    if (/[^\x00-\x7F]/.test(password)) pool += 100;
    return pool;
  }

  /**
   * Number of possible passwords (R^L) written as "a.bc × 10^n".
   * Uses logarithms so very large numbers never overflow.
   */
  function formatCombinations(length, poolSize) {
    if (length <= 0 || poolSize <= 1) return '1';
    const log10 = length * Math.log10(poolSize);
    const exponent = Math.floor(log10);
    const mantissa = Math.pow(10, log10 - exponent);
    return mantissa.toFixed(2) + ' × 10^' + exponent;
  }

  function formatBits(bits) {
    return bits.toFixed(1) + ' bits';
  }

  function describeBits(bits) {
    for (const band of BANDS) {
      if (bits < band.max) return band;
    }
    return BANDS[BANDS.length - 1];
  }

  /* ---------- Interactive explainer (only runs on the page that has these elements) ---------- */

  function clampInt(value, min, max) {
    const n = Math.round(Number(value));
    if (!Number.isFinite(n)) return min;
    return Math.min(max, Math.max(min, n));
  }

  function setText(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  }

  function initExplorer() {
    const lengthInput = document.getElementById('ent-length');
    const poolInput = document.getElementById('ent-pool');
    if (!lengthInput || !poolInput) return;

    function update() {
      const L = clampInt(lengthInput.value, 1, 64);
      const R = clampInt(poolInput.value, 2, 94);
      const bits = theoreticalBits(L, R);
      const band = describeBits(bits);

      setText('ent-length-value', String(L));
      setText('ent-pool-value', String(R));
      setText('ent-calc', `${L} × log₂(${R}) = ${bits.toFixed(1)} bits`);
      setText('ent-bits', bits.toFixed(1));
      setText('ent-combos', formatCombinations(L, R));
      setText('ent-per-char', bitsPerChar(R).toFixed(2));

      const desc = document.getElementById('ent-desc');
      if (desc) {
        desc.textContent = band.label;
        desc.dataset.level = band.cls;
      }

      // Show which preset (if any) matches the current pool size
      document.querySelectorAll('[data-pool]').forEach((btn) => {
        btn.setAttribute('aria-pressed', String(Number(btn.dataset.pool) === R));
      });
    }

    lengthInput.addEventListener('input', update);
    poolInput.addEventListener('input', update);
    document.querySelectorAll('[data-pool]').forEach((btn) => {
      btn.addEventListener('click', () => {
        poolInput.value = btn.dataset.pool;
        update();
      });
    });

    // Static comparison bars (scaled to 140 bits)
    document.querySelectorAll('[data-cmp-length]').forEach((bar) => {
      const L = Number(bar.dataset.cmpLength);
      const R = Number(bar.dataset.cmpPool);
      const bits = theoreticalBits(L, R);
      bar.style.width = Math.min(100, (bits / 140) * 100).toFixed(1) + '%';
      const valueEl = bar.closest('.bar-row') && bar.closest('.bar-row').querySelector('[data-cmp-value]');
      if (valueEl) valueEl.textContent = formatBits(bits);
    });

    update();
  }

  return {
    bitsPerChar,
    theoreticalBits,
    poolSizeFor,
    formatCombinations,
    formatBits,
    describeBits,
    initExplorer
  };
})();

/* ============================================================
 * password-checker.js
 * Heuristic, educational password analysis + live UI.
 *
 * PRIVACY: everything here runs locally. The password is never
 * logged, stored, put in a URL or sent over the network. The
 * Content-Security-Policy in index.html blocks network requests.
 *
 * LIMITATION: the 0–100 score is a teaching heuristic. It is NOT a
 * guarantee of security. Real attackers use breach corpora, huge
 * wordlists and GPU clusters, and may never need to guess at all.
 * ============================================================ */
const PasswordChecker = (function () {
  'use strict';

  const LEVEL_LABELS = {
    empty: 'Waiting for input',
    weak: 'Weak',
    medium: 'Medium',
    strong: 'Strong',
    'very-strong': 'Very Strong'
  };

  const LEVEL_FEEDBACK = {
    empty: "Start typing to see your password's strength.",
    weak: 'Your password is easy to guess. Increase its length and avoid predictable patterns.',
    medium: 'Your password has some good characteristics, but it could be stronger.',
    strong: 'Good job! Your password follows several important security practices.',
    'very-strong': 'Excellent! Your password has strong length and complexity characteristics.'
  };

  const LEVEL_ICON = {
    empty: 'info',
    weak: 'alert',
    medium: 'info',
    strong: 'check',
    'very-strong': 'shield'
  };

  /* A representative sample of commonly used / breached passwords (lower-case).
     Real breach lists contain millions of entries; this is a teaching subset. */
  const COMMON_PASSWORDS = new Set([
    '123456', '123456789', '12345678', '1234567', '12345', '1234', '111111', '123123', '000000',
    '1q2w3e4r', 'qwerty', 'qwerty123', 'qwertyuiop', 'qazwsx', 'azerty', '654321', '987654321',
    'password', 'password1', 'password123', 'passw0rd', 'p@ssw0rd', 'letmein', 'welcome', 'welcome1',
    'admin', 'admin123', 'administrator', 'root', 'toor', 'abc123', 'abc', 'iloveyou', 'monkey',
    'dragon', 'sunshine', 'princess', 'football', 'baseball', 'master', 'shadow', 'superman', 'batman',
    'trustno1', 'login', 'hello', 'secret', 'changeme', 'starwars', '1111', '7777', '666666', '121212',
    'hunter2', 'freedom', 'whatever', 'computer', 'internet', 'pass', 'test', 'guest', 'user', 'default'
  ]);

  /* Dictionary words (min length 4) searched as substrings, after leet normalisation. */
  const DICTIONARY_WORDS = [
    'password', 'admin', 'welcome', 'letmein', 'monkey', 'dragon', 'sunshine', 'princess', 'football',
    'baseball', 'master', 'shadow', 'superman', 'batman', 'login', 'secret', 'hello', 'qwerty', 'summer',
    'winter', 'spring', 'autumn', 'cyber', 'secure', 'security', 'computer', 'internet', 'iloveyou',
    'freedom', 'chocolate', 'pokemon', 'soccer', 'hockey', 'ninja', 'flower', 'coffee', 'banana',
    'orange', 'purple', 'silver', 'golden', 'tiger', 'cookie', 'mustang', 'michael', 'jessica',
    'jordan', 'thomas', 'daniel', 'hannah', 'george'
  ];

  /* Keyboard rows; their substrings (forward and reversed) are treated as predictable walks. */
  const KEYBOARD_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890', '!@#$%^&*()'];

  /* One-to-one "leet" substitutions used only for dictionary/common-password matching. */
  const LEET = { '@': 'a', '4': 'a', '3': 'e', '1': 'i', '!': 'i', '0': 'o', '$': 's', '5': 's', '7': 't', '+': 't' };

  /* ---------- Character helpers ---------- */
  const isDigit = (c) => c >= '0' && c <= '9';
  const isLetter = (c) => /^[a-z]$/i.test(c);

  /** Lower-cases and maps leet characters. Length is preserved, so indexes stay aligned. */
  function normalise(pw) {
    let out = '';
    for (let i = 0; i < pw.length; i++) {
      const lowered = pw.charAt(i).toLowerCase();
      const ch = lowered.length === 1 ? lowered : pw.charAt(i);
      out += LEET[ch] || ch;
    }
    return out;
  }

  /* ---------- Pattern detectors ---------- */

  /** +1 / -1 when b directly follows a in the same class (letters or digits), else 0. */
  function stepOf(a, b) {
    const sameDigit = isDigit(a) && isDigit(b);
    const sameLetter = isLetter(a) && isLetter(b);
    if (!sameDigit && !sameLetter) return 0;
    const d = b.toLowerCase().charCodeAt(0) - a.toLowerCase().charCodeAt(0);
    return d === 1 || d === -1 ? d : 0;
  }

  /** Finds ascending/descending runs of 3+ characters such as abc, 987. */
  function findSequences(pw) {
    const samples = [];
    let runs = 0;
    let steps = 0;
    let i = 0;
    while (i < pw.length - 1) {
      const d = stepOf(pw[i], pw[i + 1]);
      if (d === 0) { i++; continue; }
      let j = i + 1;
      while (j < pw.length - 1 && stepOf(pw[j], pw[j + 1]) === d) j++;
      const length = j - i + 1;
      if (length >= 3) {
        runs++;
        steps += length - 1;
        samples.push(pw.slice(i, j + 1));
      }
      i = j + 1;
    }
    return { runs, steps, samples };
  }

  /** Counts identical neighbours and the most frequent character. */
  function analyseRepeats(pw) {
    const counts = new Map();
    let maxFreq = 0;
    let adjacent = 0;
    for (let i = 0; i < pw.length; i++) {
      const n = (counts.get(pw[i]) || 0) + 1;
      counts.set(pw[i], n);
      if (n > maxFreq) maxFreq = n;
      if (i > 0 && pw[i] === pw[i - 1]) adjacent++;
    }
    return { maxFreq, adjacent };
  }

  /** All keyboard substrings of length 4+, forward and reversed. */
  function keyboardPatterns() {
    const patterns = new Set();
    KEYBOARD_ROWS.forEach((row) => {
      [row, row.split('').reverse().join('')].forEach((line) => {
        for (let start = 0; start < line.length; start++) {
          for (let end = start + 4; end <= line.length; end++) {
            patterns.add(line.slice(start, end));
          }
        }
      });
    });
    return [...patterns];
  }

  /**
   * Searches text for each word. Returns only MAXIMAL matches (so "1234" inside "12345"
   * is not reported twice) and the number of characters covered by any match.
   */
  function scanWords(text, words, minLength) {
    const covered = new Array(text.length).fill(false);
    const found = [];
    words.forEach((word) => {
      if (word.length < minLength) return;
      let idx = text.indexOf(word);
      if (idx === -1) return;
      found.push(word);
      while (idx !== -1) {
        for (let k = 0; k < word.length; k++) covered[idx + k] = true;
        idx = text.indexOf(word, idx + 1);
      }
    });
    const maximal = found.filter((w) => !found.some((o) => o !== w && o.includes(w)));
    return { found: maximal, covered: covered.filter(Boolean).length };
  }

  /** Common-password check, including simple variations such as "Admin123!" or "P@ssw0rd". */
  function isCommon(pw) {
    const lower = pw.toLowerCase();
    const norm = normalise(pw);
    const candidates = [
      pw,
      lower,
      lower.replace(/[^a-z]+$/, ''),   // strip trailing digits/symbols: "admin123!" -> "admin"
      norm,
      norm.replace(/[^a-z]+$/, '')
    ];
    return candidates.some((c) => c.length >= 3 && COMMON_PASSWORDS.has(c));
  }

  function levelFor(score) {
    if (score < 40) return 'weak';
    if (score < 70) return 'medium';
    if (score < 90) return 'strong';
    return 'very-strong';
  }

  /* ---------- Main analysis ---------- */

  /**
   * Analyses a password and returns every value the UI needs.
   * The input string is only read; it is not stored on the returned object.
   */
  function analyze(password) {
    const pw = typeof password === 'string' ? password : '';
    const L = pw.length;
    if (L === 0) {
      return { empty: true, score: 0, level: 'empty', length: 0, checks: [], weaknesses: [], recommendations: [] };
    }

    // Character composition
    const counts = {
      lower: (pw.match(/[a-z]/g) || []).length,
      upper: (pw.match(/[A-Z]/g) || []).length,
      digits: (pw.match(/[0-9]/g) || []).length,
      symbols: (pw.match(/[\x20-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E]/g) || []).length,
      other: (pw.match(/[^\x00-\x7F]/g) || []).length
    };
    const has = {
      lower: counts.lower > 0,
      upper: counts.upper > 0,
      digits: counts.digits > 0,
      symbols: counts.symbols > 0 || counts.other > 0
    };

    // Entropy values
    const pool = Entropy.poolSizeFor(pw);
    const theoretical = Entropy.theoreticalBits(L, pool);
    const perChar = Entropy.bitsPerChar(pool);

    // Pattern detection
    const lowerPw = pw.toLowerCase();
    const norm = normalise(pw);
    const repeats = analyseRepeats(pw);
    const seq = findSequences(pw);
    const keyboard = scanWords(lowerPw, keyboardPatterns(), 4);
    const dictionary = scanWords(norm, DICTIONARY_WORDS, 4);
    const common = isCommon(pw);

    // Pattern-aware entropy estimate: each predictable element removes bits.
    let estimated = theoretical;
    estimated -= repeats.adjacent * perChar;                     // "aa": next char is predictable
    estimated -= seq.steps * Math.max(0, perChar - 1);           // "abc"/"123": next char is predictable
    estimated -= keyboard.covered * perChar * 0.6;               // keyboard walks
    estimated -= dictionary.covered * perChar * 0.6;             // dictionary words
    if (common) estimated = Math.min(estimated, 6);              // known passwords: almost no entropy
    estimated = Math.max(0, Math.min(estimated, theoretical));

    // Score (0–100): length matters most, then variety, then pattern-aware entropy.
    const lengthPts = Math.min(45, L * 3.2);
    const varietyPts = (has.lower + has.upper + has.digits + has.symbols) * 7;
    const entropyPts = Math.min(27, estimated * 0.27);

    // Penalties for predictable structure
    let penalty = 0;
    penalty += Math.min(15, seq.steps * 3);
    penalty += Math.min(9, repeats.adjacent * 3);
    penalty += Math.min(16, keyboard.found.length * 8);
    penalty += Math.min(12, dictionary.found.length * 6);

    let raw = lengthPts + varietyPts + entropyPts - penalty;
    if (common) raw = Math.min(raw, 10);     // common passwords can never score well
    if (L < 8) raw = Math.min(raw, 35);      // very short passwords stay WEAK
    else if (L < 12) raw = Math.min(raw, 69); // below 12 characters cannot be STRONG
    const score = Math.round(Math.max(0, Math.min(100, raw)));
    const level = levelFor(score);

    // Checks shown to the user (pass / warn / fail)
    const checks = [];
    const add = (id, label, status, detail, tip) => checks.push({ id, label, status, detail, tip });

    if (L >= 12) add('length', 'Length (12+ characters)', 'pass', `${L} characters`, '');
    else if (L >= 8) add('length', 'Length (12+ characters)', 'warn', `${L} characters – acceptable minimum, but longer is much stronger`, 'Use at least 12 characters; 16 or more is excellent.');
    else add('length', 'Length (12+ characters)', 'fail', `${L} characters – too short`, 'Use at least 12 characters; 16 or more is excellent.');

    add('lower', 'Lowercase letters', has.lower ? 'pass' : 'warn', has.lower ? `${counts.lower} found` : 'None found', 'Add lowercase letters (a–z).');
    add('upper', 'Uppercase letters', has.upper ? 'pass' : 'warn', has.upper ? `${counts.upper} found` : 'None found', 'Add uppercase letters (A–Z).');
    add('digits', 'Numbers', has.digits ? 'pass' : 'warn', has.digits ? `${counts.digits} found` : 'None found', 'Add numbers (0–9).');
    add('symbols', 'Special characters', has.symbols ? 'pass' : 'warn', has.symbols ? `${counts.symbols + counts.other} found` : 'None found', 'Add special characters such as ! @ # $ %.');

    if (repeats.maxFreq >= 3) {
      add('repeats', 'Repeated characters', 'fail', `One character appears ${repeats.maxFreq} times`, 'Avoid repeating the same character several times, such as aaa or 111.');
    } else if (repeats.maxFreq === 2) {
      add('repeats', 'Repeated characters', 'warn', 'Some characters repeat', 'Avoid repeating the same character several times, such as aaa or 111.');
    } else {
      add('repeats', 'Repeated characters', 'pass', 'No repeated characters', '');
    }

    if (seq.runs > 0) {
      add('sequences', 'Sequential characters', 'fail', `Sequence found: ${seq.samples.join(', ')}`, 'Avoid ordered sequences such as abc, 123 or 987.');
    } else {
      add('sequences', 'Sequential characters', 'pass', 'No ordered sequences', '');
    }

    if (keyboard.found.length) {
      add('keyboard', 'Keyboard patterns', 'fail', `Keyboard pattern: ${keyboard.found.join(', ')}`, 'Avoid keyboard walks such as qwerty, asdf or 1234.');
    } else {
      add('keyboard', 'Keyboard patterns', 'pass', 'No keyboard patterns', '');
    }

    if (common) {
      add('common', 'Common password list', 'fail', 'Matches a commonly used password (or a close variation)', 'Never use common passwords – attackers try these first.');
    } else {
      add('common', 'Common password list', 'pass', 'Not in the common-password list', '');
    }

    if (dictionary.found.length) {
      add('dictionary', 'Dictionary words', 'warn', `Contains: ${dictionary.found.join(', ')}`, 'Avoid dictionary words and names. Combine several random words or use the generator.');
    } else {
      add('dictionary', 'Dictionary words', 'pass', 'No dictionary words detected', '');
    }

    const estRounded = Math.round(estimated);
    if (estimated >= 60) {
      add('entropy', 'Pattern-aware entropy (60+ bits)', 'pass', `≈ ${estRounded} bits`, '');
    } else if (estimated >= 40) {
      add('entropy', 'Pattern-aware entropy (60+ bits)', 'warn', `≈ ${estRounded} bits`, 'Increase the length and unpredictability; random characters add the most entropy.');
    } else {
      add('entropy', 'Pattern-aware entropy (60+ bits)', 'fail', `≈ ${estRounded} bits`, 'Increase the length and unpredictability; random characters add the most entropy.');
    }

    const problems = checks.filter((c) => c.status !== 'pass');
    const recommendations = [...new Set(problems.map((c) => c.tip).filter(Boolean))];

    return {
      empty: false,
      score,
      level,
      length: L,
      pool,
      theoretical,
      estimated,
      counts,
      has,
      checks,
      weaknesses: problems,
      recommendations
    };
  }

  /* ---------- UI ---------- */

  let els = null;

  function setLevel(card, level) {
    card.dataset.level = level;
  }

  function renderComposition(list, counts, has) {
    const items = [
      ['Lowercase', counts.lower, has.lower],
      ['Uppercase', counts.upper, has.upper],
      ['Numbers', counts.digits, has.digits],
      ['Symbols', counts.symbols, counts.symbols > 0],
      ['Other', counts.other, counts.other > 0]
    ];
    list.replaceChildren(...items.map(([name, n, on]) => {
      const li = window.SecurePassUI.el('li', 'comp-pill ' + (on ? 'on' : 'off'));
      li.append(window.SecurePassUI.icon(on ? 'check' : 'x'), document.createTextNode(`${name} · ${n}`));
      return li;
    }));
  }

  function renderChecks(list, checks) {
    if (!checks.length) {
      list.replaceChildren(window.SecurePassUI.el('li', 'placeholder-item', 'Type a password to see the security checks.'));
      return;
    }
    const iconFor = { pass: 'check', warn: 'alert', fail: 'x' };
    list.replaceChildren(...checks.map((c) => {
      const li = window.SecurePassUI.el('li', c.status);
      const body = window.SecurePassUI.el('span');
      body.append(window.SecurePassUI.el('strong', '', c.label), document.createTextNode(' – ' + c.detail));
      li.append(window.SecurePassUI.icon(iconFor[c.status]), body);
      return li;
    }));
  }

  function renderIssueList(list, items, emptyText, icon) {
    if (!items.length) {
      list.replaceChildren(window.SecurePassUI.el('li', 'placeholder-item', emptyText));
      return;
    }
    list.replaceChildren(...items.map((text) => {
      const li = window.SecurePassUI.el('li');
      li.append(window.SecurePassUI.icon(icon), document.createTextNode(text));
      return li;
    }));
  }

  function render(result) {
    const card = els.card;
    const level = result.level;
    setLevel(card, level);

    if (result.empty) {
      els.score.innerHTML = '--<small>/100</small>';
      els.levelLabel.textContent = LEVEL_LABELS.empty;
      els.feedback.textContent = LEVEL_FEEDBACK.empty;
      els.fill.style.width = '0%';
      els.meter.setAttribute('aria-valuenow', '0');
      els.meter.setAttribute('aria-valuetext', 'No password entered');
      els.statLength.textContent = '0';
      els.statPool.textContent = '0';
      els.statEntropy.textContent = '0 bits';
      els.statEstimated.textContent = '0 bits';
      renderComposition(els.composition, { lower: 0, upper: 0, digits: 0, symbols: 0, other: 0 }, {});
      renderChecks(els.checks, []);
      renderIssueList(els.weak, [], 'No weaknesses yet.', 'alert');
      renderIssueList(els.recs, [], 'Recommendations will appear here.', 'check');
      els.icon.setAttribute('href', '#i-' + LEVEL_ICON.empty);
    } else {
      els.score.innerHTML = result.score + '<small>/100</small>';
      els.levelLabel.textContent = LEVEL_LABELS[level];
      els.feedback.textContent = LEVEL_FEEDBACK[level];
      els.icon.setAttribute('href', '#i-' + LEVEL_ICON[level]);
      els.fill.style.width = result.score + '%';
      els.meter.setAttribute('aria-valuenow', String(result.score));
      els.meter.setAttribute('aria-valuetext', `${result.score} out of 100, ${LEVEL_LABELS[level]}`);
      els.statLength.textContent = String(result.length);
      els.statPool.textContent = String(result.pool);
      els.statEntropy.textContent = Entropy.formatBits(result.theoretical);
      els.statEstimated.textContent = Entropy.formatBits(result.estimated);
      renderComposition(els.composition, result.counts, result.has);
      renderChecks(els.checks, result.checks);
      const issues = result.weaknesses.map((c) => `${c.label}: ${c.detail}`);
      renderIssueList(els.weak, issues, 'No significant weaknesses detected.', 'alert');
      renderIssueList(els.recs, result.recommendations, 'Keep using a unique password for every account and enable MFA.', 'check');
    }

    els.marks.forEach((mark) => {
      mark.classList.toggle('active', mark.dataset.levelMark === level);
    });
  }

  function update() {
    const value = els.input.value;
    render(analyze(value));
  }

  function setVisible(visible) {
    els.input.type = visible ? 'text' : 'password';
    els.toggle.setAttribute('aria-pressed', String(visible));
    els.toggle.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
    els.toggleIcon.setAttribute('href', visible ? '#i-eye-off' : '#i-eye');
  }

  function init() {
    const $ = (id) => document.getElementById(id);
    els = {
      card: $('strength-card'),
      input: $('pw-input'),
      toggle: $('pw-toggle'),
      toggleIcon: $('pw-toggle-icon'),
      clear: $('pw-clear'),
      reset: $('pw-reset'),
      score: $('score-value'),
      levelLabel: $('level-label'),
      icon: $('level-icon'),
      feedback: $('level-feedback'),
      fill: $('score-fill'),
      meter: $('score-meter'),
      marks: document.querySelectorAll('[data-level-mark]'),
      statLength: $('stat-length'),
      statPool: $('stat-pool'),
      statEntropy: $('stat-entropy'),
      statEstimated: $('stat-estimated'),
      composition: $('composition'),
      checks: $('checks-list'),
      weak: $('weakness-list'),
      recs: $('recommend-list')
    };
    if (!els.input) return;

    els.input.addEventListener('input', update);

    els.toggle.addEventListener('click', () => {
      setVisible(els.input.type === 'password');
      els.input.focus({ preventScroll: true });
    });

    els.clear.addEventListener('click', () => {
      els.input.value = '';
      update();
      els.input.focus();
    });

    els.reset.addEventListener('click', () => {
      els.input.value = '';
      setVisible(false);
      update();
      window.SecurePassUI.toast('Password checker reset');
      els.input.focus();
    });

    // Example buttons fill the field so the class can try the sample passwords quickly.
    document.querySelectorAll('[data-example]').forEach((btn) => {
      btn.addEventListener('click', () => {
        els.input.value = btn.dataset.example;
        update();
      });
    });

    setVisible(false);
    update();
  }

  return { analyze, init, LEVEL_LABELS, COMMON_PASSWORDS };
})();

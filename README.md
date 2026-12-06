# SecurePass – Smart Password Strength Checker

A browser-based cybersecurity educational tool built for a college internship presentation. It analyzes password strength, explains password entropy, teaches password security, and generates cryptographically secure random passwords.

**Privacy first:** all analysis and generation runs locally in the browser. There is no backend, no database, no login, and no third-party API. Passwords are never stored, logged, placed in URLs or transmitted. A Content-Security-Policy meta tag blocks all network connections from the page.

## Features

| Section | What it does |
|---|---|
| **Hero** | Introduction with CTA buttons to the checker and generator and three privacy indicators. |
| **Password Checker** | Real-time analysis as you type. Shows a 0–100 score, the level (Weak / Medium / Strong / Very Strong), a meter, entropy estimates, character composition, pass/warn/fail security checks, weaknesses and recommendations. Includes show/hide, clear and reset, plus example buttons. |
| **Password Generator** | Length slider (8–64, default 20), category toggles (A–Z, a–z, 0–9, `!@#$%^&*`), exclude ambiguous characters, avoid repeats, generate / regenerate / copy with a toast notification. |
| **Security Guide** | Eight habits for strong passwords and five common password mistakes. |
| **Password Entropy** | Formula `Entropy = L × log₂(R)`, an interactive calculator (length and pool size, with presets), and a bar comparison of three password types. |
| **Cybersecurity Tips** | Brute-force, dictionary attacks, password reuse, credential stuffing and MFA explained for students. |
| **About Project** | Project description, objectives, technology stack and privacy statement. |

### How each major feature works

**Strength scoring (`js/password-checker.js`)**
- Length is the dominant factor (up to 45 points), then character variety (7 points per class), then a pattern-aware entropy term (up to 27 points).
- Penalties apply for sequences (`abc`, `123`), repeated characters, keyboard walks (`qwerty`, `1234`), dictionary words (leet-normalised, so `p@ssw0rd` matches `password`), and entries in a built-in common-password list.
- Caps: under 8 characters can never exceed Weak; under 12 can never be Strong; a common password can never exceed 10 points.
- Levels: Weak 0–39, Medium 40–69, Strong 70–89, Very Strong 90–100.

**Entropy (`js/entropy.js`)**
- Theoretical entropy is `L × log₂(R)`. The pool size R is derived from the character classes present (26 lowercase, 26 uppercase, 10 digits, 32 symbols, plus an allowance for non-ASCII).
- The "pattern-aware estimate" removes bits for predictable structure, so `Summer2026!` shows much less real entropy than the theoretical figure.
- These are theoretical values that assume independent, uniformly random characters. Human-created passwords have lower real entropy.

**Generator (`js/password-generator.js`)**
- Randomness comes only from `window.crypto.getRandomValues()`. `Math.random()` is never used.
- Random indexes use **rejection sampling** on 32-bit values, which removes modulo bias.
- One character is guaranteed from every selected category, the remaining positions are filled from the combined pool, and the result is shuffled with a CSPRNG-driven Fisher–Yates shuffle.
- "Avoid repeats" draws without replacement. The generator refuses impossible requests (for example, 41 unique characters from a 36-character pool) with a clear message.
- The generated password is kept only in the page's memory.

**Shared UI (`js/app.js`)**
- Toast notifications, clipboard copy (Clipboard API with a `execCommand` fallback), theme-styled tooltips, mobile navigation with ARIA state, and scroll-spy highlighting of the active nav link.

## Project structure

```
securepass/
├── index.html              Single page with all sections and an inline SVG icon sprite
├── css/
│   └── style.css           Design system (tokens), layout, components and responsive rules
├── js/
│   ├── app.js              Shared UI helpers, navigation, tooltips, toasts, boot
│   ├── password-checker.js Heuristic analysis and live checker UI
│   ├── password-generator.js CSPRNG generator and generator UI
│   └── entropy.js          Entropy maths and interactive explainer
└── assets/
    ├── icons/logo.svg      SecurePass logo and favicon
    └── images/             Reserved for images (the hero uses an inline SVG)
```

No external libraries, fonts or CDNs are used, so the site works offline after it loads. Icons are inline SVG (Lucide-style strokes).

## How to run locally

No build step or server is required.

1. Download or clone the `securepass` folder.
2. Double-click `index.html`, or open it in any modern browser (Chrome, Edge, Firefox, Safari).
3. For a live demo on a classroom network, you can optionally serve the folder with any static server, for example `python -m http.server 8000`, then visit `http://localhost:8000`.

The Clipboard API requires a secure context (`https://` or `localhost`). When the page is opened from `file://`, copying falls back to the legacy method, which works in most browsers.

## Testing performed

- **Checker examples:** `123456`, `password`, `admin123`, `Pritam123`, `Cyber@2026`, and a random 20-character string were analysed. Weak passwords are classified as Weak, and the strong random example scores Very Strong.
- **Entropy:** `6 × log₂(10) = 19.93 bits`, `12 × log₂(62) = 71.45 bits`, and `20 × log₂(94) = 131.09 bits`.
- **Generator:** 1,935 generated passwords across random option combinations. Length, selected categories, excluded ambiguous characters and no-repeat rules were checked with zero failures. A 62-symbol uniformity test showed bucket counts from 1,881 to 2,094 (expected about 2,000).
- **Rendering:** checked on desktop (1280px) and mobile (390px) viewports. The mobile layout is single-column with a working hamburger menu.

## Limitations (please read during the presentation)

- The score is an **educational heuristic**. It does not guarantee protection against real attacks. Real attackers use multi-million-entry breach lists, leet and rule-based mangling, and GPU hardware. They may also never guess your password at all, for example through phishing or a breached service.
- The common-password list is a small teaching sample, not a full breach corpus.
- Entropy figures are theoretical maximums for uniformly random characters. They do not measure a human-chosen password's real entropy.
- Non-ASCII characters are counted with a rough 100-symbol allowance.
- The page depends on browser support for `crypto.getRandomValues`, `:has()` and `color-mix()`. Current versions of all major browsers support these.

## Remaining work / next steps

- Expand the common-password and dictionary lists, or load a locally bundled, offline breach list.
- Add a "crack-time" estimate with clearly stated assumptions.
- Add automated tests (for example, a small test runner for `PasswordChecker.analyze` and `PasswordGenerator.generatePassword`).
- Add a multilingual interface.

## Publishing

This project has not been published. Deployment requires an explicit Hosted Deploy approval. The project has no storage or data layer, so no database or access rules are needed.

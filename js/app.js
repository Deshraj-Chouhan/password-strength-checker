/* ============================================================
 * app.js
 * Site-wide behaviour: shared UI helpers (toast, clipboard, icons,
 * tooltips), mobile navigation, active-link highlighting and boot.
 * Module logic lives in entropy.js, password-checker.js and
 * password-generator.js.
 * ============================================================ */
(function () {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';

  /* ---------- Small DOM helpers (no innerHTML with user data) ---------- */

  /** Creates an element with optional class and text content. */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  /** Creates an inline SVG icon that references the sprite in index.html. */
  function icon(name) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('class', 'icon');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    const use = document.createElementNS(SVG_NS, 'use');
    use.setAttribute('href', '#i-' + name);
    svg.appendChild(use);
    return svg;
  }

  /* ---------- Toast notifications ---------- */

  function toast(message, type = 'success', duration = 2600) {
    const region = document.getElementById('toast-region');
    if (!region) return;
    const item = el('div', 'toast ' + (type === 'error' ? 'toast-error' : 'toast-success'));
    item.append(icon(type === 'error' ? 'alert' : 'check'), el('span', '', message));
    region.appendChild(item);
    // Trigger the CSS transition on the next frame
    requestAnimationFrame(() => item.classList.add('show'));
    setTimeout(() => {
      item.classList.remove('show');
      setTimeout(() => item.remove(), 300);
    }, duration);
  }

  /* ---------- Clipboard ---------- */

  /**
   * Copies text using the async Clipboard API when available (secure context),
   * falling back to a hidden textarea. Resolves to true on success.
   */
  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (err) {
        // Fall through to the legacy method (e.g. permission denied)
      }
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-1000px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (err) {
      ok = false;
    }
    ta.remove();
    return ok;
  }

  /* ---------- Tooltips (delegated, theme-consistent) ---------- */

  function initTooltips() {
    const tip = el('div', 'tooltip');
    tip.id = 'tooltip';
    tip.setAttribute('role', 'tooltip');
    document.body.appendChild(tip);

    function show(target) {
      const text = target.getAttribute('data-tip');
      if (!text) return;
      tip.textContent = text;
      tip.classList.add('visible');
      const rect = target.getBoundingClientRect();
      const tw = tip.offsetWidth;
      const th = tip.offsetHeight;
      let left = rect.left + rect.width / 2 - tw / 2;
      left = Math.max(8, Math.min(left, window.innerWidth - tw - 8));
      let top = rect.top - th - 10;
      if (top < 8) top = rect.bottom + 10; // flip below when there is no room above
      tip.style.left = left + 'px';
      tip.style.top = top + 'px';
    }

    function hide() {
      tip.classList.remove('visible');
    }

    document.addEventListener('mouseover', (e) => {
      const target = e.target.closest && e.target.closest('.tip');
      if (target) show(target);
    });
    document.addEventListener('mouseout', (e) => {
      const target = e.target.closest && e.target.closest('.tip');
      if (target) hide();
    });
    document.addEventListener('focusin', (e) => {
      const target = e.target.closest && e.target.closest('.tip');
      if (target) show(target);
    });
    document.addEventListener('focusout', hide);
    window.addEventListener('scroll', hide, { passive: true });
  }

  /* ---------- Navigation ---------- */

  function initNav() {
    const header = document.querySelector('.site-header');
    const toggle = document.getElementById('nav-toggle');
    const links = document.getElementById('nav-links');

    function setMenu(open) {
      links.classList.toggle('open', open);
      toggle.setAttribute('aria-expanded', String(open));
      toggle.setAttribute('aria-label', open ? 'Close navigation menu' : 'Open navigation menu');
      toggle.querySelector('use').setAttribute('href', open ? '#i-x' : '#i-menu');
    }

    toggle.addEventListener('click', () => setMenu(!links.classList.contains('open')));
    links.addEventListener('click', (e) => {
      if (e.target.closest('a')) setMenu(false);
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') setMenu(false);
    });

    // Add a shadow to the header once the page is scrolled
    const onScroll = () => header.classList.toggle('scrolled', window.scrollY > 10);
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();

    // Highlight the nav link for the section currently in view
    const navLinks = Array.from(links.querySelectorAll('a[href^="#"]'));
    const sections = navLinks
      .map((a) => document.getElementById(a.getAttribute('href').slice(1)))
      .filter(Boolean);
    if ('IntersectionObserver' in window) {
      const observer = new IntersectionObserver((entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          navLinks.forEach((a) => {
            const active = a.getAttribute('href') === '#' + entry.target.id;
            a.classList.toggle('active', active);
            if (active) a.setAttribute('aria-current', 'true');
            else a.removeAttribute('aria-current');
          });
        });
      }, { rootMargin: '-45% 0px -50% 0px' });
      sections.forEach((s) => observer.observe(s));
    }
  }

  /* ---------- Boot ---------- */

  // Shared helpers used by the feature modules at runtime.
  window.SecurePassUI = { el, icon, toast, copyText };

  document.addEventListener('DOMContentLoaded', () => {
    const year = document.getElementById('year');
    if (year) year.textContent = String(new Date().getFullYear());

    initNav();
    initTooltips();
    PasswordChecker.init();
    PasswordGenerator.init();
    Entropy.initExplorer();
  });
})();

/**
 * PassAudit — JavaScript Engine Port & WebAssembly Auto-Loader
 * Exact 1:1 port of engine.cpp (Password, PatternDetector, PasswordAnalyzer, SecurityAuditor).
 * Automatically upgrades to compiled C++ WebAssembly (engine_wasm.js) when available.
 * Zero network calls for passwords, zero storage, 100% in-memory offline execution.
 */
(function (global) {
  'use strict';

  const COMMON_LIST = [
    '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234567', '111111',
    '123123', 'abc123', 'password1', 'qwerty123', 'iloveyou', 'admin', 'welcome', 'monkey',
    'login', 'letmein', 'master', 'hello', 'sunshine', 'princess', 'football', 'dragon', '1q2w3e4r'
  ];

  const DICT_WORDS = [
    'password', 'qwerty', 'iloveyou', 'admin', 'welcome', 'monkey', 'login', 'letmein',
    'master', 'hello', 'sunshine', 'princess', 'football', 'dragon',
    'summer', 'winter', 'spring', 'secret', 'shadow', 'freedom'
  ];

  const KEYBOARD_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
  const KEYBOARD_ROWS_REV = KEYBOARD_ROWS.map((r) => r.split('').reverse().join(''));

  const LEET_MAP = {
    '@': 'a',
    '4': 'a',
    '0': 'o',
    '3': 'e',
    '5': 's',
    '$': 's',
    '7': 't',
    '!': 'i',
    '1': 'l'
  };

  class Password {
    constructor(input) {
      this.raw = typeof input === 'string' ? input : '';
      this.hasLower = false;
      this.hasUpper = false;
      this.hasDigit = false;
      this.hasSpecial = false;

      const seen = new Set();
      let lower = '';
      let leet = '';

      for (let i = 0; i < this.raw.length; i++) {
        const ch = this.raw[i];
        const code = this.raw.charCodeAt(i);
        seen.add(ch);

        if (code >= 97 && code <= 122) this.hasLower = true;
        else if (code >= 65 && code <= 90) this.hasUpper = true;
        else if (code >= 48 && code <= 57) this.hasDigit = true;
        else this.hasSpecial = true;

        const lc = (code >= 65 && code <= 90) ? String.fromCharCode(code + 32) : ch;
        lower += lc;
        leet += LEET_MAP[lc] || lc;
      }

      this.lower = lower;
      this.leet = leet;
      this.distinct = seen.size;
      this.pool =
        (this.hasLower ? 26 : 0) +
        (this.hasUpper ? 26 : 0) +
        (this.hasDigit ? 10 : 0) +
        (this.hasSpecial ? 32 : 0);
    }

    get length() {
      return this.raw.length;
    }
  }

  class PatternDetector {
    detect(pw) {
      return {
        sequence: this.hasSequence(pw.lower),
        repeat: this.hasRepeat(pw.raw),
        keyboard: this.hasKeyboard(pw.lower),
        yearLike: this.hasYear(pw.raw),
        common: this.isCommon(pw.lower, pw.leet),
        dictWord: this.hasDictWord(pw.leet)
      };
    }

    isAlphaCode(c) {
      return c >= 97 && c <= 122;
    }

    isDigitCode(c) {
      return c >= 48 && c <= 57;
    }

    hasSequence(s) {
      for (let i = 0; i + 2 < s.length; i++) {
        const a = s.charCodeAt(i);
        const b = s.charCodeAt(i + 1);
        const c = s.charCodeAt(i + 2);
        const sameKind =
          (this.isAlphaCode(a) && this.isAlphaCode(b) && this.isAlphaCode(c)) ||
          (this.isDigitCode(a) && this.isDigitCode(b) && this.isDigitCode(c));
        if (sameKind && ((b === a + 1 && c === b + 1) || (b + 1 === a && c + 1 === b))) {
          return true;
        }
      }
      return false;
    }

    hasRepeat(s) {
      for (let i = 0; i + 2 < s.length; i++) {
        if (s[i] === s[i + 1] && s[i + 1] === s[i + 2]) return true;
      }
      return false;
    }

    hasKeyboard(s) {
      for (let r = 0; r < KEYBOARD_ROWS.length; r++) {
        const row = KEYBOARD_ROWS[r];
        const rev = KEYBOARD_ROWS_REV[r];
        for (let i = 0; i + 4 <= s.length; i++) {
          const sub = s.slice(i, i + 4);
          if (row.indexOf(sub) !== -1 || rev.indexOf(sub) !== -1) return true;
        }
      }
      return false;
    }

    hasYear(s) {
      for (let i = 0; i + 3 < s.length; i++) {
        if ((s[i] === '1' && s[i + 1] === '9') || (s[i] === '2' && s[i + 1] === '0')) {
          const c2 = s.charCodeAt(i + 2);
          const c3 = s.charCodeAt(i + 3);
          if (this.isDigitCode(c2) && this.isDigitCode(c3)) return true;
        }
      }
      return false;
    }

    isCommon(lower, leet) {
      for (let i = 0; i < COMMON_LIST.length; i++) {
        const w = COMMON_LIST[i];
        if (lower === w || leet === w) return true;
      }
      return false;
    }

    hasDictWord(leet) {
      for (let i = 0; i < DICT_WORDS.length; i++) {
        if (leet.indexOf(DICT_WORDS[i]) !== -1) return true;
      }
      return false;
    }

    /**
     * Locates exact character spans for visual highlighting in the UI.
     * Uses identical detection rules as detect() without altering scoring.
     */
    findSpans(input) {
      const pw = new Password(input);
      const spans = [];
      const s = pw.lower;
      const raw = pw.raw;

      // Sequential spans (merge consecutive runs >= 3)
      let i = 0;
      while (i + 2 < s.length) {
        const a = s.charCodeAt(i);
        const b = s.charCodeAt(i + 1);
        const c = s.charCodeAt(i + 2);
        const alphaRun = this.isAlphaCode(a) && this.isAlphaCode(b) && this.isAlphaCode(c);
        const digitRun = this.isDigitCode(a) && this.isDigitCode(b) && this.isDigitCode(c);
        const dir = (b === a + 1 && c === b + 1) ? 1 : (b + 1 === a && c + 1 === b) ? -1 : 0;
        if ((alphaRun || digitRun) && dir !== 0) {
          let end = i + 3;
          while (end < s.length) {
            const prev = s.charCodeAt(end - 1);
            const cur = s.charCodeAt(end);
            const okKind = alphaRun ? this.isAlphaCode(cur) : this.isDigitCode(cur);
            if (okKind && cur === prev + dir) end++;
            else break;
          }
          spans.push({ start: i, end, type: 'sequence', label: 'Sequential pattern' });
          i = end;
        } else {
          i++;
        }
      }

      // Repeated character spans (3+ identical)
      i = 0;
      while (i + 2 < raw.length) {
        if (raw[i] === raw[i + 1] && raw[i + 1] === raw[i + 2]) {
          let end = i + 3;
          while (end < raw.length && raw[end] === raw[i]) end++;
          spans.push({ start: i, end, type: 'repeat', label: 'Repeated characters' });
          i = end;
        } else {
          i++;
        }
      }

      // Keyboard spans (4+ contiguous letter-row characters)
      for (let idx = 0; idx + 4 <= s.length; idx++) {
        let bestLen = 0;
        for (let r = 0; r < KEYBOARD_ROWS.length; r++) {
          const row = KEYBOARD_ROWS[r];
          const rev = KEYBOARD_ROWS_REV[r];
          for (let len = 4; idx + len <= s.length; len++) {
            const sub = s.slice(idx, idx + len);
            if (row.indexOf(sub) !== -1 || rev.indexOf(sub) !== -1) {
              if (len > bestLen) bestLen = len;
            } else {
              break;
            }
          }
        }
        if (bestLen >= 4) {
          spans.push({ start: idx, end: idx + bestLen, type: 'keyboard', label: 'Keyboard pattern' });
          idx += bestLen - 1;
        }
      }

      // Year-like spans (19xx / 20xx)
      for (let idx = 0; idx + 3 < raw.length; idx++) {
        if ((raw[idx] === '1' && raw[idx + 1] === '9') || (raw[idx] === '2' && raw[idx + 1] === '0')) {
          if (this.isDigitCode(raw.charCodeAt(idx + 2)) && this.isDigitCode(raw.charCodeAt(idx + 3))) {
            spans.push({ start: idx, end: idx + 4, type: 'year', label: 'Year-like pattern' });
            idx += 3;
          }
        }
      }

      // Dictionary word spans (on leet-normalized 1:1 char-aligned string)
      for (let wIdx = 0; wIdx < DICT_WORDS.length; wIdx++) {
        const word = DICT_WORDS[wIdx];
        let pos = pw.leet.indexOf(word);
        while (pos !== -1) {
          spans.push({
            start: pos,
            end: pos + word.length,
            type: 'dict',
            label: 'Dictionary word (' + word + ')'
          });
          pos = pw.leet.indexOf(word, pos + 1);
        }
      }

      return spans;
    }
  }

  class PasswordAnalyzer {
    analyze(pw, f) {
      if (pw.length === 0 || pw.pool === 0) {
        return {
          entropy: 0,
          crackSeconds: 0,
          lenPts: 0,
          varPts: 0,
          entPts: 0,
          patPts: 0,
          score: 0,
          category: 'Very Weak'
        };
      }

      const entropy = pw.length * Math.log2(pw.pool);
      const lenPts = Math.round((Math.min(pw.length, 16) * 30) / 16);
      const varPts =
        (pw.hasLower ? 5 : 0) +
        (pw.hasUpper ? 5 : 0) +
        (pw.hasDigit ? 5 : 0) +
        (pw.hasSpecial ? 10 : 0);
      const entPts = Math.round((Math.min(entropy, 80) / 80) * 25);
      const penalty =
        (f.sequence ? 8 : 0) +
        (f.keyboard ? 8 : 0) +
        (f.repeat ? 6 : 0) +
        (f.yearLike ? 4 : 0) +
        (f.dictWord ? 8 : 0);
      const patPts = Math.max(0, 20 - penalty);

      let score = lenPts + varPts + entPts + patPts;
      if (f.common) score = Math.min(score, 10);
      if (pw.distinct <= 2) score = Math.min(score, 15);

      const category =
        score <= 24 ? 'Very Weak' :
        score <= 44 ? 'Weak' :
        score <= 64 ? 'Moderate' :
        score <= 84 ? 'Strong' : 'Very Strong';

      const crackSeconds = entropy > 340 ? 1e100 : Math.pow(2, entropy - 1) / 1e10;

      return { entropy, crackSeconds, lenPts, varPts, entPts, patPts, score, category };
    }
  }

  class SecurityAuditor {
    constructor() {
      this.detector = new PatternDetector();
      this.analyzer = new PasswordAnalyzer();
    }

    audit(input) {
      const pw = new Password(input);
      const f = this.detector.detect(pw);
      const r = this.analyzer.analyze(pw, f);

      const findings = [];
      const recommendations = [];
      const add = (cond, msg, rec) => {
        if (cond) {
          findings.push(msg);
          recommendations.push(rec);
        }
      };

      add(pw.length < 8, 'Length below 8', 'Use at least 12 characters; longer passphrases dramatically resist cracking.');
      add(!pw.hasUpper, 'No uppercase', 'Add uppercase letters (A-Z) to expand the character pool.');
      add(!pw.hasLower, 'No lowercase', 'Add lowercase letters (a-z) to expand the character pool.');
      add(!pw.hasDigit, 'No digit', 'Include numeric digits (0-9) to increase complexity.');
      add(!pw.hasSpecial, 'No special character', 'Add special symbols (such as !, #, $, %) for maximum pool size.');
      add(f.sequence, 'Sequential pattern', "Avoid sequential runs like 'abc', '123', or '321'.");
      add(f.keyboard, 'Keyboard pattern', "Avoid adjacent keyboard walks like 'qwerty' or 'asdf'.");
      add(f.repeat, 'Repeated characters', 'Avoid repeating the same character three or more times in a row.');
      add(f.yearLike, 'Year-like pattern', 'Avoid predictable four-digit years such as 19xx or 20xx.');
      add(f.dictWord, 'Dictionary word embedded', 'Avoid recognizable dictionary words, even with leetspeak substitutions.');
      add(f.common, 'In common list', 'This password appears in common breach lists; replace it immediately.');
      add(pw.distinct <= 2, 'Very low character diversity', 'Use more than two distinct characters across your password.');

      if (findings.length === 0) {
        findings.push('No issues found');
        recommendations.push('Strong structure detected. Keep this password unique per account and store it in a password manager.');
      }

      return {
        length: pw.length,
        classes: {
          lower: pw.hasLower,
          upper: pw.hasUpper,
          digit: pw.hasDigit,
          special: pw.hasSpecial
        },
        pool: pw.pool,
        entropy: Math.round(r.entropy * 10) / 10,
        points: {
          length: r.lenPts,
          variety: r.varPts,
          entropy: r.entPts,
          pattern: r.patPts
        },
        score: r.score,
        category: r.category,
        crackSeconds: r.crackSeconds,
        findings,
        recommendations
      };
    }

    auditJson(input) {
      return JSON.stringify(this.audit(input));
    }
  }

  const jsAuditor = new SecurityAuditor();
  const spanDetector = new PatternDetector();

  let activeMode = 'js';
  let wasmAnalyzeFn = null;
  const listeners = [];

  function notifyEngineChange() {
    listeners.forEach((cb) => {
      try { cb(activeMode); } catch (_) { /* no-op */ }
    });
  }

  /**
   * Auto-detects compiled Emscripten WASM (./engine_wasm.js).
   * Falls back seamlessly to the identical JS port when WASM is not yet built.
   */
  async function initWasmIfPresent() {
    if (typeof fetch !== 'function' || typeof document === 'undefined') return 'js';
    try {
      const resp = await fetch('./engine_wasm.js', { method: 'GET', cache: 'no-store' });
      const contentType = (resp.headers.get('content-type') || '').toLowerCase();
      if (!resp.ok || contentType.indexOf('html') !== -1) {
        return 'js';
      }
      const scriptText = await resp.text();
      if (scriptText.trim().startsWith('<')) {
        return 'js';
      }
      await new Promise((resolve, reject) => {
        const script = document.createElement('script');
        script.src = './engine_wasm.js';
        script.async = true;
        script.onload = resolve;
        script.onerror = reject;
        document.head.appendChild(script);
      });
      if (typeof global.createPassAuditWasm === 'function') {
        const mod = await global.createPassAuditWasm();
        wasmAnalyzeFn = mod.cwrap('analyze', 'string', ['string']);
        const probe = JSON.parse(wasmAnalyzeFn('123456'));
        if (probe && probe.score === 10) {
          activeMode = 'wasm';
          notifyEngineChange();
          return 'wasm';
        }
      }
    } catch (_) {
      // Remain cleanly on JS fallback
    }
    return 'js';
  }

  function analyzeRawJson(pw) {
    const str = typeof pw === 'string' ? pw : '';
    if (activeMode === 'wasm' && wasmAnalyzeFn) {
      return wasmAnalyzeFn(str);
    }
    return jsAuditor.auditJson(str);
  }

  function analyze(pw) {
    const str = typeof pw === 'string' ? pw : '';
    if (activeMode === 'wasm' && wasmAnalyzeFn) {
      return JSON.parse(wasmAnalyzeFn(str));
    }
    return jsAuditor.audit(str);
  }

  function getPatternSpans(pw) {
    return spanDetector.findSpans(typeof pw === 'string' ? pw : '');
  }

  function getEngineMode() {
    return activeMode;
  }

  function getEngineLabel() {
    return activeMode === 'wasm' ? 'Engine: C++ (WASM)' : 'Engine: JS fallback';
  }

  function onEngineChange(cb) {
    if (typeof cb === 'function') listeners.push(cb);
  }

  const api = {
    Password,
    PatternDetector,
    PasswordAnalyzer,
    SecurityAuditor,
    analyze,
    analyzeRawJson,
    getPatternSpans,
    getEngineMode,
    getEngineLabel,
    onEngineChange,
    initWasmIfPresent
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  global.PassAuditEngine = api;
})(typeof window !== 'undefined' ? window : globalThis);

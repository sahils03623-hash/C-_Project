/**
 * PassAudit — Interactive Dashboard Controller
 * Pure Vanilla JavaScript (zero frameworks, zero external requests, zero password persistence).
 */
(function () {
  'use strict';

  const Engine = window.PassAuditEngine;
  if (!Engine) return;

  const CATEGORY_META = {
    'Very Weak': {
      color: '#D64545',
      badgeClass: 'cat-very-weak',
      policy: 'Reject'
    },
    Weak: {
      color: '#E8803A',
      badgeClass: 'cat-weak',
      policy: 'Reject / discourage'
    },
    Moderate: {
      color: '#E5B83A',
      badgeClass: 'cat-moderate',
      policy: 'Accept with warning'
    },
    Strong: {
      color: '#3FA36B',
      badgeClass: 'cat-strong',
      policy: 'Accept'
    },
    'Very Strong': {
      color: '#2E8B9E',
      badgeClass: 'cat-very-strong',
      policy: 'Accept'
    }
  };

  const CATEGORY_ORDER = ['Very Weak', 'Weak', 'Moderate', 'Strong', 'Very Strong'];

  const ACCEPTANCE_CASES = [
    { pw: '123456', expectedLength: 6, expectedEntropy: 19.9, expectedScore: 10, expectedCategory: 'Very Weak' },
    { pw: 'password', expectedLength: 8, expectedEntropy: 37.6, expectedScore: 10, expectedCategory: 'Very Weak' },
    { pw: 'Password1', expectedLength: 9, expectedEntropy: 53.6, expectedScore: 10, expectedCategory: 'Very Weak' },
    { pw: 'qwerty123', expectedLength: 9, expectedEntropy: 46.5, expectedScore: 10, expectedCategory: 'Very Weak' },
    { pw: 'aaaaaaaa', expectedLength: 8, expectedEntropy: 37.6, expectedScore: 15, expectedCategory: 'Very Weak' },
    { pw: 'Summer2024', expectedLength: 10, expectedEntropy: 59.5, expectedScore: 61, expectedCategory: 'Moderate' },
    {
      pw: 'Welcome@2026',
      expectedLength: 12,
      expectedEntropy: 78.7,
      expectedScore: 81,
      expectedCategory: 'Moderate',
      knownLimitation: true
    },
    { pw: 'Tr0ub4dor&3', expectedLength: 11, expectedEntropy: 72.1, expectedScore: 89, expectedCategory: 'Very Strong' },
    { pw: 'Mj7$kQ2!vLp9', expectedLength: 12, expectedEntropy: 78.7, expectedScore: 93, expectedCategory: 'Very Strong' },
    { pw: 'Blue#Tiger!Runs_47Fast', expectedLength: 22, expectedEntropy: 144.2, expectedScore: 100, expectedCategory: 'Very Strong' }
  ];

  const SAMPLE_BATCH_PASSWORDS = [
    '123456',
    'password',
    'Password1',
    'qwerty123',
    'aaaaaaaa',
    'abc12345',
    'Winter2023',
    'Summer2024',
    'Welcome@2026',
    'Tr0ub4dor&3',
    'Mj7$kQ2!vLp9',
    'Blue#Tiger!Runs_47Fast'
  ];

  const PATTERN_STYLES = {
    sequence: { cls: 'pat-sequence', color: '#D64545', label: 'Sequential run' },
    keyboard: { cls: 'pat-keyboard', color: '#E8803A', label: 'Keyboard walk' },
    repeat: { cls: 'pat-repeat', color: '#9333EA', label: 'Repeated chars' },
    year: { cls: 'pat-year', color: '#E5B83A', label: 'Year-like (19xx/20xx)' },
    dict: { cls: 'pat-dict', color: '#2E8B9E', label: 'Dictionary word' }
  };

  const GAUGE_ARC_LENGTH = Math.PI * 96; // 301.59289...

  // In-memory state only (never persisted)
  const state = {
    page: 'analyzer',
    theme: 'light',
    passwordVisible: false,
    lastAudit: null,
    batchRows: [],
    batchFilter: 'all',
    batchSort: 'index-asc'
  };

  // =========================================================================
  // Formatting & Pure Helpers
  // =========================================================================

  function formatCrackTime(seconds) {
    if (!Number.isFinite(seconds) || seconds < 0) return '> 10^6 years';
    if (seconds < 1) return 'Instant';
    if (seconds < 60) {
      const s = Math.round(seconds);
      return s === 1 ? '1 second' : s + ' seconds';
    }
    const minutes = seconds / 60;
    if (minutes < 60) {
      const m = Math.round(minutes);
      return m === 1 ? '1 minute' : m + ' minutes';
    }
    const hours = minutes / 60;
    if (hours < 24) {
      const h = Math.round(hours);
      return h === 1 ? '1 hour' : h + ' hours';
    }
    const days = hours / 24;
    if (days < 365.25) {
      const d = Math.round(days);
      return d === 1 ? '1 day' : d + ' days';
    }
    const years = days / 365.25;
    if (years > 1e6) return '> 10^6 years';
    if (years >= 1000) {
      return Math.round(years).toLocaleString('en-US') + ' years';
    }
    if (years >= 10) {
      return Math.round(years) + ' years';
    }
    return years.toFixed(1) + ' years';
  }

  function maskPassword(len) {
    return '*'.repeat(Math.max(1, len));
  }

  function getFindingSeverity(finding) {
    if (finding === 'No issues found') return 'sev-ok';
    if (finding === 'In common list' || finding === 'Very low character diversity' || finding === 'Length below 8') {
      return 'sev-critical';
    }
    if (
      finding === 'Sequential pattern' ||
      finding === 'Keyboard pattern' ||
      finding === 'Repeated characters' ||
      finding === 'Dictionary word embedded' ||
      finding === 'Year-like pattern'
    ) {
      return 'sev-warning';
    }
    return 'sev-info';
  }

  function escapeCsvCell(val) {
    const s = String(val);
    if (s.indexOf(',') !== -1 || s.indexOf('"') !== -1 || s.indexOf('\n') !== -1) {
      return '"' + s.replace(/"/g, '""') + '"';
    }
    return s;
  }

  function triggerDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // =========================================================================
  // Theme & Navigation
  // =========================================================================

  const SUN_SVG =
    '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>';

  const MOON_SVG =
    '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';

  function applyTheme(nextTheme) {
    state.theme = nextTheme === 'dark' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', state.theme);
    const isDark = state.theme === 'dark';

    const toggleBtn = document.getElementById('themeToggleBtn');
    const toggleLabel = document.getElementById('themeToggleLabel');
    if (toggleBtn) toggleBtn.setAttribute('aria-pressed', String(isDark));
    if (toggleLabel) toggleLabel.textContent = isDark ? 'Light mode' : 'Dark mode';

    document.querySelectorAll('.theme-icon-slot').forEach((slot) => {
      slot.innerHTML = isDark ? SUN_SVG : MOON_SVG;
    });
  }

  function closeMobileSidebar() {
    const sidebar = document.getElementById('sidebar');
    const overlay = document.getElementById('sidebarOverlay');
    const menuBtn = document.getElementById('mobileMenuBtn');
    if (sidebar) sidebar.classList.remove('is-open');
    if (overlay) overlay.hidden = true;
    if (menuBtn) menuBtn.setAttribute('aria-expanded', 'false');
  }

  function switchPage(pageId) {
    state.page = pageId;
    document.querySelectorAll('.nav-item').forEach((btn) => {
      const active = btn.dataset.page === pageId;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    document.querySelectorAll('.page-section').forEach((sec) => {
      const active = sec.id === 'page-' + pageId;
      sec.classList.toggle('is-active', active);
      sec.hidden = !active;
    });
    closeMobileSidebar();
    if (pageId === 'tests') {
      runAcceptanceTests();
    }
  }

  function updateEngineBadges() {
    const label = Engine.getEngineLabel();
    const isWasm = Engine.getEngineMode() === 'wasm';
    const badge = document.getElementById('engineBadge');
    if (badge) {
      badge.textContent = label;
      badge.classList.toggle('is-wasm', isWasm);
    }
    const testEngVal = document.getElementById('testEngineValue');
    if (testEngVal) {
      testEngVal.textContent = isWasm ? 'C++ (WASM)' : 'JS fallback';
    }
  }

  // =========================================================================
  // Page 1: Analyzer
  // =========================================================================

  function setPasswordVisibility(visible) {
    state.passwordVisible = Boolean(visible);
    const input = document.getElementById('passwordInput');
    const btn = document.getElementById('toggleVisibilityBtn');
    const text = document.getElementById('toggleVisibilityText');
    const patternBtn = document.getElementById('patternRevealBtn');

    if (input) input.type = state.passwordVisible ? 'text' : 'password';
    if (btn) {
      btn.setAttribute('aria-pressed', String(state.passwordVisible));
      btn.setAttribute('aria-label', state.passwordVisible ? 'Hide password' : 'Show password');
    }
    if (text) text.textContent = state.passwordVisible ? 'Hide' : 'Show';
    if (patternBtn) {
      patternBtn.textContent = state.passwordVisible ? 'Mask characters' : 'Reveal characters';
    }

    if (input && input.value.length > 0) {
      renderPatternHighlight(input.value);
    }
  }

  function renderPatternHighlight(pw) {
    const box = document.getElementById('patternHighlightBox');
    const legend = document.getElementById('patternLegend');
    if (!box || !legend) return;

    const spans = Engine.getPatternSpans(pw);
    const charMeta = new Array(pw.length).fill(null);

    // Priority order so most specific structural weakness shows cleanly when overlapping
    const priority = { sequence: 1, keyboard: 2, repeat: 3, year: 4, dict: 5 };
    spans.sort((a, b) => (priority[a.type] || 9) - (priority[b.type] || 9));

    const detectedTypes = new Set();
    for (let s = 0; s < spans.length; s++) {
      const sp = spans[s];
      detectedTypes.add(sp.type);
      for (let i = sp.start; i < sp.end && i < pw.length; i++) {
        if (!charMeta[i]) {
          charMeta[i] = { type: sp.type, labels: [sp.label] };
        } else if (charMeta[i].labels.indexOf(sp.label) === -1) {
          charMeta[i].labels.push(sp.label);
        }
      }
    }

    box.textContent = '';
    const frag = document.createDocumentFragment();
    for (let i = 0; i < pw.length; i++) {
      const span = document.createElement('span');
      span.className = 'pw-char';
      span.textContent = state.passwordVisible ? pw[i] : '•';
      if (charMeta[i]) {
        const style = PATTERN_STYLES[charMeta[i].type];
        if (style) span.classList.add(style.cls);
        span.title = charMeta[i].labels.join(' · ');
      }
      frag.appendChild(span);
    }
    box.appendChild(frag);

    legend.textContent = '';
    if (detectedTypes.size === 0) {
      const cleanNote = document.createElement('span');
      cleanNote.className = 'muted-text';
      cleanNote.textContent = 'No sequential, keyboard, repeat, year, or embedded dictionary patterns underlined.';
      legend.appendChild(cleanNote);
    } else {
      Object.keys(PATTERN_STYLES).forEach((key) => {
        if (!detectedTypes.has(key)) return;
        const item = document.createElement('span');
        item.className = 'legend-item';
        const swatch = document.createElement('span');
        swatch.className = 'legend-swatch';
        swatch.style.backgroundColor = PATTERN_STYLES[key].color;
        const label = document.createElement('span');
        label.textContent = PATTERN_STYLES[key].label;
        item.appendChild(swatch);
        item.appendChild(label);
        legend.appendChild(item);
      });
    }
  }

  function renderAnalyzer(pw) {
    const emptyState = document.getElementById('analyzerEmptyState');
    const resultsWrap = document.getElementById('analyzerResults');
    const copyBtn = document.getElementById('copySummaryBtn');

    if (!pw || pw.length === 0) {
      state.lastAudit = null;
      if (emptyState) emptyState.hidden = false;
      if (resultsWrap) resultsWrap.hidden = true;
      if (copyBtn) copyBtn.disabled = true;
      return;
    }

    const res = Engine.analyze(pw);
    state.lastAudit = res;

    if (emptyState) emptyState.hidden = true;
    if (resultsWrap) resultsWrap.hidden = false;
    if (copyBtn) copyBtn.disabled = false;

    const meta = CATEGORY_META[res.category] || CATEGORY_META['Very Weak'];

    // 1. Semicircle Gauge
    const arc = document.getElementById('gaugeArc');
    const scoreText = document.getElementById('gaugeScoreText');
    const catBadge = document.getElementById('gaugeCategoryBadge');
    const policyText = document.getElementById('gaugePolicyText');
    const capNotice = document.getElementById('capNotice');

    if (arc) {
      const clamped = Math.max(0, Math.min(100, res.score));
      const offset = GAUGE_ARC_LENGTH * (1 - clamped / 100);
      arc.setAttribute('stroke-dasharray', GAUGE_ARC_LENGTH.toFixed(2));
      arc.setAttribute('stroke-dashoffset', offset.toFixed(2));
      arc.style.stroke = meta.color;
    }
    if (scoreText) scoreText.textContent = String(res.score);
    if (catBadge) {
      catBadge.textContent = res.category;
      catBadge.className = 'category-badge ' + meta.badgeClass;
    }
    if (policyText) policyText.textContent = 'Policy: ' + meta.policy;

    const rawSum = res.points.length + res.points.variety + res.points.entropy + res.points.pattern;
    const rawSumText = document.getElementById('rawSumText');
    if (rawSumText) rawSumText.textContent = 'Raw sum: ' + rawSum + ' / 100';

    if (capNotice) {
      const isCommon = res.findings.indexOf('In common list') !== -1;
      const isLowDiv = res.findings.indexOf('Very low character diversity') !== -1;
      if (rawSum > res.score && (isCommon || isLowDiv)) {
        capNotice.hidden = false;
        capNotice.textContent = isCommon
          ? 'Hard cap applied: password matches common breach list (score capped at ≤ 10).'
          : 'Hard cap applied: at most 2 distinct characters detected (score capped at ≤ 15).';
      } else {
        capNotice.hidden = true;
      }
    }

    // 2. Breakdown Bars
    const updateBar = (labelId, barId, val, max) => {
      const lbl = document.getElementById(labelId);
      const bar = document.getElementById(barId);
      if (lbl) lbl.textContent = val + ' / ' + max;
      if (bar) {
        const pct = Math.max(0, Math.min(100, (val / max) * 100));
        bar.style.width = pct.toFixed(1) + '%';
        bar.style.backgroundColor = meta.color;
      }
    };
    updateBar('ptsLengthLabel', 'barLength', res.points.length, 30);
    updateBar('ptsVarietyLabel', 'barVariety', res.points.variety, 25);
    updateBar('ptsEntropyLabel', 'barEntropy', res.points.entropy, 25);
    updateBar('ptsPatternLabel', 'barPattern', res.points.pattern, 20);

    // 3. Stat Cards
    document.getElementById('statLength').textContent = String(res.length);
    document.getElementById('statEntropy').textContent = res.entropy.toFixed(1);
    document.getElementById('statPool').textContent = String(res.pool);
    document.getElementById('statCrackTime').textContent = formatCrackTime(res.crackSeconds);

    // 4. Character-Class Chips
    document.querySelectorAll('#classChips .class-chip').forEach((chip) => {
      const key = chip.dataset.class;
      const present = Boolean(res.classes[key]);
      chip.classList.toggle('is-present', present);
      const iconEl = chip.querySelector('.class-chip-state');
      if (iconEl) iconEl.textContent = present ? '✓' : '–';
    });

    // 5. Pattern Highlighting
    renderPatternHighlight(pw);

    // 6. Findings & Recommendations
    const findingsList = document.getElementById('findingsList');
    const findingsCountText = document.getElementById('findingsCountText');
    const issueCount =
      res.findings.length === 1 && res.findings[0] === 'No issues found' ? 0 : res.findings.length;
    if (findingsCountText) {
      findingsCountText.textContent = issueCount === 0 ? '0 issues' : issueCount + (issueCount === 1 ? ' issue' : ' issues');
    }

    if (findingsList) {
      findingsList.textContent = '';
      const frag = document.createDocumentFragment();
      res.findings.forEach((finding, idx) => {
        const row = document.createElement('div');
        row.className = 'finding-row';

        const chip = document.createElement('span');
        chip.className = 'finding-chip ' + getFindingSeverity(finding);
        chip.textContent = finding;

        const rec = document.createElement('div');
        rec.className = 'finding-rec';
        rec.textContent = res.recommendations[idx] || '';

        row.appendChild(chip);
        row.appendChild(rec);
        frag.appendChild(row);
      });
      findingsList.appendChild(frag);
    }
  }

  function copyAuditSummary() {
    if (!state.lastAudit) return;
    const r = state.lastAudit;
    const meta = CATEGORY_META[r.category] || CATEGORY_META['Very Weak'];
    const lines = [
      'PASSAUDIT SECURITY AUDIT SUMMARY',
      '==================================================',
      'Password (masked): ' + maskPassword(r.length),
      'Engine:            ' + Engine.getEngineLabel(),
      'Length:            ' + r.length + ' characters',
      'Character Pool:    ' + r.pool,
      'Entropy:           ' + r.entropy.toFixed(1) + ' bits',
      'Score:             ' + r.score + ' / 100 (' + r.category + ' — ' + meta.policy + ')',
      'Breakdown:         Length ' + r.points.length + '/30, Variety ' + r.points.variety + '/25, Entropy ' + r.points.entropy + '/25, Pattern ' + r.points.pattern + '/20',
      'Est. Crack Time:   ' + formatCrackTime(r.crackSeconds) + ' (estimate based on entropy; over-estimates human-chosen passwords)',
      '',
      'Findings & Recommendations:'
    ];
    r.findings.forEach((f, i) => {
      lines.push('- ' + f + ': ' + (r.recommendations[i] || ''));
    });

    const summaryText = lines.join('\n');
    const label = document.getElementById('copySummaryLabel');
    const markCopied = () => {
      if (!label) return;
      label.textContent = 'Copied summary';
      setTimeout(() => {
        label.textContent = 'Copy audit summary';
      }, 2000);
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(summaryText).then(markCopied).catch(() => fallbackCopy(summaryText, markCopied));
    } else {
      fallbackCopy(summaryText, markCopied);
    }
  }

  function fallbackCopy(text, onDone) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      if (onDone) onDone();
    } catch (_) {
      /* ignore */
    }
    document.body.removeChild(ta);
  }

  // =========================================================================
  // Page 2: Batch Audit
  // =========================================================================

  function parseBatchLines(text) {
    return text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
  }

  function updateBatchLineCounter() {
    const ta = document.getElementById('batchTextarea');
    const counter = document.getElementById('batchLineCounter');
    if (!ta || !counter) return;
    const count = parseBatchLines(ta.value).length;
    counter.textContent = count > 1000 ? count + ' lines (first 1,000 will be audited)' : count + (count === 1 ? ' line' : ' lines');
  }

  function runBatchAudit() {
    const ta = document.getElementById('batchTextarea');
    const notice = document.getElementById('batchNotice');
    if (!ta) return;

    const allLines = parseBatchLines(ta.value);
    if (allLines.length === 0) {
      state.batchRows = [];
      renderBatchResults();
      if (notice) notice.textContent = 'Please paste or upload at least one password.';
      return;
    }

    const capped = allLines.length > 1000;
    const lines = capped ? allLines.slice(0, 1000) : allLines;
    if (notice) {
      notice.textContent = capped
        ? 'Input exceeded 1,000 lines; audited the first 1,000 entries in memory.'
        : 'Audited ' + lines.length + ' passwords locally in memory (all masked below).';
    }

    // Store ONLY masked representations + audit metrics; drop plaintext immediately
    state.batchRows = lines.map((pw, idx) => {
      const r = Engine.analyze(pw);
      const isCommon = r.findings.indexOf('In common list') !== -1;
      const issueCount = r.findings.length === 1 && r.findings[0] === 'No issues found' ? 0 : r.findings.length;
      return {
        index: idx + 1,
        masked: maskPassword(r.length),
        length: r.length,
        pool: r.pool,
        entropy: r.entropy,
        score: r.score,
        category: r.category,
        crackSeconds: r.crackSeconds,
        crackLabel: formatCrackTime(r.crackSeconds),
        findings: r.findings,
        issueCount,
        isCommon,
        needsAttention: r.score < 45 || isCommon
      };
    });

    state.batchFilter = 'all';
    document.querySelectorAll('#batchFilterTabs .filter-tab').forEach((t) => {
      t.classList.toggle('is-active', t.dataset.filter === 'all');
    });
    renderBatchResults();
  }

  function renderBatchDonut(counts, total) {
    const svg = document.getElementById('batchDonutSvg');
    const legend = document.getElementById('batchDonutLegend');
    if (!svg || !legend) return;

    const r = 74;
    const cx = 110;
    const cy = 110;
    const circumference = 2 * Math.PI * r;

    let svgMarkup =
      '<circle cx="' + cx + '" cy="' + cy + '" r="' + r + '" fill="none" stroke="var(--surface-soft)" stroke-width="26"></circle>';

    let offsetAcc = 0;
    CATEGORY_ORDER.forEach((cat) => {
      const count = counts[cat] || 0;
      if (count <= 0 || total <= 0) return;
      const frac = count / total;
      const segLen = frac * circumference;
      const color = CATEGORY_META[cat].color;
      svgMarkup +=
        '<circle cx="' + cx + '" cy="' + cy + '" r="' + r +
        '" fill="none" stroke="' + color + '" stroke-width="26"' +
        ' stroke-dasharray="' + segLen.toFixed(2) + ' ' + circumference.toFixed(2) + '"' +
        ' stroke-dashoffset="' + (-offsetAcc).toFixed(2) + '"' +
        ' transform="rotate(-90 ' + cx + ' ' + cy + ')"></circle>';
      offsetAcc += segLen;
    });

    svgMarkup +=
      '<text x="' + cx + '" y="' + (cy - 4) + '" text-anchor="middle" class="gauge-score-num" style="font-size:30px">' + total + '</text>' +
      '<text x="' + cx + '" y="' + (cy + 18) + '" text-anchor="middle" class="gauge-score-sub">passwords</text>';
    svg.innerHTML = svgMarkup;

    legend.textContent = '';
    const frag = document.createDocumentFragment();
    CATEGORY_ORDER.forEach((cat) => {
      const count = counts[cat] || 0;
      const pct = total > 0 ? ((count / total) * 100).toFixed(1) : '0.0';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'donut-legend-row';
      btn.title = 'Filter table to ' + cat;
      btn.addEventListener('click', () => {
        state.batchFilter = cat;
        document.querySelectorAll('#batchFilterTabs .filter-tab').forEach((t) => {
          t.classList.toggle('is-active', t.dataset.filter === cat);
        });
        renderBatchTable();
      });

      const swatch = document.createElement('span');
      swatch.className = 'donut-swatch';
      swatch.style.backgroundColor = CATEGORY_META[cat].color;

      const name = document.createElement('span');
      name.style.fontWeight = '600';
      name.style.fontSize = '0.84rem';
      name.textContent = cat;

      const miniTrack = document.createElement('span');
      miniTrack.className = 'donut-bar-mini';
      const miniFill = document.createElement('span');
      miniFill.style.width = pct + '%';
      miniFill.style.backgroundColor = CATEGORY_META[cat].color;
      miniTrack.appendChild(miniFill);

      const stat = document.createElement('span');
      stat.className = 'mono-val';
      stat.style.fontSize = '0.8rem';
      stat.style.textAlign = 'right';
      stat.textContent = count + ' (' + pct + '%)';

      btn.appendChild(swatch);
      btn.appendChild(name);
      btn.appendChild(miniTrack);
      btn.appendChild(stat);
      frag.appendChild(btn);
    });
    legend.appendChild(frag);
  }

  function renderBatchTable() {
    const tbody = document.getElementById('batchTableBody');
    if (!tbody) return;

    let rows = state.batchRows.slice();
    if (state.batchFilter === 'attention') {
      rows = rows.filter((r) => r.needsAttention);
    } else if (state.batchFilter !== 'all') {
      rows = rows.filter((r) => r.category === state.batchFilter);
    }

    rows.sort((a, b) => {
      switch (state.batchSort) {
        case 'score-asc': return a.score - b.score || a.index - b.index;
        case 'score-desc': return b.score - a.score || a.index - b.index;
        case 'entropy-desc': return b.entropy - a.entropy || a.index - b.index;
        case 'length-desc': return b.length - a.length || a.index - b.index;
        case 'findings-desc': return b.issueCount - a.issueCount || a.index - b.index;
        default: return a.index - b.index;
      }
    });

    tbody.textContent = '';
    if (rows.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 9;
      td.className = 'muted-text';
      td.style.textAlign = 'center';
      td.style.padding = '24px';
      td.textContent = 'No rows match the selected filter.';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    const frag = document.createDocumentFragment();
    rows.forEach((row) => {
      const meta = CATEGORY_META[row.category] || CATEGORY_META['Very Weak'];
      const tr = document.createElement('tr');

      const tdIdx = document.createElement('td');
      tdIdx.className = 'col-num';
      tdIdx.textContent = String(row.index);

      const tdMask = document.createElement('td');
      tdMask.className = 'mono-val';
      tdMask.textContent = row.masked;

      const tdLen = document.createElement('td');
      tdLen.className = 'col-num';
      tdLen.textContent = String(row.length);

      const tdScore = document.createElement('td');
      const scoreWrap = document.createElement('div');
      scoreWrap.className = 'inline-score';
      const track = document.createElement('div');
      track.className = 'inline-score-track';
      const fill = document.createElement('div');
      fill.className = 'inline-score-fill';
      fill.style.width = row.score + '%';
      fill.style.backgroundColor = meta.color;
      track.appendChild(fill);
      const num = document.createElement('span');
      num.className = 'inline-score-num';
      num.textContent = String(row.score);
      scoreWrap.appendChild(track);
      scoreWrap.appendChild(num);
      tdScore.appendChild(scoreWrap);

      const tdCat = document.createElement('td');
      const badge = document.createElement('span');
      badge.className = 'category-badge ' + meta.badgeClass;
      badge.textContent = row.category;
      tdCat.appendChild(badge);

      const tdEnt = document.createElement('td');
      tdEnt.className = 'col-num';
      tdEnt.textContent = row.entropy.toFixed(1) + ' bits';

      const tdCrack = document.createElement('td');
      tdCrack.textContent = row.crackLabel;

      const tdFind = document.createElement('td');
      tdFind.className = 'col-num';
      tdFind.title = row.findings.join('; ');
      tdFind.textContent = String(row.issueCount);

      const tdStatus = document.createElement('td');
      const statusSpan = document.createElement('span');
      statusSpan.className = row.isCommon ? 'status-breached' : 'status-ok';
      statusSpan.textContent = row.isCommon ? 'BREACHED' : 'ok';
      tdStatus.appendChild(statusSpan);

      tr.appendChild(tdIdx);
      tr.appendChild(tdMask);
      tr.appendChild(tdLen);
      tr.appendChild(tdScore);
      tr.appendChild(tdCat);
      tr.appendChild(tdEnt);
      tr.appendChild(tdCrack);
      tr.appendChild(tdFind);
      tr.appendChild(tdStatus);
      frag.appendChild(tr);
    });
    tbody.appendChild(frag);
  }

  function renderBatchResults() {
    const empty = document.getElementById('batchEmptyState');
    const results = document.getElementById('batchResults');
    const exportTxtBtn = document.getElementById('exportTxtBtn');
    const exportCsvBtn = document.getElementById('exportCsvBtn');
    const printBtn = document.getElementById('printBatchBtn');

    const total = state.batchRows.length;
    const hasRows = total > 0;
    if (empty) empty.hidden = hasRows;
    if (results) results.hidden = !hasRows;
    if (exportTxtBtn) exportTxtBtn.disabled = !hasRows;
    if (exportCsvBtn) exportCsvBtn.disabled = !hasRows;
    if (printBtn) printBtn.disabled = !hasRows;

    if (!hasRows) return;

    let needsAttn = 0;
    let breached = 0;
    let scoreSum = 0;
    const counts = { 'Very Weak': 0, Weak: 0, Moderate: 0, Strong: 0, 'Very Strong': 0 };

    state.batchRows.forEach((r) => {
      scoreSum += r.score;
      if (r.needsAttention) needsAttn++;
      if (r.isCommon) breached++;
      counts[r.category] = (counts[r.category] || 0) + 1;
    });

    const avgScore = scoreSum / total;
    const attnPct = ((needsAttn / total) * 100).toFixed(1);

    document.getElementById('batchTotal').textContent = String(total);
    document.getElementById('batchNeedsAttn').textContent = String(needsAttn);
    document.getElementById('batchNeedsAttnPct').textContent = attnPct + '% (score < 45 or common)';
    document.getElementById('batchAvgScore').textContent = avgScore.toFixed(1);
    document.getElementById('batchBreachedCount').textContent = String(breached);

    renderBatchDonut(counts, total);
    renderBatchTable();
  }

  function exportAuditReportTxt() {
    if (state.batchRows.length === 0) return;
    const sep = '='.repeat(68);
    const lines = ['PASSWORD SECURITY AUDIT', sep];
    let needsAttn = 0;

    state.batchRows.forEach((r) => {
      if (r.needsAttention) needsAttn++;
      const stars = r.masked.length > 24 ? r.masked.slice(0, 21) + '...' : r.masked;
      const bits = (r.entropy.toFixed(1) + ' bits').padStart(11);
      const level = r.category.padEnd(13);
      const status = r.isCommon ? 'BREACHED' : 'ok';
      lines.push(stars.padEnd(26) + ' ' + bits + '   ' + level + ' ' + status);
    });

    lines.push(sep);
    lines.push('Needs attention: ' + needsAttn + ' of ' + state.batchRows.length);
    triggerDownload('audit_report.txt', lines.join('\n') + '\n', 'text/plain;charset=utf-8');
  }

  function exportAuditReportCsv() {
    if (state.batchRows.length === 0) return;
    const header = 'Index,MaskedPassword,Length,EntropyBits,PoolSize,Score,Category,CrackTime,FindingsCount,Status,Findings';
    const rows = state.batchRows.map((r) =>
      [
        r.index,
        r.masked,
        r.length,
        r.entropy.toFixed(1),
        r.pool,
        r.score,
        r.category,
        r.crackLabel,
        r.issueCount,
        r.isCommon ? 'BREACHED' : 'ok',
        r.findings.join('; ')
      ]
        .map(escapeCsvCell)
        .join(',')
    );
    triggerDownload('audit_report.csv', [header].concat(rows).join('\n') + '\n', 'text/csv;charset=utf-8');
  }

  // =========================================================================
  // Page 3: Test Suite
  // =========================================================================

  function runAcceptanceTests() {
    const tbody = document.getElementById('acceptanceTableBody');
    const summaryEl = document.getElementById('testSummaryRatio');
    if (!tbody) return;

    tbody.textContent = '';
    const frag = document.createDocumentFragment();
    let passed = 0;

    ACCEPTANCE_CASES.forEach((tc, idx) => {
      const actual = Engine.analyze(tc.pw);
      const catMatch = actual.category === tc.expectedCategory;
      const metricsMatch =
        actual.length === tc.expectedLength &&
        actual.entropy === tc.expectedEntropy &&
        actual.score === tc.expectedScore;
      const isPass = catMatch && metricsMatch;
      if (isPass) passed++;

      const expMeta = CATEGORY_META[tc.expectedCategory];
      const actMeta = CATEGORY_META[actual.category];

      const tr = document.createElement('tr');

      const tdIdx = document.createElement('td');
      tdIdx.className = 'col-num';
      tdIdx.textContent = String(idx + 1);

      const tdPw = document.createElement('td');
      tdPw.className = 'mono-val';
      tdPw.textContent = tc.pw;

      const tdLen = document.createElement('td');
      tdLen.className = 'col-num';
      tdLen.textContent = String(actual.length);

      const tdEnt = document.createElement('td');
      tdEnt.className = 'col-num';
      tdEnt.textContent = actual.entropy.toFixed(1);

      const tdScore = document.createElement('td');
      tdScore.className = 'col-num';
      tdScore.textContent = String(actual.score);

      const tdExp = document.createElement('td');
      const expBadge = document.createElement('span');
      expBadge.className = 'category-badge ' + expMeta.badgeClass;
      expBadge.textContent = tc.expectedCategory;
      tdExp.appendChild(expBadge);

      const tdAct = document.createElement('td');
      const actBadge = document.createElement('span');
      actBadge.className = 'category-badge ' + actMeta.badgeClass;
      actBadge.textContent = actual.category;
      tdAct.appendChild(actBadge);

      const tdRes = document.createElement('td');
      const resLabel = document.createElement('span');
      if (isPass) {
        resLabel.className = 'pass-label';
        resLabel.textContent = 'PASS';
      } else if (tc.knownLimitation && metricsMatch) {
        resLabel.className = 'fail-label';
        resLabel.textContent = 'FAIL · Known limitation';
      } else {
        resLabel.className = 'fail-label';
        resLabel.textContent = 'FAIL';
      }
      tdRes.appendChild(resLabel);

      tr.appendChild(tdIdx);
      tr.appendChild(tdPw);
      tr.appendChild(tdLen);
      tr.appendChild(tdEnt);
      tr.appendChild(tdScore);
      tr.appendChild(tdExp);
      tr.appendChild(tdAct);
      tr.appendChild(tdRes);
      frag.appendChild(tr);
    });

    tbody.appendChild(frag);
    const pct = Math.round((passed / ACCEPTANCE_CASES.length) * 100);
    if (summaryEl) {
      summaryEl.textContent = passed + '/' + ACCEPTANCE_CASES.length + ' (' + pct + '%)';
    }
  }

  function runBenchmark() {
    const btn = document.getElementById('runBenchmarkBtn');
    const out = document.getElementById('benchmarkOutput');
    if (!btn || !out) return;

    btn.disabled = true;
    btn.textContent = 'Running 100,000...';
    out.textContent = 'Executing 100,000 password analyses in memory...';

    // Yield one frame so the button loading label paints before the synchronous loop
    setTimeout(() => {
      const ITERATIONS = 100000;
      const inputs = ACCEPTANCE_CASES.map((c) => c.pw);
      const count = inputs.length;

      // Short warm-up
      for (let i = 0; i < 500; i++) Engine.analyze(inputs[i % count]);

      const t0 = performance.now();
      let checksum = 0;
      for (let i = 0; i < ITERATIONS; i++) {
        const res = Engine.analyze(inputs[i % count]);
        checksum += res.score;
      }
      const elapsedMs = performance.now() - t0;
      const avgMicros = (elapsedMs * 1000) / ITERATIONS;
      const throughput = Math.round(ITERATIONS / (elapsedMs / 1000));

      out.textContent = '';
      const grid = document.createElement('div');
      grid.className = 'bench-grid';
      grid.dataset.checksum = String(checksum);

      const metrics = [
        ['Average latency', avgMicros.toFixed(2) + ' µs / password'],
        ['Total time (100k)', elapsedMs.toFixed(1) + ' ms'],
        ['Throughput', throughput.toLocaleString('en-US') + ' analyses/sec'],
        ['Engine used', Engine.getEngineLabel()]
      ];

      metrics.forEach(([lbl, val]) => {
        const cell = document.createElement('div');
        const l = document.createElement('div');
        l.className = 'bench-metric-label';
        l.textContent = lbl;
        const v = document.createElement('div');
        v.className = 'bench-metric-value';
        v.textContent = val;
        cell.appendChild(l);
        cell.appendChild(v);
        grid.appendChild(cell);
      });

      out.appendChild(grid);
      btn.disabled = false;
      btn.textContent = 'Run 100,000 analyses';
    }, 30);
  }

  function runRobustnessTests() {
    const out = document.getElementById('robustnessOutput');
    const summaryVal = document.getElementById('robustnessSummaryVal');
    if (!out) return;

    const str259 = 'Ab3$'.repeat(64) + 'Xy9'; // 256 + 3 = 259 chars
    const cases = [
      {
        name: 'Empty string (0 chars)',
        input: '',
        verify: (r) => r.length === 0 && r.score === 0 && Number.isFinite(r.entropy) && Number.isFinite(r.crackSeconds)
      },
      {
        name: '259-character string',
        input: str259,
        verify: (r) =>
          r.length === 259 &&
          r.score >= 0 &&
          r.score <= 100 &&
          Number.isFinite(r.entropy) &&
          Number.isFinite(r.crackSeconds) &&
          formatCrackTime(r.crackSeconds) === '> 10^6 years'
      },
      {
        name: 'JSON-special symbols ("\\/\')',
        input: 'Q"w\\e/r\'9!zX',
        verify: (r) => r.length === 12 && r.score >= 0 && r.score <= 100
      }
    ];

    let allPass = true;
    out.textContent = '';
    const list = document.createElement('div');
    list.className = 'robust-list';

    cases.forEach((c) => {
      let ok = false;
      let detail = '';
      try {
        const rawJson = Engine.analyzeRawJson(c.input);
        const parsed = JSON.parse(rawJson);
        ok = Boolean(c.verify(parsed));
        detail =
          'len=' + parsed.length +
          ' · score=' + parsed.score +
          ' · entropy=' + parsed.entropy.toFixed(1) +
          ' · crack=' + formatCrackTime(parsed.crackSeconds);
      } catch (err) {
        ok = false;
        detail = 'Error: ' + (err && err.message ? err.message : String(err));
      }
      if (!ok) allPass = false;

      const row = document.createElement('div');
      row.className = 'robust-row';
      const info = document.createElement('div');
      const title = document.createElement('div');
      title.style.fontWeight = '600';
      title.textContent = c.name;
      const sub = document.createElement('div');
      sub.className = 'muted-mono';
      sub.textContent = detail;
      info.appendChild(title);
      info.appendChild(sub);

      const badge = document.createElement('span');
      badge.className = ok ? 'pass-label' : 'fail-label';
      badge.textContent = ok ? 'PASS' : 'FAIL';

      row.appendChild(info);
      row.appendChild(badge);
      list.appendChild(row);
    });

    out.appendChild(list);
    if (summaryVal) {
      summaryVal.textContent = allPass ? '3/3 Passed' : 'Failed';
    }
  }

  // =========================================================================
  // Event Wiring & Bootstrap
  // =========================================================================

  function bindEvents() {
    // Navigation
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => switchPage(btn.dataset.page));
    });

    // Mobile drawer
    const mobileMenuBtn = document.getElementById('mobileMenuBtn');
    const sidebar = document.getElementById('sidebar');
    const overlay = document.getElementById('sidebarOverlay');
    if (mobileMenuBtn && sidebar && overlay) {
      mobileMenuBtn.addEventListener('click', () => {
        const opening = !sidebar.classList.contains('is-open');
        sidebar.classList.toggle('is-open', opening);
        overlay.hidden = !opening;
        mobileMenuBtn.setAttribute('aria-expanded', String(opening));
      });
      overlay.addEventListener('click', closeMobileSidebar);
    }

    // Theme toggle (desktop + mobile)
    const toggleTheme = () => applyTheme(state.theme === 'dark' ? 'light' : 'dark');
    const themeBtn = document.getElementById('themeToggleBtn');
    const mobileThemeBtn = document.getElementById('mobileThemeBtn');
    if (themeBtn) themeBtn.addEventListener('click', toggleTheme);
    if (mobileThemeBtn) mobileThemeBtn.addEventListener('click', toggleTheme);

    // Page 1: Analyzer
    const pwInput = document.getElementById('passwordInput');
    if (pwInput) {
      pwInput.addEventListener('input', () => renderAnalyzer(pwInput.value));
    }

    const toggleVisBtn = document.getElementById('toggleVisibilityBtn');
    if (toggleVisBtn) {
      toggleVisBtn.addEventListener('click', () => setPasswordVisibility(!state.passwordVisible));
    }

    const patternRevealBtn = document.getElementById('patternRevealBtn');
    if (patternRevealBtn) {
      patternRevealBtn.addEventListener('click', () => setPasswordVisibility(!state.passwordVisible));
    }

    const clearInputBtn = document.getElementById('clearInputBtn');
    if (clearInputBtn && pwInput) {
      clearInputBtn.addEventListener('click', () => {
        pwInput.value = '';
        renderAnalyzer('');
        pwInput.focus();
      });
    }

    document.querySelectorAll('.sample-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (!pwInput) return;
        pwInput.value = btn.dataset.sample || '';
        setPasswordVisibility(true);
        renderAnalyzer(pwInput.value);
      });
    });

    const copyBtn = document.getElementById('copySummaryBtn');
    if (copyBtn) copyBtn.addEventListener('click', copyAuditSummary);

    // Page 2: Batch Audit
    const batchTextarea = document.getElementById('batchTextarea');
    if (batchTextarea) {
      batchTextarea.addEventListener('input', updateBatchLineCounter);
    }

    const runBatchBtn = document.getElementById('runBatchBtn');
    if (runBatchBtn) runBatchBtn.addEventListener('click', runBatchAudit);

    const loadSampleBatchBtn = document.getElementById('loadSampleBatchBtn');
    if (loadSampleBatchBtn && batchTextarea) {
      loadSampleBatchBtn.addEventListener('click', () => {
        batchTextarea.value = SAMPLE_BATCH_PASSWORDS.join('\n');
        updateBatchLineCounter();
        runBatchAudit();
      });
    }

    const clearBatchBtn = document.getElementById('clearBatchBtn');
    if (clearBatchBtn && batchTextarea) {
      clearBatchBtn.addEventListener('click', () => {
        batchTextarea.value = '';
        state.batchRows = [];
        updateBatchLineCounter();
        renderBatchResults();
        const notice = document.getElementById('batchNotice');
        if (notice) notice.textContent = '';
      });
    }

    const fileInput = document.getElementById('batchFileInput');
    if (fileInput && batchTextarea) {
      fileInput.addEventListener('change', () => {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => {
          batchTextarea.value = typeof reader.result === 'string' ? reader.result : '';
          updateBatchLineCounter();
          runBatchAudit();
          fileInput.value = '';
        };
        reader.readAsText(file);
      });
    }

    document.querySelectorAll('#batchFilterTabs .filter-tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        state.batchFilter = tab.dataset.filter || 'all';
        document.querySelectorAll('#batchFilterTabs .filter-tab').forEach((t) => {
          t.classList.toggle('is-active', t === tab);
        });
        renderBatchTable();
      });
    });

    const sortSelect = document.getElementById('batchSortSelect');
    if (sortSelect) {
      sortSelect.addEventListener('change', () => {
        state.batchSort = sortSelect.value;
        renderBatchTable();
      });
    }

    const exportTxtBtn = document.getElementById('exportTxtBtn');
    if (exportTxtBtn) exportTxtBtn.addEventListener('click', exportAuditReportTxt);

    const exportCsvBtn = document.getElementById('exportCsvBtn');
    if (exportCsvBtn) exportCsvBtn.addEventListener('click', exportAuditReportCsv);

    const printBatchBtn = document.getElementById('printBatchBtn');
    if (printBatchBtn) {
      printBatchBtn.addEventListener('click', () => {
        const ts = document.getElementById('printTimestamp');
        if (ts) ts.textContent = 'Generated locally: ' + new Date().toLocaleString() + ' · ' + Engine.getEngineLabel();
        window.print();
      });
    }

    // Page 3: Test Suite
    const rerunTestsBtn = document.getElementById('rerunTestsBtn');
    if (rerunTestsBtn) rerunTestsBtn.addEventListener('click', runAcceptanceTests);

    const runBenchmarkBtn = document.getElementById('runBenchmarkBtn');
    if (runBenchmarkBtn) runBenchmarkBtn.addEventListener('click', runBenchmark);

    const runRobustnessBtn = document.getElementById('runRobustnessBtn');
    if (runRobustnessBtn) runRobustnessBtn.addEventListener('click', runRobustnessTests);
  }

  function init() {
    applyTheme('light');
    updateEngineBadges();
    bindEvents();
    runAcceptanceTests();
    runRobustnessTests();

    Engine.onEngineChange(() => {
      updateEngineBadges();
      const pwInput = document.getElementById('passwordInput');
      if (pwInput && pwInput.value.length > 0) renderAnalyzer(pwInput.value);
      if (state.page === 'tests') runAcceptanceTests();
    });

    Engine.initWasmIfPresent();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();

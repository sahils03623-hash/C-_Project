# PassAudit — Intelligent Password Strength Analysis & Security Audit System

Capstone Project — **SIMATS Engineering, Saveetha Institute of Medical and Technical Sciences**  
Course: **DSA0114 — Object Oriented Programming with C++**

PassAudit is a 100% offline, client-side password strength analysis and security audit dashboard powered by a compact STL-only C++17 engine compiled to WebAssembly via Emscripten, paired with a 1:1 JavaScript fallback port (`engine.js`). Passwords are processed exclusively in browser RAM—never stored, logged, or sent over the network.

---

## Project File Tree

```text
passaudit/
├── engine.cpp        # Tiny C++17 STL-only engine (Password, PatternDetector, PasswordAnalyzer, SecurityAuditor)
├── engine.js         # Identical JavaScript fallback port + automatic WASM detector/loader
├── index.html        # Pure semantic HTML dashboard (Analyzer, Batch Audit, Test Suite, How It Works)
├── style.css         # Light/dark theme stylesheet, responsive layout, SVG styles, print-friendly audit CSS
├── app.js            # Vanilla JavaScript UI controller (gauge, pattern underlines, donut chart, exports, tests)
└── README.md         # Build, Emscripten compilation, and local execution instructions
```

*(When compiled with Emscripten, two additional artifacts are produced in the same directory: `engine_wasm.js` and `engine_wasm.wasm`. The app auto-detects them and switches the sidebar badge from **Engine: JS fallback** to **Engine: C++ (WASM)**.)*

---

## Quick Start (Without Emscripten / Instant JS Fallback)

Start a local static web server from the project directory:

```bash
python -m http.server 8000
```

Then open [http://localhost:8000](http://localhost:8000) in any modern browser.

---

## Compiling `engine.cpp` to WebAssembly (Emscripten)

1. Install and activate the [Emscripten SDK (`emsdk`)](https://emscripten.org/docs/getting_started/downloads.html).
2. Run this exact command in the project root:

```bash
emcc engine.cpp -std=c++17 -O3 \
  -s WASM=1 \
  -s MODULARIZE=1 \
  -s EXPORT_NAME="createPassAuditWasm" \
  -s EXPORTED_FUNCTIONS='["_analyze"]' \
  -s EXPORTED_RUNTIME_METHODS='["ccall","cwrap","UTF8ToString"]' \
  -s ALLOW_MEMORY_GROWTH=1 \
  -o engine_wasm.js
```

3. Serve the directory with `python -m http.server 8000` and reload the page.
4. Confirm the sidebar badge displays **`Engine: C++ (WASM)`**.

---

## Optional Native C++17 Sanity Check (g++)

You can also verify `engine.cpp` directly with any C++17 compiler:

```bash
g++ -std=c++17 -O2 -Wall -Wextra -c engine.cpp -o /tmp/engine.o
```

---

## Scoring & Acceptance Verification Summary

- **Pool ($N$)**: lowercase `26` + uppercase `26` + digits `10` + special `32` (for classes present).
- **Entropy ($H$)**: $L \times \log_2(N)$.
- **Points**: Length `round(min(L,16) × 30/16)` (max 30) + Variety `5+5+5+10` (max 25) + Entropy `round(min(H,80)/80 × 25)` (max 25) + Pattern Integrity `max(0, 20 − penalties)` (max 20).
- **Caps**: Common list match → score $\le 10$; $\le 2$ distinct characters → score $\le 15$.
- **Acceptance Suite**: 9/10 exact category matches (90%), with `Welcome@2026` documented as a known limitation of additive pool-entropy models.

---

## Privacy & Standards Compliance

- **Zero persistence**: No `localStorage`, `sessionStorage`, or cookies for passwords.
- **Masked reporting**: Batch tables, `audit_report.txt`, and `audit_report.csv` strictly mask passwords with `*`.
- Designed around **NIST SP 800-63B**, **OWASP**, and **DPDP Act 2023** data-minimization principles.

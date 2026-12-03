#include <algorithm>
#include <cctype>
#include <cmath>
#include <iomanip>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

class Password {
public:
  std::string raw, lower, leet;
  bool hasLower = false, hasUpper = false, hasDigit = false, hasSpecial = false;
  int distinct = 0, pool = 0;

  explicit Password(const std::string& s) : raw(s) {
    std::unordered_set<unsigned char> seen;
    lower.reserve(s.size()); leet.reserve(s.size());
    for (unsigned char c : s) {
      seen.insert(c);
      if (std::islower(c)) hasLower = true;
      else if (std::isupper(c)) hasUpper = true;
      else if (std::isdigit(c)) hasDigit = true;
      else hasSpecial = true;
      char lc = static_cast<char>(std::tolower(c));
      lower.push_back(lc);
      leet.push_back(normLeet(lc));
    }
    distinct = static_cast<int>(seen.size());
    pool = (hasLower ? 26 : 0) + (hasUpper ? 26 : 0) + (hasDigit ? 10 : 0) + (hasSpecial ? 32 : 0);
  }
  int length() const { return static_cast<int>(raw.size()); }

private:
  static char normLeet(char c) {
    switch (c) {
      case '@': case '4': return 'a'; case '0': return 'o'; case '3': return 'e';
      case '5': case '$': return 's'; case '7': return 't'; case '!': return 'i';
      case '1': return 'l'; default: return c;
    }
  }
};

struct PatternFlags { bool seq = false, kbd = false, rep = false, year = false, dict = false, common = false; };

class PatternDetector {
public:
  PatternFlags detect(const Password& pw) const {
    return { hasSeq(pw.lower), hasKbd(pw.lower), hasRep(pw.raw), hasYear(pw.raw), hasDict(pw.leet), isCommon(pw.lower, pw.leet) };
  }

private:
  static bool hasSeq(const std::string& s) {
    for (size_t i = 0; i + 2 < s.size(); ++i) {
      unsigned char a = s[i], b = s[i + 1], c = s[i + 2];
      bool ok = (std::isalpha(a) && std::isalpha(b) && std::isalpha(c)) || (std::isdigit(a) && std::isdigit(b) && std::isdigit(c));
      if (ok && ((b == a + 1 && c == b + 1) || (b + 1 == a && c + 1 == b))) return true;
    }
    return false;
  }
  static bool hasRep(const std::string& s) {
    for (size_t i = 0; i + 2 < s.size(); ++i) if (s[i] == s[i + 1] && s[i + 1] == s[i + 2]) return true;
    return false;
  }
  static bool hasKbd(const std::string& s) {
    static const std::vector<std::string> rows = {"qwertyuiop", "asdfghjkl", "zxcvbnm"};
    for (const auto& r : rows) {
      std::string rev(r.rbegin(), r.rend());
      for (size_t i = 0; i + 4 <= s.size(); ++i)
        if (r.find(s.substr(i, 4)) != std::string::npos || rev.find(s.substr(i, 4)) != std::string::npos) return true;
    }
    return false;
  }
  static bool hasYear(const std::string& s) {
    for (size_t i = 0; i + 3 < s.size(); ++i)
      if (((s[i] == '1' && s[i + 1] == '9') || (s[i] == '2' && s[i + 1] == '0')) &&
          std::isdigit(static_cast<unsigned char>(s[i + 2])) && std::isdigit(static_cast<unsigned char>(s[i + 3]))) return true;
    return false;
  }
  static bool isCommon(const std::string& low, const std::string& leet) {
    static const std::vector<std::string> common = {
      "123456","password","12345678","qwerty","123456789","12345","1234567","111111","123123","abc123","password1",
      "qwerty123","iloveyou","admin","welcome","monkey","login","letmein","master","hello","sunshine","princess","football","dragon","1q2w3e4r"
    };
    for (const auto& w : common) if (low == w || leet == w) return true;
    return false;
  }
  static bool hasDict(const std::string& leet) {
    static const std::vector<std::string> dict = {
      "password","qwerty","iloveyou","admin","welcome","monkey","login","letmein","master","hello",
      "sunshine","princess","football","dragon","summer","winter","spring","secret","shadow","freedom"
    };
    for (const auto& w : dict) if (leet.find(w) != std::string::npos) return true;
    return false;
  }
};

struct AnalysisResult {
  double entropy = 0.0, crackSec = 0.0;
  int lenPts = 0, varPts = 0, entPts = 0, patPts = 0, score = 0;
  std::string category = "Very Weak";
};

class PasswordAnalyzer {
public:
  AnalysisResult analyze(const Password& pw, const PatternFlags& f) const {
    AnalysisResult r;
    if (pw.length() == 0 || pw.pool == 0) return r;
    r.entropy = pw.length() * std::log2(static_cast<double>(pw.pool));
    r.lenPts = static_cast<int>(std::lround(std::min(pw.length(), 16) * 30.0 / 16.0));
    r.varPts = (pw.hasLower ? 5 : 0) + (pw.hasUpper ? 5 : 0) + (pw.hasDigit ? 5 : 0) + (pw.hasSpecial ? 10 : 0);
    r.entPts = static_cast<int>(std::lround(std::min(r.entropy, 80.0) / 80.0 * 25.0));
    int pen = (f.seq ? 8 : 0) + (f.kbd ? 8 : 0) + (f.rep ? 6 : 0) + (f.year ? 4 : 0) + (f.dict ? 8 : 0);
    r.patPts = std::max(0, 20 - pen);
    r.score = r.lenPts + r.varPts + r.entPts + r.patPts;
    if (f.common) r.score = std::min(r.score, 10);
    if (pw.distinct <= 2) r.score = std::min(r.score, 15);
    r.category = r.score <= 24 ? "Very Weak" : r.score <= 44 ? "Weak" : r.score <= 64 ? "Moderate" : r.score <= 84 ? "Strong" : "Very Strong";
    r.crackSec = r.entropy > 340.0 ? 1e100 : std::pow(2.0, r.entropy - 1.0) / 1e10;
    return r;
  }
};

class SecurityAuditor {
public:
  std::string auditJson(const std::string& input) const {
    Password pw(input); PatternFlags f = det.detect(pw); AnalysisResult r = ana.analyze(pw, f);
    std::vector<std::string> findings, recs;
    auto add = [&](bool cond, const char* m, const char* rec) { if (cond) { findings.emplace_back(m); recs.emplace_back(rec); } };
    add(pw.length() < 8, "Length below 8", "Use at least 12 characters; longer passphrases dramatically resist cracking.");
    add(!pw.hasUpper, "No uppercase", "Add uppercase letters (A-Z) to expand the character pool.");
    add(!pw.hasLower, "No lowercase", "Add lowercase letters (a-z) to expand the character pool.");
    add(!pw.hasDigit, "No digit", "Include numeric digits (0-9) to increase complexity.");
    add(!pw.hasSpecial, "No special character", "Add special symbols (such as !, #, $, %) for maximum pool size.");
    add(f.seq, "Sequential pattern", "Avoid sequential runs like 'abc', '123', or '321'.");
    add(f.kbd, "Keyboard pattern", "Avoid adjacent keyboard walks like 'qwerty' or 'asdf'.");
    add(f.rep, "Repeated characters", "Avoid repeating the same character three or more times in a row.");
    add(f.year, "Year-like pattern", "Avoid predictable four-digit years such as 19xx or 20xx.");
    add(f.dict, "Dictionary word embedded", "Avoid recognizable dictionary words, even with leetspeak substitutions.");
    add(f.common, "In common list", "This password appears in common breach lists; replace it immediately.");
    add(pw.distinct <= 2, "Very low character diversity", "Use more than two distinct characters across your password.");
    if (findings.empty()) { findings.emplace_back("No issues found"); recs.emplace_back("Strong structure detected. Keep this password unique per account and store it in a password manager."); }
    std::ostringstream os;
    auto arr = [&](const std::vector<std::string>& v) { os << "["; for (size_t i = 0; i < v.size(); ++i) os << (i ? "," : "") << "\"" << v[i] << "\""; os << "]"; };
    os << std::fixed << std::setprecision(1) << "{\"length\":" << pw.length()
       << ",\"classes\":{\"lower\":" << (pw.hasLower ? "true" : "false") << ",\"upper\":" << (pw.hasUpper ? "true" : "false")
       << ",\"digit\":" << (pw.hasDigit ? "true" : "false") << ",\"special\":" << (pw.hasSpecial ? "true" : "false") << "}"
       << ",\"pool\":" << pw.pool << ",\"entropy\":" << (std::round(r.entropy * 10.0) / 10.0)
       << ",\"points\":{\"length\":" << r.lenPts << ",\"variety\":" << r.varPts << ",\"entropy\":" << r.entPts << ",\"pattern\":" << r.patPts << "}"
       << ",\"score\":" << r.score << ",\"category\":\"" << r.category << "\",\"crackSeconds\":" << std::setprecision(6) << std::defaultfloat << r.crackSec
       << ",\"findings\":"; arr(findings); os << ",\"recommendations\":"; arr(recs); os << "}";
    return os.str();
  }
private:
  PatternDetector det; PasswordAnalyzer ana;
};

extern "C" const char* analyze(const char* pw) {
  static std::string result; static SecurityAuditor auditor;
  result = auditor.auditJson(pw ? std::string(pw) : std::string());
  return result.c_str();
}

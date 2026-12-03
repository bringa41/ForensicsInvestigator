#include "rules.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <cmath>
#include <map>

namespace fs = std::filesystem;

namespace fi {
namespace {

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return char(std::tolower(c)); });
    return s;
}

bool isExecExt(const std::string& e) {
    static const char* x[] = {".exe", ".dll", ".scr", ".bat", ".cmd", ".com", ".sys", ".msi", ".ps1", ".vbs", ".js"};
    return std::any_of(std::begin(x), std::end(x), [&](const char* s) { return e == s; });
}

bool isDocExt(const std::string& e) {
    static const char* x[] = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".zip"};
    return std::any_of(std::begin(x), std::end(x), [&](const char* s) { return e == s; });
}

std::string readHead(const std::string& path, std::size_t n = 8) {
    std::ifstream in(path, std::ios::binary);
    std::string b(n, '\0');
    in.read(&b[0], std::streamsize(n));
    b.resize(std::size_t(in.gcount()));
    return b;
}

enum class Kind { Unknown, Exe, Elf, Pdf, Png, Jpg, Zip };

bool startsWith(const std::string& h, const char* sig, std::size_t n) {
    return h.size() >= n && h.compare(0, n, sig, n) == 0;
}

Kind sniff(const std::string& h) {
    if (startsWith(h, "MZ", 2)) return Kind::Exe;
    if (startsWith(h, "\x7f" "ELF", 4)) return Kind::Elf;
    if (startsWith(h, "%PDF", 4)) return Kind::Pdf;
    if (startsWith(h, "\x89" "PNG", 4)) return Kind::Png;
    if (startsWith(h, "\xff\xd8\xff", 3)) return Kind::Jpg;
    if (startsWith(h, "PK", 2)) return Kind::Zip;
    return Kind::Unknown;
}

} 

void DoubleExtensionRule::check(const FileRecord& f, std::vector<Finding>& out) const {
    fs::path p(f.path);
    std::string ext = lower(p.extension().string());
    std::string inner = lower(p.stem().extension().string());
    if (isExecExt(ext) && isDocExt(inner))
        out.push_back({Severity::High, name(), f.path, "extension trompeuse: " + inner + ext});
}
void MagicMismatchRule::check(const FileRecord& f, std::vector<Finding>& out) const {
    std::string ext = lower(fs::path(f.path).extension().string());
    Kind k = sniff(readHead(f.path));
    auto flag = [&](const std::string& what) {
        out.push_back({Severity::High, name(), f.path, "signature " + what + " mais extension '" + ext + "'"});
    };
    if ((k == Kind::Exe || k == Kind::Elf) && isDocExt(ext)) flag(k == Kind::Exe ? "PE/MZ (executable)" : "ELF (executable)");
    else if (k == Kind::Pdf && !(ext == ".pdf" || ext.empty())) flag("PDF");
    else if (k == Kind::Png && !(ext == ".png" || ext.empty())) flag("PNG");
    else if (k == Kind::Jpg && !(ext == ".jpg" || ext == ".jpeg" || ext.empty())) flag("JPEG");
    else if (k == Kind::Zip && ext != ".zip" && ext != ".docx" && ext != ".xlsx" &&
             ext != ".pptx" && ext != ".jar" && ext != ".apk") flag("ZIP archive");
}
void HiddenExecutableRule::check(const FileRecord& f, std::vector<Finding>& out) const {
    std::string fname = fs::path(f.path).filename().string();
    Kind k = sniff(readHead(f.path));
    if (!fname.empty() && fname[0] == '.' && (k == Kind::Exe || k == Kind::Elf))
        out.push_back({Severity::Medium, name(), f.path, "executable cache (nom commence par '.')"});
}
double shannonEntropy(const std::string& path, std::size_t maxBytes) {
    if (maxBytes == 0) return 0.0;
    std::ifstream in(path, std::ios::binary);
    if (!in) return 0.0;
    std::string b(maxBytes, '\0');
    in.read(&b[0], std::streamsize(maxBytes));
    std::size_t n = std::size_t(in.gcount());
    if (n == 0) return 0.0;
    std::size_t cnt[256] = {0};
    for (std::size_t i = 0; i < n; ++i) ++cnt[static_cast<unsigned char>(b[i])];
    double e = 0.0;
    for (int i = 0; i < 256; ++i) {
        if (!cnt[i]) continue;
        double p = double(cnt[i]) / double(n);
        e -= p * std::log2(p);
    }
    return e;
}
void HighEntropyRule::check(const FileRecord& f, std::vector<Finding>& out) const {
    static const char* packed[] = {".zip", ".gz", ".7z", ".rar", ".jpg", ".jpeg", ".png", ".mp3", ".mp4",
                                   ".docx", ".xlsx", ".pptx", ".pdf", ".xz", ".bz2", ".webp", ".apk", ".jar"};
    if (f.size < 4096) return;
    std::string ext = lower(fs::path(f.path).extension().string());
    for (const char* e : packed) if (ext == e) return;
    double e = shannonEntropy(f.path);
    if (e > 7.5)
        out.push_back({Severity::Medium, name(), f.path,
                       "entropie elevee (" + std::to_string(e).substr(0, 4) + " bits/octet): chiffre ou packe ?"});
}
std::vector<std::unique_ptr<IRule>> defaultRules() {
    std::vector<std::unique_ptr<IRule>> r;
    r.push_back(std::make_unique<DoubleExtensionRule>());
    r.push_back(std::make_unique<MagicMismatchRule>());
    r.push_back(std::make_unique<HiddenExecutableRule>());
    r.push_back(std::make_unique<HighEntropyRule>());
    return r;
}

std::vector<Finding> runRules(const std::vector<std::unique_ptr<IRule>>& rules,
                              const std::vector<FileRecord>& files) {
    std::vector<Finding> out;
    for (const auto& f : files)
        for (const auto& r : rules) r->check(f, out);
    return out;
}
std::vector<std::vector<FileRecord>> findDuplicates(const std::vector<FileRecord>& files) {
    std::map<std::string, std::vector<FileRecord>> g;
    for (const auto& f : files)
        if (f.size > 0) g[f.sha256].push_back(f);
    std::vector<std::vector<FileRecord>> out;
    for (auto& [h, v] : g) if (v.size() > 1) out.push_back(std::move(v));
    return out;
}} 

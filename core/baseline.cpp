#include "baseline.hpp"
#include <algorithm>
#include <charconv>
#include <cctype>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

namespace fi {
bool saveBaseline(const std::vector<FileRecord>& files, const std::string& file) {
    for (const auto& f : files) {
        if (f.path.empty() || f.path.find_first_of("\t\r\n") != std::string::npos || f.sha256.size() != 64 ||
            !std::all_of(f.sha256.begin(), f.sha256.end(), [](unsigned char c) { return std::isxdigit(c) != 0; }))
            return false;
    }
    std::ofstream out(file);
    if (!out) return false;
    out << "#FI-BASELINE-V1\n";
    for (const auto& f : files) {
        out << f.path << '\t' << f.size << '\t' << f.mtime << '\t' << f.sha256 << '\n';
    }
    out.flush();
    return bool(out);
}
bool loadBaseline(const std::string& file, std::vector<FileRecord>& outFiles) {
    std::ifstream in(file);
    if (!in) return false;
    std::string line;
    if (!std::getline(in, line)) return false;
    if (line != "#FI-BASELINE-V1") return false;
    std::vector<FileRecord> parsed;
    std::set<std::string> paths;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        std::vector<std::string> p;
        std::stringstream ss(line);
        std::string tok;
        while (std::getline(ss, tok, '\t')) p.push_back(tok);
        if (p.size() != 4 || p[0].empty() || p[1].empty() || p[2].empty() || p[3].size() != 64)
            return false;
        if (!std::all_of(p[3].begin(), p[3].end(), [](unsigned char c) {
                return std::isxdigit(c) != 0;
            })) return false;
        FileRecord r;
        r.path = p[0];
        auto sizeResult = std::from_chars(p[1].data(), p[1].data() + p[1].size(), r.size);
        auto timeResult = std::from_chars(p[2].data(), p[2].data() + p[2].size(), r.mtime);
        if (sizeResult.ec != std::errc{} || sizeResult.ptr != p[1].data() + p[1].size() ||
            timeResult.ec != std::errc{} || timeResult.ptr != p[2].data() + p[2].size() ||
            !paths.insert(r.path).second) return false;
        r.sha256 = p[3];
        parsed.push_back(std::move(r));
    }
    if (in.bad()) return false;
    outFiles = std::move(parsed);
    return true;
}
DiffResult compareToBaseline(const std::vector<FileRecord>& baseline,
                             const std::vector<FileRecord>& current) {
    std::map<std::string, const FileRecord*> b, c;
    for (const auto& f : baseline) b[f.path] = &f;
    for (const auto& f : current)  c[f.path] = &f;
    DiffResult d;
    for (const auto& [path, rec] : c) {
        auto it = b.find(path);
        if (it == b.end()) { d.added.push_back(*rec); continue; }
        if (it->second->sha256 != rec->sha256) {
            d.modified.push_back(*rec);
            if (it->second->size == rec->size && it->second->mtime == rec->mtime)
                d.stealthy.push_back(*rec);
        }
    }
    for (const auto& [path, rec] : b)
        if (!c.count(path)) d.removed.push_back(*rec);
    return d;
}} 
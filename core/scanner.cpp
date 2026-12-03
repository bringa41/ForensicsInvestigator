#include "scanner.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <filesystem>

namespace fs = std::filesystem;
namespace fi {
ScanResult scanDirectory(const std::string& root) {
    ScanResult res;
    std::error_code ec;
    if (!fs::is_directory(fs::path(root), ec)) {
        res.errors.push_back(root + ": " + (ec ? ec.message() : "not a directory"));
        return res;
    }
    fs::recursive_directory_iterator it(root, fs::directory_options::none, ec), end;
    if (ec) { res.errors.push_back(root + ": " + ec.message()); return res; }

    for (; it != end; it.increment(ec)) {
        if (ec) { res.errors.push_back(root + ": " + ec.message()); ec.clear(); continue; }
        std::error_code e2;
        if (it->is_symlink(e2)) {
            if (e2) res.errors.push_back(it->path().string() + ": " + e2.message());
            else res.errors.push_back(it->path().string() + ": symbolic link not followed");
            continue;
        }
        const bool regular = it->is_regular_file(e2);
        if (e2) { res.errors.push_back(it->path().string() + ": " + e2.message()); continue; }
        if (!regular) continue;
        FileRecord r;
        r.path = it->path().generic_string();
        r.size = it->file_size(e2);
        if (e2) { res.errors.push_back(r.path + ": " + e2.message()); continue; }
        auto t = it->last_write_time(e2);
        if (e2) { res.errors.push_back(r.path + ": " + e2.message()); continue; }
        r.mtime = std::int64_t(t.time_since_epoch().count());
        r.sha256 = Sha256::hashFile(r.path);
        if (r.sha256.empty()) { res.errors.push_back(r.path + ": unreadable or read error"); continue; }
        res.files.push_back(std::move(r));
    }
    std::sort(res.files.begin(), res.files.end(),
              [](const FileRecord& a, const FileRecord& b) { return a.path < b.path; });
    return res;
}}

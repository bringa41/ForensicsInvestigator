#include "custody.hpp"
#include "sha256.hpp"
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <vector>

namespace fi {
namespace {
const char* GENESIS = "0000000000000000000000000000000000000000000000000000000000000000";

std::string nowUtc() {
    std::time_t t = std::time(nullptr);
    char buf[32];
    std::tm utc{};
#ifdef _WIN32
    if (gmtime_s(&utc, &t) != 0) return "1970-01-01T00:00:00Z";
#else
    if (gmtime_r(&t, &utc) == nullptr) return "1970-01-01T00:00:00Z";
#endif
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return buf;
}

std::string actor() {
    const char* u = std::getenv("USER");
    if (!u) u = std::getenv("USERNAME");
    return u ? u : "unknown";
}

std::vector<std::string> split(const std::string& s, char d) {
    std::vector<std::string> v;
    std::string cur;
    for (char c : s) { if (c == d) { v.push_back(cur); cur.clear(); } else cur += c; }
    v.push_back(cur);
    return v;
}

std::string encodeField(const std::string& value) {
    static const char* hex = "0123456789ABCDEF";
    std::string encoded;
    for (unsigned char c : value) {
        if (c == '%' || c == '|' || c == '\r' || c == '\n') {
            encoded += '%';
            encoded += hex[c >> 4];
            encoded += hex[c & 0x0f];
        } else {
            encoded += static_cast<char>(c);
        }
    }
    return encoded;
}
} // namespace
std::string CustodyLog::lastHash() const {
    std::ifstream in(path_);
    std::string line, last = GENESIS;
    while (std::getline(in, line)) {
        auto p = split(line, '|');
        if (p.size() == 6) last = p[5];
    }
    return last;
}
bool CustodyLog::append(const std::string& action, const std::string& details) {
    int badLine = -1;
    std::ifstream existing(path_);
    if (existing && !verify(badLine)) return false;
    if (existing.bad()) return false;
    std::string prev = lastHash();
    std::string body = nowUtc() + "|" + encodeField(actor()) + "|" +
                       encodeField(action) + "|" + encodeField(details);
    std::string h = Sha256::hashString(prev + "|" + body);
    std::ofstream out(path_, std::ios::app);
    if (!out) return false;
    out << body << '|' << prev << '|' << h << '\n';
    out.flush();
    return bool(out);
}
bool CustodyLog::verify(int& badLine) const {
    std::ifstream in(path_);
    if (!in) { badLine = 0; return false; }
    std::string line, prev = GENESIS;
    int n = 0;
    while (std::getline(in, line)) {
        ++n;
        auto p = split(line, '|');
        if (p.size() != 6 || p[4] != prev) { badLine = n; return false; }
        std::string body = p[0] + "|" + p[1] + "|" + p[2] + "|" + p[3];
        if (Sha256::hashString(prev + "|" + body) != p[5]) { badLine = n; return false; }
        prev = p[5];
    }
    if (in.bad()) { badLine = n + 1; return false; }
    badLine = -1;
    return true;
}

} 

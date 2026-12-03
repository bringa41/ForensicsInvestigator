#pragma once
#include <cstdint>
#include <string>
namespace fi {
struct FileRecord {
    std::string path;
    std::uintmax_t size = 0;
    std::int64_t mtime = 0;   // file_clock ticks; used for baseline comparisons
    std::string sha256;
};
enum class Severity { Info, Low, Medium, High };
inline const char* toString(Severity s) {
    switch (s) {
        case Severity::Info:   return "INFO";
        case Severity::Low:    return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High:   return "HIGH";
    }
    return "?";
}
struct Finding {
    Severity severity;
    std::string rule;
    std::string path;
    std::string detail;
};} 

#pragma once
#include "baseline.hpp"
#include "types.hpp"
#include <string>
#include <vector>

namespace fi {
struct ReportData {
    std::string target;
    std::string generatedAt;
    std::vector<FileRecord> files;
    std::vector<Finding> findings;
    std::vector<std::vector<FileRecord>> duplicates;
    bool hasDiff = false;
    DiffResult diff;
    std::vector<std::string> errors;
};
bool writeTxtReport(const ReportData& d, const std::string& path);
bool writeHtmlReport(const ReportData& d, const std::string& path);}

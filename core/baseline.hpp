#pragma once
#include "types.hpp"
#include <string>
#include <vector>

namespace fi {
bool saveBaseline(const std::vector<FileRecord>& files, const std::string& file);
bool loadBaseline(const std::string& file, std::vector<FileRecord>& out);
struct DiffResult {
    std::vector<FileRecord> added;
    std::vector<FileRecord> removed;
    std::vector<FileRecord> modified;   
    std::vector<FileRecord> stealthy;   
};
DiffResult compareToBaseline(const std::vector<FileRecord>& baseline,
                             const std::vector<FileRecord>& current);}

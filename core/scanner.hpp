#pragma once
#include "types.hpp"
#include <string>
#include <vector>

namespace fi {

struct ScanResult {
    std::vector<FileRecord> files;
    std::vector<std::string> errors;   // fichiers illisibles / permission refusée
};

// Parcours récursif + hash de chaque fichier régulier.
ScanResult scanDirectory(const std::string& root);

} // namespace fi

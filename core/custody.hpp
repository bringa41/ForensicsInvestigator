#pragma once
#include <string>
namespace fi {// Chain of custody: chaque ligne contient le hash de la ligne précédente
// -> toute modification/suppression d'une ligne casse la chaîne.
// Format: timestamp|actor|action|details|prevHash|entryHash
class CustodyLog {
public:
    explicit CustodyLog(std::string path) : path_(std::move(path)) {}
    bool append(const std::string& action, const std::string& details);
    bool verify(int& badLine) const;
private:
    std::string lastHash() const;
    std::string path_;
};}

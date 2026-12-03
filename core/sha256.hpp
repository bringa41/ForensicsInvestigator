#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

namespace fi {
class Sha256 {
public:
    Sha256();
    void update(const std::uint8_t* data, std::size_t len);
    std::string finalHex();
    static std::string hashString(const std::string& s);
    static std::string hashFile(const std::string& path);
private:
    void transform(const std::uint8_t* block);
    std::uint32_t h_[8];
    std::uint8_t buf_[64];
    std::size_t bufLen_;
    std::uint64_t total_;
};}
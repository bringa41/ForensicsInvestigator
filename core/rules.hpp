#pragma once

#include "types.hpp"
#include <cstddef>
#include <memory>
#include <string>
#include <vector>

namespace fi {

class IRule {
public:
    virtual ~IRule() = default;
    virtual const char* name() const = 0;
    virtual void check(const FileRecord& f, std::vector<Finding>& out) const = 0;
};

class DoubleExtensionRule : public IRule {
public:
    const char* name() const override { return "DOUBLE_EXTENSION"; }
    void check(const FileRecord& f, std::vector<Finding>& out) const override;
};

class MagicMismatchRule : public IRule {
public:
    const char* name() const override { return "MAGIC_MISMATCH"; }
    void check(const FileRecord& f, std::vector<Finding>& out) const override;
};

class HiddenExecutableRule : public IRule {
public:
    const char* name() const override { return "HIDDEN_EXECUTABLE"; }
    void check(const FileRecord& f, std::vector<Finding>& out) const override;
};

class HighEntropyRule : public IRule {
public:
    const char* name() const override { return "HIGH_ENTROPY"; }
    void check(const FileRecord& f, std::vector<Finding>& out) const override;
};

double shannonEntropy(const std::string& path, std::size_t maxBytes = 65536);

std::vector<std::unique_ptr<IRule>> defaultRules();
std::vector<Finding> runRules(
    const std::vector<std::unique_ptr<IRule>>& rules,
    const std::vector<FileRecord>& files);
std::vector<std::vector<FileRecord>> findDuplicates(
    const std::vector<FileRecord>& files);

}
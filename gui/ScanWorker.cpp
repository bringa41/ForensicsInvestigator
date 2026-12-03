#include "ScanWorker.hpp"
#include "rules.hpp"
#include "scanner.hpp"
#include <QDateTime>
void ScanWorker::run(const QString& dir) {
    result = fi::ReportData{};
    result.target = dir.toStdString();
    result.generatedAt = QDateTime::currentDateTimeUtc().toString(Qt::ISODate).toStdString();
    auto res = fi::scanDirectory(result.target);
    result.files = std::move(res.files);
    result.errors = std::move(res.errors);
    result.findings = fi::runRules(fi::defaultRules(), result.files);
    result.duplicates = fi::findDuplicates(result.files);
    emit done();
}

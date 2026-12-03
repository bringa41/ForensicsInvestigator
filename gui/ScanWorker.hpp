#pragma once
#include "report.hpp"
#include <QObject>
#include <QString>
class ScanWorker : public QObject {
    Q_OBJECT
public:
    fi::ReportData result;   
public slots:
    void run(const QString& dir);
signals:
    void done();
};

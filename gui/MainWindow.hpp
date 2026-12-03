#pragma once
#include "ScanWorker.hpp"
#include <QMainWindow>
#include <QThread>
class QLabel;
class QPlainTextEdit;
class QProgressBar;
class QTableWidget;
class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;
signals:
    void startScan(const QString& dir);
private slots:
    void chooseFolder();
    void scan();
    void onDone();
    void exportReport();
    void refreshCustody();
private:
    QString dir_;
    QLabel* dirLabel_;
    QLabel* summary_;
    QProgressBar* progress_;
    QTableWidget* findingsTbl_;
    QTableWidget* filesTbl_;
    QPlainTextEdit* custodyView_;
    QAction* scanAct_;
    QAction* exportAct_;
    QThread thread_;
    ScanWorker* worker_;
    bool hasResult_ = false;
};

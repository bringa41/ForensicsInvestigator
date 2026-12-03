#include "MainWindow.hpp"
#include "custody.hpp"
#include "report.hpp"
#include <QAction>
#include <QBrush>
#include <QFile>
#include <QFileDialog>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QStatusBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QTextStream>
#include <QToolBar>

namespace {
QTableWidget* makeTable(const QStringList& headers) {
    auto* t = new QTableWidget(0, headers.size());
    t->setHorizontalHeaderLabels(headers);
    t->setEditTriggers(QAbstractItemView::NoEditTriggers);
    t->setSelectionBehavior(QAbstractItemView::SelectRows);
    t->setAlternatingRowColors(true);
    t->horizontalHeader()->setStretchLastSection(true);
    return t;
}
QString q(const std::string& s) { return QString::fromStdString(s); }
const char* kLog = "custody.log";
} // namespace

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent), worker_(new ScanWorker) {
    setWindowTitle("Forensics Investigator");
    resize(1000, 650);

    auto* tb = addToolBar("main");
    tb->setMovable(false);
    tb->addAction("Choisir dossier", this, &MainWindow::chooseFolder);
    scanAct_ = tb->addAction("Scanner", this, &MainWindow::scan);
    exportAct_ = tb->addAction("Exporter rapport", this, &MainWindow::exportReport);
    scanAct_->setEnabled(false);
    exportAct_->setEnabled(false);

    dirLabel_ = new QLabel("Aucun dossier selectionne");
    summary_ = new QLabel("-");
    progress_ = new QProgressBar;
    progress_->setRange(0, 0);      // indeterminee
    progress_->setVisible(false);
    statusBar()->addWidget(dirLabel_, 1);
    statusBar()->addWidget(summary_);
    statusBar()->addPermanentWidget(progress_);

    findingsTbl_ = makeTable({"Severite", "Regle", "Fichier", "Detail"});
    filesTbl_ = makeTable({"Fichier", "Taille", "SHA-256"});
    custodyView_ = new QPlainTextEdit;
    custodyView_->setReadOnly(true);
    custodyView_->setFont(QFont("monospace"));

    auto* tabs = new QTabWidget;
    tabs->addTab(findingsTbl_, "Findings");
    tabs->addTab(filesTbl_, "Fichiers");
    tabs->addTab(custodyView_, "Chain of custody");
    setCentralWidget(tabs);

    worker_->moveToThread(&thread_);
    connect(this, &MainWindow::startScan, worker_, &ScanWorker::run);
    connect(worker_, &ScanWorker::done, this, &MainWindow::onDone);
    thread_.start();
    refreshCustody();
}

MainWindow::~MainWindow() {
    thread_.quit();
    thread_.wait();
    delete worker_;
}
void MainWindow::chooseFolder() {
    QString d = QFileDialog::getExistingDirectory(this, "Dossier a investiguer");
    if (d.isEmpty()) return;
    dir_ = d;
    dirLabel_->setText(d);
    scanAct_->setEnabled(true);
}

void MainWindow::scan() {
    if (dir_.isEmpty()) return;
    scanAct_->setEnabled(false);
    exportAct_->setEnabled(false);
    progress_->setVisible(true);
    summary_->setText("scan en cours...");
    emit startScan(dir_);
}

void MainWindow::onDone() {
    const auto& r = worker_->result;
    progress_->setVisible(false);
    scanAct_->setEnabled(true);
    exportAct_->setEnabled(true);
    hasResult_ = true;

    findingsTbl_->setRowCount(0);
    for (const auto& f : r.findings) {
        int row = findingsTbl_->rowCount();
        findingsTbl_->insertRow(row);
        findingsTbl_->setItem(row, 0, new QTableWidgetItem(fi::toString(f.severity)));
        findingsTbl_->setItem(row, 1, new QTableWidgetItem(q(f.rule)));
        findingsTbl_->setItem(row, 2, new QTableWidgetItem(q(f.path)));
        findingsTbl_->setItem(row, 3, new QTableWidgetItem(q(f.detail)));
        QColor c = f.severity == fi::Severity::High ? QColor(255, 200, 200)
                 : f.severity == fi::Severity::Medium ? QColor(255, 230, 180) : QColor(255, 255, 200);
        for (int col = 0; col < 4; ++col) findingsTbl_->item(row, col)->setBackground(c);
    }

    filesTbl_->setRowCount(0);
    for (const auto& f : r.files) {
        int row = filesTbl_->rowCount();
        filesTbl_->insertRow(row);
        filesTbl_->setItem(row, 0, new QTableWidgetItem(q(f.path)));
        filesTbl_->setItem(row, 1, new QTableWidgetItem(QString::number(f.size)));
        filesTbl_->setItem(row, 2, new QTableWidgetItem(q(f.sha256)));
    }

    summary_->setText(QString("%1 fichiers | %2 findings | %3 groupes de doublons")
                          .arg(r.files.size()).arg(r.findings.size()).arg(r.duplicates.size()));
    fi::CustodyLog(kLog).append("SCAN_GUI", r.target + " files=" + std::to_string(r.files.size()) +
                                                " findings=" + std::to_string(r.findings.size()));
    refreshCustody();
}

void MainWindow::exportReport() {
    if (!hasResult_) return;
    QString sel;
    QString path = QFileDialog::getSaveFileName(this, "Exporter", "rapport.html",
                                                "HTML (*.html);;Texte (*.txt)", &sel);
    if (path.isEmpty()) return;
    bool ok = path.endsWith(".html", Qt::CaseInsensitive)
                  ? fi::writeHtmlReport(worker_->result, path.toStdString())
                  : fi::writeTxtReport(worker_->result, path.toStdString());
    if (!ok) { QMessageBox::warning(this, "Erreur", "Impossible d'ecrire le rapport."); return; }
    fi::CustodyLog(kLog).append("REPORT_GUI", path.toStdString());
    refreshCustody();
}

void MainWindow::refreshCustody() {
    QFile f(kLog);
    QString text;
    if (f.open(QIODevice::ReadOnly | QIODevice::Text)) text = QTextStream(&f).readAll();
    int bad = -1;
    bool ok = fi::CustodyLog(kLog).verify(bad);
    QString status = !QFile::exists(kLog) ? "(log vide)"
                   : ok ? "[chaine OK]" : QString("[CHAINE CASSEE ligne %1]").arg(bad);
    custodyView_->setPlainText(status + "\n\n" + text);
}

#include "baseline.hpp"
#include "custody.hpp"
#include "report.hpp"
#include "rules.hpp"
#include "scanner.hpp"
#include "sha256.hpp"
#include <algorithm>
#include <cctype>
#include <ctime>
#include <iostream>

using namespace fi;

static void usage() {
    std::cout <<
        "ForensicsInvestigator v0.1\n"
        "  forensics hash <file>\n"
        "  forensics baseline <dir> <baseline.tsv>\n"
        "  forensics scan <dir> [--report out.html|out.txt]\n"
        "  forensics compare <dir> <baseline.tsv> [--report out.html|out.txt]\n"
        "  forensics verify-log [custody.log]\n";
}

static std::string nowUtc() {
    std::time_t t = std::time(nullptr);
    char buf[32];
    std::tm utc{};
#ifdef _WIN32
    if (gmtime_s(&utc, &t) != 0) return "1970-01-01T00:00:00Z";
#else
    if (gmtime_r(&t, &utc) == nullptr) return "1970-01-01T00:00:00Z";
#endif
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return buf;
}

static bool endsWithHtml(const std::string& s) {
    static const std::string suffix = ".html";
    if (s.size() < suffix.size()) return false;
    return std::equal(suffix.begin(), suffix.end(), s.end() - static_cast<std::ptrdiff_t>(suffix.size()),
        [](unsigned char a, unsigned char b) { return std::tolower(a) == std::tolower(b); });
}

static bool appendLog(CustodyLog& log, const std::string& action, const std::string& details) {
    if (log.append(action, details)) return true;
    std::cerr << "ecriture du journal de custody impossible ou journal invalide\n";
    return false;
}

int main(int argc, char** argv) {
    if (argc < 2) { usage(); return 1; }
    const std::string cmd = argv[1];
    CustodyLog log("custody.log");

    if (cmd == "hash" && argc == 3) {
        std::string h = Sha256::hashFile(argv[2]);
        if (h.empty()) { std::cerr << "fichier illisible ou erreur de lecture\n"; return 2; }
        std::cout << h << "  " << argv[2] << "\n";
        if (!appendLog(log, "HASH", std::string(argv[2]) + " sha256=" + h)) return 2;
        return 0;
    }

    if (cmd == "verify-log" && (argc == 2 || argc == 3)) {
        CustodyLog l(argc == 3 ? argv[2] : "custody.log");
        int bad = -1;
        if (l.verify(bad)) { std::cout << "Chaine de custody OK\n"; return 0; }
        std::cout << "Chaine CASSEE a la ligne " << bad << "\n";
        return 3;
    }

    if (cmd == "baseline" && argc == 4) {
        auto res = scanDirectory(argv[2]);
        if (!res.errors.empty()) {
            for (const auto& error : res.errors) std::cerr << error << "\n";
            std::cerr << "baseline non creee: scan incomplet\n";
            return 2;
        }
        if (!saveBaseline(res.files, argv[3])) { std::cerr << "ecriture baseline impossible\n"; return 2; }
        if (!appendLog(log, "BASELINE", std::string(argv[2]) + " -> " + argv[3] + " (" + std::to_string(res.files.size()) + " fichiers)")) return 2;
        std::cout << res.files.size() << " fichiers enregistres dans " << argv[3] << "\n";
        return 0;
    }

    const bool isScan = cmd == "scan" && (argc == 3 || (argc == 5 && std::string(argv[3]) == "--report"));
    const bool isCompare = cmd == "compare" && (argc == 4 || (argc == 6 && std::string(argv[4]) == "--report"));
    if (isScan || isCompare) {
        const std::string rep = isScan ? (argc == 5 ? argv[4] : "") : (argc == 6 ? argv[5] : "");
        if ((argc == 5 || argc == 6) && rep.empty()) { usage(); return 1; }
        ReportData d;
        d.target = argv[2];
        d.generatedAt = nowUtc();
        auto res = scanDirectory(argv[2]);
        d.files = res.files;
        d.errors = res.errors;
        d.findings = runRules(defaultRules(), d.files);
        d.duplicates = findDuplicates(d.files);
        for (const auto& error : d.errors) std::cerr << "[SCAN ERROR] " << error << "\n";

        if (isCompare) {
            std::vector<FileRecord> base;
            if (!loadBaseline(argv[3], base)) { std::cerr << "baseline invalide\n"; return 2; }
            d.diff = compareToBaseline(base, d.files);
            d.hasDiff = true;
            for (const auto& f : d.diff.stealthy)
                d.findings.push_back({Severity::High, "STEALTH_MODIFICATION", f.path,
                                      "contenu modifie sans changement de taille/mtime"});
        }

        for (const auto& f : d.findings)
            std::cout << "[" << toString(f.severity) << "] " << f.rule << " | " << f.path << " | " << f.detail << "\n";
        std::cout << d.files.size() << " fichiers, " << d.findings.size() << " findings, "
                  << d.duplicates.size() << " groupes de doublons\n";
        if (d.hasDiff)
            std::cout << "added=" << d.diff.added.size() << " removed=" << d.diff.removed.size()
                      << " modified=" << d.diff.modified.size() << "\n";

        if (!rep.empty()) {
            bool ok = endsWithHtml(rep) ? writeHtmlReport(d, rep) : writeTxtReport(d, rep);
            if (!ok) { std::cerr << "rapport impossible\n"; return 2; }
            const std::string reportHash = Sha256::hashFile(rep);
            if (reportHash.empty()) { std::cerr << "rapport ecrit mais impossible a relire\n"; return 2; }
            std::cout << "Rapport: " << rep << " (sha256 " << reportHash << ")\n";
            if (!appendLog(log, "REPORT", rep + " sha256=" + reportHash)) return 2;
        }
        if (!appendLog(log, isScan ? "SCAN" : "COMPARE",
                       d.target + " files=" + std::to_string(d.files.size()) + " findings=" + std::to_string(d.findings.size()))) return 2;
        return d.errors.empty() ? 0 : 2;
    }

    usage();
    return 1;
}

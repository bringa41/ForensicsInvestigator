#include "report.hpp"
#include <fstream>

namespace fi {
namespace {
std::string esc(const std::string& s) {
    std::string o;
    for (char c : s) {
        switch (c) {
            case '&': o += "&amp;"; break;
            case '<': o += "&lt;"; break;
            case '>': o += "&gt;"; break;
            case '"': o += "&quot;"; break;
            default: o += c;
        }
    }
    return o;
}
} 
bool writeTxtReport(const ReportData& d, const std::string& path) {
    std::ofstream o(path);
    if (!o) return false;
    o << "=== FORENSICS INVESTIGATOR - RAPPORT ===\n"
      << "Cible: " << d.target << "\nGenere: " << d.generatedAt
      << "\nFichiers analyses: " << d.files.size() << "\n\n";

    o << "--- Findings (" << d.findings.size() << ") ---\n";
    for (const auto& f : d.findings)
        o << "[" << toString(f.severity) << "] " << f.rule << " | " << f.path << " | " << f.detail << "\n";

    o << "\n--- Doublons (" << d.duplicates.size() << " groupes) ---\n";
    for (const auto& g : d.duplicates) {
        if (g.empty()) continue;
        o << g.front().sha256 << "\n";
        for (const auto& f : g) o << "   " << f.path << "\n";
    }
     if (d.hasDiff) {
        o << "\n--- Comparaison baseline ---\n";
        for (const auto& f : d.diff.added)    o << "[ADDED]    " << f.path << "\n";
        for (const auto& f : d.diff.removed)  o << "[REMOVED]  " << f.path << "\n";
        for (const auto& f : d.diff.modified) o << "[MODIFIED] " << f.path << "\n";
        for (const auto& f : d.diff.stealthy) o << "[STEALTH]  " << f.path << " (hash change, taille+mtime identiques)\n";
    }
    if (!d.errors.empty()) {
        o << "\n--- Erreurs ---\n";
        for (const auto& e : d.errors) o << e << "\n";
    }
    return bool(o);
}
bool writeHtmlReport(const ReportData& d, const std::string& path) {
    std::ofstream o(path);
    if (!o) return false;
    o << "<!doctype html><html><head><meta charset=\"utf-8\"><title>Forensics Report</title>"
         "<style>body{font-family:sans-serif;margin:2em}table{border-collapse:collapse;width:100%;margin-bottom:2em}"
         "td,th{border:1px solid #ccc;padding:4px 8px;font-size:13px;text-align:left}th{background:#eee}"
         ".HIGH{background:#fdd}.MEDIUM{background:#ffe9c7}.LOW{background:#ffc}code{font-size:11px}</style></head><body>"
         "<h1>Forensics Investigator - Rapport</h1><p><b>Cible:</b> " << esc(d.target)
      << "<br><b>Genere:</b> " << esc(d.generatedAt) << "<br><b>Fichiers:</b> " << d.files.size() << "</p>";

    o << "<h2>Findings (" << d.findings.size() << ")</h2><table><tr><th>Severite</th><th>Regle</th><th>Fichier</th><th>Detail</th></tr>";
    for (const auto& f : d.findings)
        o << "<tr class=\"" << toString(f.severity) << "\"><td>" << toString(f.severity) << "</td><td>" << esc(f.rule)
          << "</td><td>" << esc(f.path) << "</td><td>" << esc(f.detail) << "</td></tr>";
    o << "</table>";

    o << "<h2>Doublons (" << d.duplicates.size() << ")</h2><table><tr><th>SHA-256</th><th>Fichiers</th></tr>";
    for (const auto& g : d.duplicates) {
        if (g.empty()) continue;
        o << "<tr><td><code>" << g.front().sha256 << "</code></td><td>";
        for (const auto& f : g) o << esc(f.path) << "<br>";
        o << "</td></tr>";
    }
    o << "</table>";

    if (d.hasDiff) {
        o << "<h2>Comparaison baseline</h2><table><tr><th>Type</th><th>Fichier</th></tr>";
        for (const auto& f : d.diff.added)    o << "<tr><td>ADDED</td><td>" << esc(f.path) << "</td></tr>";
        for (const auto& f : d.diff.removed)  o << "<tr><td>REMOVED</td><td>" << esc(f.path) << "</td></tr>";
        for (const auto& f : d.diff.modified) o << "<tr><td>MODIFIED</td><td>" << esc(f.path) << "</td></tr>";
        for (const auto& f : d.diff.stealthy) o << "<tr class=\"HIGH\"><td>STEALTH</td><td>" << esc(f.path) << "</td></tr>";
        o << "</table>";
    }
    if (!d.errors.empty()) {
        o << "<h2>Erreurs (" << d.errors.size() << ")</h2><ul>";
        for (const auto& e : d.errors) o << "<li>" << esc(e) << "</li>";
        o << "</ul>";
    }
    o << "<h2>Inventaire</h2><table><tr><th>Fichier</th><th>Taille</th><th>SHA-256</th></tr>";
    for (const auto& f : d.files)
        o << "<tr><td>" << esc(f.path) << "</td><td>" << f.size << "</td><td><code>" << f.sha256 << "</code></td></tr>";
    o << "</table></body></html>";
    return bool(o);
}}

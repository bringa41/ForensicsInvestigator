#include "baseline.hpp"
#include "custody.hpp"
#include "report.hpp"
#include "rules.hpp"
#include "scanner.hpp"
#include "sha256.hpp"
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace fi;
static int fails = 0;
#define CHECK(c) do { if (!(c)) { std::cerr << "FAIL line " << __LINE__ << ": " #c "\n"; ++fails; } } while (0)
int main() {
    namespace fs = std::filesystem;
    const fs::path testDir = fs::temp_directory_path() / "forensics_investigator_tests";
    std::error_code fsError;
    fs::remove_all(testDir, fsError);
    fs::create_directories(testDir);
    // Vecteurs de test NIST
    CHECK(Sha256::hashString("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(Sha256::hashString("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(Sha256::hashString("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    CHECK(Sha256::hashString(std::string(1000, 'a')) ==
          "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3");

    // Diff baseline
    FileRecord a{"a", 1, 1, "h1"}, b{"b", 1, 1, "h2"}, a2{"a", 1, 1, "h1x"}, c{"c", 1, 1, "h3"};
    auto d = compareToBaseline({a, b}, {a2, c});
    CHECK(d.added.size() == 1 && d.removed.size() == 1 && d.modified.size() == 1 && d.stealthy.size() == 1);
    const fs::path baselinePath = testDir / "baseline.tsv";
    FileRecord saved{"sample.bin", 3, -17, Sha256::hashString("abc")};
    CHECK(saveBaseline({saved}, baselinePath.string()));
    std::vector<FileRecord> loaded;
    CHECK(loadBaseline(baselinePath.string(), loaded));
    CHECK(loaded.size() == 1 && loaded[0].path == saved.path && loaded[0].mtime == saved.mtime &&
          loaded[0].sha256 == saved.sha256);
    { std::ofstream badBase(baselinePath); badBase << "#FI-BASELINE-V1\nfile\tnope\t1\t" << saved.sha256 << "\n"; }
    CHECK(!loadBaseline(baselinePath.string(), loaded));
    CHECK(loaded.size() == 1 && loaded[0].path == saved.path); 
    std::remove("t_custody.log");
    CustodyLog l("t_custody.log");
    l.append("A", "1"); l.append("B", "2"); l.append("C", "3");
    int bad = -1;
    CHECK(l.verify(bad));
    { 
        std::ifstream in("t_custody.log"); std::string all, line; int n = 0;
        while (std::getline(in, line)) { if (++n == 2) line.replace(line.find("|B|"), 3, "|X|"); all += line + "\n"; }
        in.close(); std::ofstream out("t_custody.log"); out << all;
    }
    CHECK(!l.verify(bad) && bad == 2);
    CHECK(!l.append("SHOULD_NOT_APPEND", "after tampering"));
    std::remove("t_custody.log");
    const fs::path escapedLogPath = testDir / "escaped.log";
    CustodyLog escapedLog(escapedLogPath.string());
    CHECK(escapedLog.append("ACTION|WITH|PIPES", "line one\nline two|100%"));
    CHECK(escapedLog.verify(bad));
    { std::ofstream z("t_low.bin", std::ios::binary); for (int i = 0; i < 8192; ++i) z.put('A'); }
    { std::ofstream r("t_rand.bin", std::ios::binary); unsigned x = 12345;
      for (int i = 0; i < 65536; ++i) { x = x * 1664525u + 1013904223u; r.put(char(x >> 24)); } }
    CHECK(shannonEntropy("t_low.bin") < 0.1);
    CHECK(shannonEntropy("t_rand.bin") > 7.9);
    std::vector<Finding> fnd;
    FileRecord fr{"t_rand.bin", 65536, 0, "x"};
    HighEntropyRule().check(fr, fnd);
    CHECK(fnd.size() == 1);
    std::remove("t_low.bin"); std::remove("t_rand.bin");
    const fs::path scanDir = testDir / "scan";
    fs::create_directories(scanDir / "sub");
    { std::ofstream content(scanDir / "sub" / "item.txt", std::ios::binary); content << "abc"; }
    auto scan = scanDirectory(scanDir.string());
    CHECK(scan.errors.empty() && scan.files.size() == 1);
    CHECK(scan.files[0].sha256 == Sha256::hashString("abc") && scan.files[0].size == 3);
    const auto duplicateGroups = findDuplicates({
        FileRecord{"one", 3, 0, "same"}, FileRecord{"two", 3, 1, "same"},
        FileRecord{"empty", 0, 2, "same"}});
    CHECK(duplicateGroups.size() == 1 && duplicateGroups[0].size() == 2);
    auto invalidScan = scanDirectory((testDir / "missing").string());
    CHECK(invalidScan.files.empty() && !invalidScan.errors.empty());
    ReportData report;
    report.target = "<root & \"test\">";
    report.errors.push_back("bad <file> & details");
    const fs::path reportPath = testDir / "report.html";
    CHECK(writeHtmlReport(report, reportPath.string()));
    std::ifstream reportIn(reportPath);
    std::string html((std::istreambuf_iterator<char>(reportIn)), std::istreambuf_iterator<char>());
    CHECK(html.find("&lt;root &amp; &quot;test&quot;&gt;") != std::string::npos);
    CHECK(html.find("bad &lt;file&gt; &amp; details") != std::string::npos);
    std::cout << (fails ? "TESTS FAILED\n" : "ALL TESTS PASSED\n");
    fs::remove_all(testDir, fsError);
    return fails ? 1 : 0;
}

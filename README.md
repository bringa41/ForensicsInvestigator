# ForensicsInvestigator

Outil C++17 d'investigation forensique et d'intégrité de fichiers.

## Build
Requires CMake 3.16+ and a C++17 compiler. Configure, build, and run the tests:

    cmake -S . -B build
    cmake --build build --parallel
    ctest --test-dir build --output-on-failure

On Windows with MinGW-w64, make sure its `bin` directory is on `PATH` before
configuring. If CMake selects a different generator, specify one explicitly:

    cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_CXX_COMPILER=g++

Use a new build directory if `build/` already has a cache created for another
generator. Qt 6 Widgets is optional; the CLI and core tests do not depend on it.

## Usage
    forensics hash <file>
    forensics baseline <dir> baseline.tsv      # snapshot de référence
    forensics scan <dir> --report rapport.html # règles + doublons
    forensics compare <dir> baseline.tsv --report rapport.html
    forensics verify-log custody.log           # vérifie la chain of custody

## Architecture
- core/ : Qt-free (sha256, scanner, baseline, rules [Strategy], custody, report)
- app/  : CLI
- tests/: liés au core uniquement
- gui/ : Qt6 (ScanWorker dans un QThread, onglets Findings, Fichiers, Chain of custody) -> forensics_gui

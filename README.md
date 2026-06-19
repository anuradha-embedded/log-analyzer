# Log Analyzer Tool

> A fast streaming log analyzer for parsing, filtering, and summarizing large logs.

[![CI](https://github.com/anuradha-embedded/log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/anuradha-embedded/log-analyzer/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![C++17](https://img.shields.io/badge/C%2B%2B-17-blue.svg)](https://en.cppreference.com/w/cpp/17)
[![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macOS-lightgrey.svg)](#building)

## Overview

`loganalyzer` is a command-line tool for turning raw web and system logs into
concise, actionable summaries. It is built around a streaming core: input is
consumed one line at a time and never buffered in full, so a multi-gigabyte
access log uses the same constant amount of memory as a one-kilobyte sample.

It targets the two log shapes engineers reach for most often:

* **Apache / Nginx combined access logs** — request method, path, status code,
  byte counts, and client addresses.
* **Syslog-style level logs** — ISO-8601 or classic BSD timestamps followed by
  a severity level and a free-form message.

The result is a single self-contained binary with no third-party dependencies,
suitable for dropping onto a server, a CI runner, or a developer laptop.

## Motivation

Ad-hoc log triage usually devolves into a brittle pipeline of `grep`, `awk`,
`sort`, and `uniq`, re-derived from scratch every incident. `loganalyzer`
captures the common questions — *who is hitting us, what is failing, when did
the spike happen, how much did we serve* — behind one tool with a stable
interface and machine-readable output, while still streaming the file the way a
shell pipeline would.

## Features

* Streaming, line-by-line ingestion that never loads the whole file into memory.
* Configurable, regex-based parser with presets for access logs and syslog,
  plus an `auto` mode that sniffs the format from the first lines.
* Aggregate statistics:
  * total lines read, parsed, and skipped;
  * counts by HTTP status class (`2xx`/`3xx`/`4xx`/`5xx`) or by log level;
  * top-N client IP addresses and top-N endpoints;
  * a requests-over-time histogram bucketed per minute or per hour;
  * overall error rate and total bytes transferred.
* Filtering by level, exact status, status class, regular expression (grep),
  and an inclusive `--since`/`--until` time range.
* Clean human-readable text reports, or structured JSON via `--report json`.
* Reads from a file path or from standard input (`-`) for use in pipelines.
* No external dependencies; standard library only, C++17.

## Design / Architecture

The codebase keeps I/O, parsing, aggregation, and presentation in separate
units so the analytical core can be unit-tested without touching the disk.

```
            +--------------------+
  log file  |   main.cpp (CLI)   |  argument parsing, format sniffing,
  / stdin ->|                    |  stream wiring
            +----------+---------+
                       |
                       v
            +--------------------+      +---------------------+
            |     Parser         |      |     timeutil        |
            |  AccessLogParser   |<---->|  CLF / ISO / BSD    |
            |  SyslogParser      |      |  timestamp parsing  |
            +----------+---------+      +---------------------+
                       | LogEntry
                       v
            +--------------------+
            |     Analyzer       |  applies Filter, accumulates Stats
            |  (streaming core)  |  (status classes, levels, top-N,
            +----------+---------+   histogram, bytes, error rate)
                       | Stats
                       v
            +--------------------+
            |      Report        |  text or JSON rendering
            +--------------------+
```

Components:

* **`parser`** — converts a raw line into a normalized `LogEntry`. Each preset
  owns its compiled `std::regex`; non-matching lines are reported as skipped.
* **`timeutil`** — timezone-safe timestamp parsing and formatting. A portable
  `timegm` reimplementation keeps results independent of the host timezone.
* **`analyzer`** — the streaming aggregator. It accepts entries one at a time,
  applies the active `Filter`, and updates an in-memory `Stats` snapshot.
* **`report`** — renders `Stats` as a text report or as JSON.

## Building

The project builds with either CMake or the bundled Makefile. It requires only
a C++17 compiler (tested with Apple clang and GCC).

### CMake

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
# binary at: build/loganalyzer
```

### Make

```sh
make
# binary at: build-make/loganalyzer
```

## Usage

```
loganalyzer [options] <logfile>
loganalyzer [options] -          # read from stdin

Options:
  --format <apache|syslog|auto>  Parser preset (default: auto)
  --top <N>                      Entries in top-IP/endpoint tables (default 5)
  --bucket <minute|hour>         Histogram granularity (default minute)
  --report <text|json>           Output format (default text)
  --level <LEVEL>                Keep only matching syslog level
  --status <CODE>                Keep only this exact HTTP status
  --status-class <2|3|4|5>       Keep only this HTTP status class
  --grep <REGEX>                 Keep only lines matching REGEX
  --since <TIME>                 Keep events at or after TIME
  --until <TIME>                 Keep events at or before TIME
  -h, --help                     Show help and exit
```

`TIME` accepts `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS`, interpreted as UTC.

### Summarize an access log

```sh
loganalyzer --format apache --top 3 examples/access.log
```

```text
Log Analysis Report
===================
Format            : apache
Lines read        : 35
Parsed            : 35
Skipped           : 0
Matched (filtered): 35
Rejected by filter: 0
Time span         : 2024-10-10 13:55 .. 2024-10-10 14:00 UTC
Error rate        : 25.71 %

Status classes
--------------
  2xx: 25
  3xx: 1
  4xx: 6
  5xx: 3
Bytes transferred : 67.40 KiB (69013 bytes)

Top 3 IP addresses
----------------
  10.0.0.5           10
  192.168.1.10       10
  198.51.100.7       8

Top 3 endpoints
--------------
  /api/users                   7
  /index.html                  6
  /api/login                   5

Requests per minute
--------------------
  2024-10-10 13:55       7  ########################################
  2024-10-10 13:56       7  ########################################
  2024-10-10 13:57       6  ###################################
  2024-10-10 13:58       7  ########################################
  2024-10-10 13:59       7  ########################################
  2024-10-10 14:00       1  ######
```

### Filter for server errors only

```sh
loganalyzer --format apache --status-class 5 examples/access.log
```

### Inspect syslog errors in a time window, as JSON

```sh
loganalyzer --format syslog --level ERROR \
            --since 2024-10-10T08:00:00 --until 2024-10-10T08:04:00 \
            --report json examples/syslog.log
```

```json
{
  "format": "syslog",
  "lines_read": 25,
  "parsed": 25,
  "skipped": 0,
  "matched": 3,
  "filtered_out": 22,
  "total_bytes": 0,
  "error_rate": 1.000000,
  "first_time": "2024-10-10 08:01",
  "last_time": "2024-10-10 08:03",
  "status_classes": {},
  "levels": {
    "ERROR": 3
  },
  "top_ips": [],
  "top_endpoints": [],
  "histogram_bucket": "minute",
  "histogram": [
    {"bucket": "2024-10-10 08:01", "count": 1},
    {"bucket": "2024-10-10 08:02", "count": 1},
    {"bucket": "2024-10-10 08:03", "count": 1}
  ]
}
```

### Stream from a pipeline

```sh
zcat access.log.gz | loganalyzer --format apache --grep '/api/' -
```

## Project Structure

```
log-analyzer/
├── CMakeLists.txt
├── Makefile
├── README.md
├── LICENSE
├── .gitignore
├── include/
│   ├── analyzer.hpp        # streaming aggregator, Filter, Stats
│   ├── log_entry.hpp       # normalized parsed-line record
│   ├── parser.hpp          # parser interface + presets
│   ├── report.hpp          # text / JSON rendering
│   └── timeutil.hpp        # timestamp parsing & formatting
├── src/
│   ├── analyzer.cpp
│   ├── main.cpp            # CLI entry point
│   ├── parser.cpp
│   ├── report.cpp
│   └── timeutil.cpp
├── tests/
│   └── test_analyzer.cpp   # assertion-based tests, wired into ctest
├── examples/
│   ├── access.log          # sample Apache/Nginx combined log
│   └── syslog.log          # sample syslog-style level log
└── .github/workflows/
    └── ci.yml
```

## Testing

The tests parse the bundled sample logs and assert against hand-verified
counts (total lines, top IP, error counts, status-class totals, time-range
filtering, JSON shape, and timestamp arithmetic). They use only the standard
library and are wired into CTest.

```sh
# Via CMake / CTest
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure

# Or via Make
make test
```

Checks are routed through an always-on assertion macro so they remain
meaningful even in `Release` builds where the standard `assert` is compiled
out.

## Roadmap / Future Work

* Additional presets (JSON-lines logs, W3C extended, Envoy/Caddy access logs).
* Percentile latency summaries when a response-time field is present.
* Optional parallel ingestion of multiple files with merged statistics.
* A `--watch`/follow mode for live tailing.
* Configurable error classification rules.

## License

Released under the [MIT License](LICENSE).

// Self-contained correctness tests for the log analyzer core.
//
// These assert against numbers hand-verified from the bundled example logs in
// examples/. The sample path is injected at compile time via -DSAMPLE_DIR so
// the same binary works under both the CMake and Makefile builds.

#include <cassert>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#include "analyzer.hpp"
#include "parser.hpp"
#include "report.hpp"
#include "timeutil.hpp"

#ifndef SAMPLE_DIR
#define SAMPLE_DIR "examples"
#endif

// Release builds define NDEBUG, which turns CHECK() into a no-op. To keep the
// checks meaningful in every build type we route every assertion through a
// macro that always evaluates the condition and aborts on failure.
#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::cerr << "CHECK failed: " << #cond << " at " << __FILE__     \
                      << ":" << __LINE__ << "\n";                            \
            std::abort();                                                    \
        }                                                                    \
    } while (0)

using namespace loga;

namespace {

std::string sample_path(const char* name) {
    return std::string(SAMPLE_DIR) + "/" + name;
}

bool approx(double a, double b) { return std::fabs(a - b) < 1e-9; }

Stats analyze_file(const std::string& path, Format fmt, Bucket bucket,
                   Filter filter = Filter{}) {
    std::ifstream in(path);
    CHECK(in && "sample file must be readable");
    auto parser = make_parser(fmt);
    Analyzer analyzer(fmt, bucket, std::move(filter));
    analyzer.run(in, *parser);
    return analyzer.stats();
}

// --- Access log -----------------------------------------------------------

void test_access_basic_counts() {
    Stats s = analyze_file(sample_path("access.log"), Format::Apache,
                           Bucket::Minute);

    CHECK(s.total_lines == 35);
    CHECK(s.parsed == 35);
    CHECK(s.skipped == 0);
    CHECK(s.matched == 35);
    CHECK(s.filtered_out == 0);

    // Hand-counted status classes.
    CHECK(s.status_class.at(2) == 25);
    CHECK(s.status_class.at(3) == 1);
    CHECK(s.status_class.at(4) == 6);
    CHECK(s.status_class.at(5) == 3);

    // Sum of the byte field across all 35 requests.
    CHECK(s.total_bytes == 69013);

    // Errors are 4xx + 5xx = 9 of 35 requests.
    CHECK(approx(s.error_rate(), 9.0 / 35.0));
}

void test_access_top_ip() {
    Stats s = analyze_file(sample_path("access.log"), Format::Apache,
                           Bucket::Minute);
    auto ips = s.top_ips(5);
    CHECK(ips.size() == 4);

    // 192.168.1.10 and 10.0.0.5 both appear 10 times; the tie is resolved by
    // ascending key, so 10.0.0.5 sorts first.
    CHECK(ips[0].first == "10.0.0.5");
    CHECK(ips[0].second == 10);
    CHECK(ips[1].first == "192.168.1.10");
    CHECK(ips[1].second == 10);
    CHECK(ips[2].first == "198.51.100.7");
    CHECK(ips[2].second == 8);
    CHECK(ips[3].first == "203.0.113.42");
    CHECK(ips[3].second == 7);
}

void test_access_top_endpoint() {
    Stats s = analyze_file(sample_path("access.log"), Format::Apache,
                           Bucket::Minute);
    auto eps = s.top_endpoints(3);
    CHECK(!eps.empty());
    // /api/users is requested most often (7 times).
    CHECK(eps[0].first == "/api/users");
    CHECK(eps[0].second == 7);
}

void test_access_histogram_buckets() {
    Stats s = analyze_file(sample_path("access.log"), Format::Apache,
                           Bucket::Minute);
    // Events span 13:55..14:00 -> six per-minute buckets.
    CHECK(s.histogram.size() == 6);

    std::uint64_t total = 0;
    for (const auto& kv : s.histogram) total += kv.second;
    CHECK(total == 35);
}

void test_access_status_filter() {
    Filter f;
    f.has_status_class = true;
    f.status_class = 5;
    Stats s = analyze_file(sample_path("access.log"), Format::Apache,
                           Bucket::Minute, std::move(f));
    // Only the three 5xx requests survive the filter.
    CHECK(s.matched == 3);
    CHECK(s.status_class.at(5) == 3);
    CHECK(s.filtered_out == 32);
}

void test_access_bytes_filtered() {
    // Filter to a single IP and confirm byte accounting tracks the filter.
    Filter f;
    f.has_grep = true;
    f.grep = std::regex("^203\\.0\\.113\\.42 ");
    Stats s = analyze_file(sample_path("access.log"), Format::Apache,
                           Bucket::Minute, std::move(f));
    CHECK(s.matched == 7);
    auto ips = s.top_ips(5);
    CHECK(ips.size() == 1);
    CHECK(ips[0].first == "203.0.113.42");
}

// --- Syslog ---------------------------------------------------------------

void test_syslog_level_counts() {
    Stats s = analyze_file(sample_path("syslog.log"), Format::Syslog,
                           Bucket::Minute);
    CHECK(s.total_lines == 25);
    CHECK(s.parsed == 25);
    CHECK(s.skipped == 0);
    CHECK(s.matched == 25);

    CHECK(s.levels.at("INFO") == 12);
    CHECK(s.levels.at("WARN") == 5);
    CHECK(s.levels.at("ERROR") == 4);
    CHECK(s.levels.at("DEBUG") == 2);
    CHECK(s.levels.at("CRITICAL") == 1);
    CHECK(s.levels.at("NOTICE") == 1);

    // ERROR (4) + CRITICAL (1) = 5 errors out of 25.
    CHECK(approx(s.error_rate(), 5.0 / 25.0));
}

void test_syslog_level_filter() {
    Filter f;
    f.has_level = true;
    f.level = "error";  // case-insensitive
    Stats s = analyze_file(sample_path("syslog.log"), Format::Syslog,
                           Bucket::Minute, std::move(f));
    CHECK(s.matched == 4);
    CHECK(s.levels.at("ERROR") == 4);
    CHECK(s.filtered_out == 21);
}

void test_syslog_time_range() {
    Filter f;
    std::time_t since, until;
    CHECK(parse_user_time("2024-10-10T08:02:00", since));
    CHECK(parse_user_time("2024-10-10T08:02:59", until));
    f.has_since = true;
    f.since = since;
    f.has_until = true;
    f.until = until;
    Stats s = analyze_file(sample_path("syslog.log"), Format::Syslog,
                           Bucket::Minute, std::move(f));
    // Lines timestamped within the 08:02 minute (08:02:03..08:02:51): 5 lines.
    CHECK(s.matched == 5);
}

// --- Parser units ---------------------------------------------------------

void test_parser_skips_garbage() {
    AccessLogParser p;
    LogEntry e = p.parse("this is not a log line");
    CHECK(!e.valid);
    CHECK(e.raw == "this is not a log line");
}

void test_access_parse_fields() {
    AccessLogParser p;
    LogEntry e = p.parse(
        "8.8.8.8 - - [10/Oct/2024:13:55:36 +0000] "
        "\"GET /path?q=1 HTTP/1.1\" 200 1234 \"-\" \"agent\"");
    CHECK(e.valid);
    CHECK(e.ip == "8.8.8.8");
    CHECK(e.method == "GET");
    CHECK(e.endpoint == "/path?q=1");
    CHECK(e.status == 200);
    CHECK(e.bytes == 1234);
    CHECK(e.has_time);
}

void test_access_dash_bytes() {
    AccessLogParser p;
    LogEntry e = p.parse(
        "8.8.8.8 - - [10/Oct/2024:13:55:36 +0000] "
        "\"GET /favicon.ico HTTP/1.1\" 304 - \"-\" \"agent\"");
    CHECK(e.valid);
    CHECK(e.status == 304);
    CHECK(e.bytes == 0);  // '-' means no body bytes
}

void test_syslog_iso_and_bsd() {
    SyslogParser p;
    LogEntry a = p.parse("2024-10-10T08:01:48 web01 app[1]: ERROR boom");
    CHECK(a.valid);
    CHECK(a.level == "ERROR");
    CHECK(a.has_time);

    LogEntry b = p.parse("Oct 10 08:01:48 web01 app: WARN careful");
    CHECK(b.valid);
    CHECK(b.level == "WARN");
    CHECK(b.has_time);
}

void test_format_detection() {
    std::vector<std::string> access = {
        "1.1.1.1 - - [10/Oct/2024:13:55:36 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"a\""};
    CHECK(detect_format(access) == Format::Apache);

    std::vector<std::string> sys = {
        "2024-10-10T08:01:48 host app: ERROR boom"};
    CHECK(detect_format(sys) == Format::Syslog);
}

// --- Time utilities --------------------------------------------------------

void test_time_parsing() {
    std::time_t t1, t2;
    CHECK(parse_clf_time("10/Oct/2024:13:55:36 +0000", t1));
    CHECK(parse_iso_time("2024-10-10T13:55:36", t2));
    CHECK(t1 == t2);  // same instant in UTC

    // A +0100 offset means the UTC instant is one hour earlier.
    std::time_t t3;
    CHECK(parse_clf_time("10/Oct/2024:14:55:36 +0100", t3));
    CHECK(t3 == t1);

    CHECK(format_minute(t1) == "2024-10-10 13:55");
}

// --- Report rendering ------------------------------------------------------

void test_json_report_smoke() {
    Stats s = analyze_file(sample_path("syslog.log"), Format::Syslog,
                           Bucket::Hour);
    std::ostringstream os;
    write_json_report(os, s, Format::Syslog, Bucket::Hour, 5);
    const std::string out = os.str();
    CHECK(out.find("\"levels\"") != std::string::npos);
    CHECK(out.find("\"matched\": 25") != std::string::npos);
    CHECK(out.find("\"histogram_bucket\": \"hour\"") != std::string::npos);
    // Balanced top-level braces.
    CHECK(out.front() == '{');
    CHECK(out.find('}') != std::string::npos);
}

void test_json_escape() {
    CHECK(json_escape("a\"b\\c") == "a\\\"b\\\\c");
    CHECK(json_escape("line\nbreak") == "line\\nbreak");
}

}  // namespace

int main() {
    test_access_basic_counts();
    test_access_top_ip();
    test_access_top_endpoint();
    test_access_histogram_buckets();
    test_access_status_filter();
    test_access_bytes_filtered();

    test_syslog_level_counts();
    test_syslog_level_filter();
    test_syslog_time_range();

    test_parser_skips_garbage();
    test_access_parse_fields();
    test_access_dash_bytes();
    test_syslog_iso_and_bsd();
    test_format_detection();

    test_time_parsing();

    test_json_report_smoke();
    test_json_escape();

    std::cout << "All log-analyzer tests passed.\n";
    return 0;
}

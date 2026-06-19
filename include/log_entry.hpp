#ifndef LOGANALYZER_LOG_ENTRY_HPP
#define LOGANALYZER_LOG_ENTRY_HPP

#include <cstdint>
#include <ctime>
#include <string>

namespace loga {

// A normalized representation of a single log line, produced by a Parser.
// The two supported formats (access logs and syslog-style level logs) populate
// overlapping but distinct subsets of these fields; unused fields keep their
// default values so downstream code can branch on `valid` and `has_time`.
struct LogEntry {
    // Wall-clock time of the event. `has_time` indicates whether the parser
    // was able to extract a usable timestamp from the line.
    std::time_t time = 0;
    bool has_time = false;

    // True when the line matched the configured parser pattern.
    bool valid = false;

    // Access-log oriented fields.
    std::string ip;        // client address
    std::string method;    // HTTP method (GET, POST, ...)
    std::string endpoint;  // request path
    int status = 0;        // HTTP status code (0 when not applicable)
    std::uint64_t bytes = 0;

    // Syslog oriented fields.
    std::string level;     // INFO / WARN / ERROR / ...
    std::string message;   // free-form message text

    // The raw, untouched source line. Retained for regex grep filtering.
    std::string raw;
};

}  // namespace loga

#endif  // LOGANALYZER_LOG_ENTRY_HPP

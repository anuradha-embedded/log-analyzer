#ifndef LOGANALYZER_PARSER_HPP
#define LOGANALYZER_PARSER_HPP

#include <memory>
#include <regex>
#include <string>
#include <vector>

#include "log_entry.hpp"

namespace loga {

// Supported parser presets. `Auto` lets the analyzer sniff a format from the
// first non-empty lines so the tool is usable without an explicit --format.
enum class Format { Apache, Syslog, Auto };

Format format_from_string(const std::string& s);
const char* format_name(Format f);

// Abstract line parser. Implementations are stateless with respect to the
// stream and convert a single raw line into a normalized LogEntry.
class Parser {
public:
    virtual ~Parser() = default;

    // Parse one line (without trailing newline). On a non-matching line the
    // returned entry has `valid == false`; the raw text is always preserved.
    virtual LogEntry parse(const std::string& line) const = 0;
};

// Combined-format access-log parser, e.g.
//   1.2.3.4 - - [10/Oct/2024:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326 "-" "curl/8.0"
class AccessLogParser : public Parser {
public:
    AccessLogParser();
    LogEntry parse(const std::string& line) const override;

private:
    std::regex line_re_;
};

// Generic syslog-style parser for lines carrying a severity level, e.g.
//   2024-10-10T13:55:36 host service[123]: ERROR something failed
//   Oct 10 13:55:36 host service: WARN disk almost full
class SyslogParser : public Parser {
public:
    SyslogParser();
    LogEntry parse(const std::string& line) const override;

private:
    std::regex iso_re_;
    std::regex bsd_re_;
};

// Construct a parser for the requested format.
std::unique_ptr<Parser> make_parser(Format f);

// Inspect a handful of sample lines and guess the most likely format.
Format detect_format(const std::vector<std::string>& sample);

}  // namespace loga

#endif  // LOGANALYZER_PARSER_HPP

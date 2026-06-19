#include "parser.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <vector>

#include "timeutil.hpp"

namespace loga {

namespace {

// Year used to anchor BSD-syslog timestamps, which omit the year. We use the
// current calendar year, which matches how syslog readers behave in practice.
int current_year() {
    std::time_t now = std::time(nullptr);
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &now);
#else
    gmtime_r(&now, &tm);
#endif
    return tm.tm_year + 1900;
}

std::string to_upper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::toupper(c); });
    return s;
}

}  // namespace

Format format_from_string(const std::string& s) {
    if (s == "apache" || s == "nginx" || s == "access") return Format::Apache;
    if (s == "syslog" || s == "level") return Format::Syslog;
    return Format::Auto;
}

const char* format_name(Format f) {
    switch (f) {
        case Format::Apache: return "apache";
        case Format::Syslog: return "syslog";
        case Format::Auto: return "auto";
    }
    return "auto";
}

// --- AccessLogParser -------------------------------------------------------

AccessLogParser::AccessLogParser()
    : line_re_(
          // ip ... [time] "method path proto" status bytes ...
          R"(^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+")"
          R"(([A-Z]+)\s+(\S+)\s+[^"]*"\s+(\d{3})\s+(\d+|-))",
          std::regex::optimize) {}

LogEntry AccessLogParser::parse(const std::string& line) const {
    LogEntry e;
    e.raw = line;
    std::smatch m;
    if (!std::regex_search(line, m, line_re_)) {
        return e;  // valid == false
    }
    e.valid = true;
    e.ip = m[1].str();
    e.method = m[3].str();
    e.endpoint = m[4].str();
    e.status = std::atoi(m[5].str().c_str());

    const std::string bytes = m[6].str();
    if (bytes != "-") {
        e.bytes = std::strtoull(bytes.c_str(), nullptr, 10);
    }

    std::time_t t;
    if (parse_clf_time(m[2].str(), t)) {
        e.time = t;
        e.has_time = true;
    }
    return e;
}

// --- SyslogParser ----------------------------------------------------------

SyslogParser::SyslogParser()
    : iso_re_(
          // ISO timestamp, optional host/tag, then LEVEL, then message.
          R"(^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*)\s+.*?\b)"
          R"((TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|CRIT(?:ICAL)?|ALERT|EMERG|FATAL)\b\s*:?\s*(.*)$)",
          std::regex::optimize | std::regex::icase),
      bsd_re_(
          // BSD timestamp "Mon DD HH:MM:SS", then LEVEL, then message.
          R"(^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+.*?\b)"
          R"((TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|CRIT(?:ICAL)?|ALERT|EMERG|FATAL)\b\s*:?\s*(.*)$)",
          std::regex::optimize | std::regex::icase) {}

LogEntry SyslogParser::parse(const std::string& line) const {
    LogEntry e;
    e.raw = line;

    std::smatch m;
    if (std::regex_search(line, m, iso_re_)) {
        e.valid = true;
        e.level = to_upper(m[2].str());
        e.message = m[3].str();
        std::time_t t;
        if (parse_iso_time(m[1].str(), t)) {
            e.time = t;
            e.has_time = true;
        }
        return e;
    }
    if (std::regex_search(line, m, bsd_re_)) {
        e.valid = true;
        e.level = to_upper(m[2].str());
        e.message = m[3].str();
        std::time_t t;
        if (parse_bsd_time(m[1].str(), current_year(), t)) {
            e.time = t;
            e.has_time = true;
        }
        return e;
    }
    return e;  // valid == false
}

// --- Factory and detection -------------------------------------------------

std::unique_ptr<Parser> make_parser(Format f) {
    if (f == Format::Syslog) {
        return std::unique_ptr<Parser>(new SyslogParser());
    }
    // Apache is the default concrete parser; Auto is resolved before this call.
    return std::unique_ptr<Parser>(new AccessLogParser());
}

Format detect_format(const std::vector<std::string>& sample) {
    AccessLogParser access;
    SyslogParser syslog;
    int access_hits = 0;
    int syslog_hits = 0;
    for (const std::string& line : sample) {
        if (line.empty()) continue;
        if (access.parse(line).valid) ++access_hits;
        if (syslog.parse(line).valid) ++syslog_hits;
    }
    if (access_hits == 0 && syslog_hits == 0) {
        return Format::Apache;  // best-effort default
    }
    return access_hits >= syslog_hits ? Format::Apache : Format::Syslog;
}

}  // namespace loga

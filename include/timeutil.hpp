#ifndef LOGANALYZER_TIMEUTIL_HPP
#define LOGANALYZER_TIMEUTIL_HPP

#include <ctime>
#include <string>

namespace loga {

// Parse the Apache/CLF time field "10/Oct/2024:13:55:36 +0000" into a UTC
// time_t. Returns true on success. The numeric offset is honoured so that
// histogram buckets and time-range filters compare like-for-like.
bool parse_clf_time(const std::string& s, std::time_t& out);

// Parse an ISO-8601-ish timestamp "2024-10-10T13:55:36" (optionally with a
// trailing 'Z' or " +0000" offset) into a UTC time_t.
bool parse_iso_time(const std::string& s, std::time_t& out);

// Parse a BSD syslog timestamp "Oct 10 13:55:36". As the classic format omits
// the year, `assume_year` supplies it. Interpreted as UTC.
bool parse_bsd_time(const std::string& s, int assume_year, std::time_t& out);

// Parse a user-supplied --since/--until value. Accepts either a full
// "YYYY-MM-DDTHH:MM:SS" timestamp or a bare "YYYY-MM-DD" date (treated as
// midnight UTC). Returns true on success.
bool parse_user_time(const std::string& s, std::time_t& out);

// Render a UTC time_t as "YYYY-MM-DD HH:MM" for human-readable reports.
std::string format_minute(std::time_t t);

// Convert broken-down UTC fields to time_t without consulting the local zone.
std::time_t timegm_utc(std::tm& tm);

}  // namespace loga

#endif  // LOGANALYZER_TIMEUTIL_HPP

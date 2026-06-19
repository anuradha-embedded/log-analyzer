#include "timeutil.hpp"

#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace loga {

namespace {

// Map a three-letter English month abbreviation to a 0-based month index.
// Returns -1 when the token is not recognized.
int month_index(const std::string& mon) {
    static const std::array<const char*, 12> names = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    for (int i = 0; i < 12; ++i) {
        if (mon == names[static_cast<std::size_t>(i)]) {
            return i;
        }
    }
    return -1;
}

// Apply a "+HHMM" / "-HHMM" numeric offset (in seconds) so that a local
// wall-clock time is shifted back to UTC.
std::time_t apply_offset(std::time_t utc_guess, int sign, int oh, int om) {
    long off = static_cast<long>(oh) * 3600 + static_cast<long>(om) * 60;
    return utc_guess - sign * off;
}

}  // namespace

std::time_t timegm_utc(std::tm& tm) {
    // Portable timegm replacement: derive the day count from the proleptic
    // Gregorian calendar so we never touch the local timezone database.
    static const int cumulative[12] = {0, 31, 59, 90, 120, 151,
                                        181, 212, 243, 273, 304, 334};
    int year = tm.tm_year + 1900;
    int month = tm.tm_mon;  // 0-based
    long days = 0;

    // Whole years since the epoch.
    for (int y = 1970; y < year; ++y) {
        bool leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        days += leap ? 366 : 365;
    }
    days += cumulative[month];
    bool leap_this = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    if (month > 1 && leap_this) {
        days += 1;
    }
    days += tm.tm_mday - 1;

    return static_cast<std::time_t>(days) * 86400 +
           tm.tm_hour * 3600 + tm.tm_min * 60 + tm.tm_sec;
}

bool parse_clf_time(const std::string& s, std::time_t& out) {
    // Expected: 10/Oct/2024:13:55:36 +0000
    char mon[4] = {0};
    int day = 0, year = 0, hh = 0, mm = 0, ss = 0;
    char sign = '+';
    int oh = 0, om = 0;

    int n = std::sscanf(s.c_str(), "%2d/%3[A-Za-z]/%4d:%2d:%2d:%2d %c%2d%2d",
                        &day, mon, &year, &hh, &mm, &ss, &sign, &oh, &om);
    if (n < 6) {
        return false;
    }
    int mi = month_index(mon);
    if (mi < 0) {
        return false;
    }

    std::tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = mi;
    tm.tm_mday = day;
    tm.tm_hour = hh;
    tm.tm_min = mm;
    tm.tm_sec = ss;

    std::time_t utc = timegm_utc(tm);
    if (n >= 9) {
        utc = apply_offset(utc, sign == '-' ? -1 : 1, oh, om);
    }
    out = utc;
    return true;
}

bool parse_iso_time(const std::string& s, std::time_t& out) {
    // Expected: 2024-10-10T13:55:36  (optionally Z or " +0000")
    int year = 0, mon = 0, day = 0, hh = 0, mm = 0, ss = 0;
    int n = std::sscanf(s.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d",
                        &year, &mon, &day, &hh, &mm, &ss);
    if (n < 6) {
        // Tolerate a space separator in place of 'T'.
        n = std::sscanf(s.c_str(), "%4d-%2d-%2d %2d:%2d:%2d",
                        &year, &mon, &day, &hh, &mm, &ss);
    }
    if (n < 6 || mon < 1 || mon > 12) {
        return false;
    }

    std::tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = mon - 1;
    tm.tm_mday = day;
    tm.tm_hour = hh;
    tm.tm_min = mm;
    tm.tm_sec = ss;
    out = timegm_utc(tm);

    // Honour an explicit numeric offset if present after the seconds field.
    std::size_t pos = s.find_first_of("+-", 19);
    if (pos != std::string::npos && pos + 4 < s.size()) {
        char sign = s[pos];
        int oh = 0, om = 0;
        if (std::sscanf(s.c_str() + pos + 1, "%2d%*[:]%2d", &oh, &om) >= 1) {
            out = apply_offset(out, sign == '-' ? -1 : 1, oh, om);
        }
    }
    return true;
}

bool parse_bsd_time(const std::string& s, int assume_year, std::time_t& out) {
    // Expected: Oct 10 13:55:36  (day may be space-padded)
    char mon[4] = {0};
    int day = 0, hh = 0, mm = 0, ss = 0;
    int n = std::sscanf(s.c_str(), "%3s %2d %2d:%2d:%2d",
                        mon, &day, &hh, &mm, &ss);
    if (n < 5) {
        return false;
    }
    int mi = month_index(mon);
    if (mi < 0) {
        return false;
    }
    std::tm tm{};
    tm.tm_year = assume_year - 1900;
    tm.tm_mon = mi;
    tm.tm_mday = day;
    tm.tm_hour = hh;
    tm.tm_min = mm;
    tm.tm_sec = ss;
    out = timegm_utc(tm);
    return true;
}

bool parse_user_time(const std::string& s, std::time_t& out) {
    if (parse_iso_time(s, out)) {
        return true;
    }
    // Bare date -> midnight UTC.
    int year = 0, mon = 0, day = 0;
    if (std::sscanf(s.c_str(), "%4d-%2d-%2d", &year, &mon, &day) == 3 &&
        mon >= 1 && mon <= 12) {
        std::tm tm{};
        tm.tm_year = year - 1900;
        tm.tm_mon = mon - 1;
        tm.tm_mday = day;
        out = timegm_utc(tm);
        return true;
    }
    return false;
}

std::string format_minute(std::time_t t) {
    std::tm tm{};
#if defined(_WIN32)
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d",
                  tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min);
    return std::string(buf);
}

}  // namespace loga

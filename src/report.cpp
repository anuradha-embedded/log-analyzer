#include "report.hpp"

#include <cstdio>
#include <iomanip>
#include <sstream>

#include "timeutil.hpp"

namespace loga {

ReportFormat report_format_from_string(const std::string& s) {
    if (s == "json") return ReportFormat::Json;
    return ReportFormat::Text;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned char>(c));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

namespace {

const char* bucket_label(Bucket b) {
    return b == Bucket::Hour ? "hour" : "minute";
}

std::string format_bucket_key(std::time_t t, Bucket b) {
    std::string s = format_minute(t);
    if (b == Bucket::Hour) {
        // "YYYY-MM-DD HH:MM" -> "YYYY-MM-DD HH:00"
        if (s.size() >= 16) {
            s[14] = '0';
            s[15] = '0';
        }
    }
    return s;
}

// Render a horizontal bar scaled to the busiest bucket (max 40 columns).
std::string bar(std::uint64_t count, std::uint64_t max) {
    if (max == 0) return std::string();
    std::size_t width = static_cast<std::size_t>(
        (count * 40 + max - 1) / max);  // round up so non-zero shows
    return std::string(width, '#');
}

std::string human_bytes(std::uint64_t b) {
    const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = static_cast<double>(b);
    int u = 0;
    while (v >= 1024.0 && u < 4) {
        v /= 1024.0;
        ++u;
    }
    std::ostringstream os;
    if (u == 0) {
        os << b << " B";
    } else {
        os << std::fixed << std::setprecision(2) << v << " " << units[u];
    }
    return os.str();
}

}  // namespace

void write_text_report(std::ostream& os, const Stats& s, Format fmt,
                       Bucket bucket, std::size_t top_n) {
    os << "Log Analysis Report\n";
    os << "===================\n";
    os << "Format            : " << format_name(fmt) << "\n";
    os << "Lines read        : " << s.total_lines << "\n";
    os << "Parsed            : " << s.parsed << "\n";
    os << "Skipped           : " << s.skipped << "\n";
    os << "Matched (filtered): " << s.matched << "\n";
    os << "Rejected by filter: " << s.filtered_out << "\n";

    if (s.has_time_span) {
        os << "Time span         : " << format_minute(s.first_time) << " .. "
           << format_minute(s.last_time) << " UTC\n";
    }

    os << std::fixed << std::setprecision(2);
    os << "Error rate        : " << (s.error_rate() * 100.0) << " %\n";

    if (!s.status_class.empty()) {
        os << "\nStatus classes\n--------------\n";
        for (const auto& kv : s.status_class) {
            if (kv.first == 0) {
                os << "  ???: " << kv.second << "\n";
            } else {
                os << "  " << kv.first << "xx: " << kv.second << "\n";
            }
        }
        os << "Bytes transferred : " << human_bytes(s.total_bytes) << " ("
           << s.total_bytes << " bytes)\n";
    }

    if (!s.levels.empty()) {
        os << "\nLog levels\n----------\n";
        for (const auto& kv : s.levels) {
            os << "  " << std::left << std::setw(10) << kv.first << " "
               << kv.second << "\n";
        }
    }

    auto ips = s.top_ips(top_n);
    if (!ips.empty()) {
        os << "\nTop " << ips.size() << " IP addresses\n----------------\n";
        for (const auto& kv : ips) {
            os << "  " << std::left << std::setw(18) << kv.first << " "
               << kv.second << "\n";
        }
    }

    auto eps = s.top_endpoints(top_n);
    if (!eps.empty()) {
        os << "\nTop " << eps.size() << " endpoints\n--------------\n";
        for (const auto& kv : eps) {
            os << "  " << std::left << std::setw(28) << kv.first << " "
               << kv.second << "\n";
        }
    }

    if (!s.histogram.empty()) {
        std::uint64_t max = 0;
        for (const auto& kv : s.histogram) {
            if (kv.second > max) max = kv.second;
        }
        os << "\nRequests per " << bucket_label(bucket)
           << "\n--------------------\n";
        for (const auto& kv : s.histogram) {
            os << "  " << format_bucket_key(kv.first, bucket) << "  "
               << std::right << std::setw(6) << kv.second << "  "
               << bar(kv.second, max) << "\n";
        }
    }
}

void write_json_report(std::ostream& os, const Stats& s, Format fmt,
                       Bucket bucket, std::size_t top_n) {
    auto ips = s.top_ips(top_n);
    auto eps = s.top_endpoints(top_n);

    os << "{\n";
    os << "  \"format\": \"" << format_name(fmt) << "\",\n";
    os << "  \"lines_read\": " << s.total_lines << ",\n";
    os << "  \"parsed\": " << s.parsed << ",\n";
    os << "  \"skipped\": " << s.skipped << ",\n";
    os << "  \"matched\": " << s.matched << ",\n";
    os << "  \"filtered_out\": " << s.filtered_out << ",\n";
    os << "  \"total_bytes\": " << s.total_bytes << ",\n";

    os << std::fixed << std::setprecision(6);
    os << "  \"error_rate\": " << s.error_rate() << ",\n";

    if (s.has_time_span) {
        os << "  \"first_time\": \"" << format_minute(s.first_time)
           << "\",\n";
        os << "  \"last_time\": \"" << format_minute(s.last_time) << "\",\n";
    }

    os << "  \"status_classes\": {";
    bool first = true;
    for (const auto& kv : s.status_class) {
        if (!first) os << ",";
        first = false;
        os << "\n    \"" << (kv.first == 0 ? std::string("unknown")
                                           : std::to_string(kv.first) + "xx")
           << "\": " << kv.second;
    }
    os << (first ? "}" : "\n  }") << ",\n";

    os << "  \"levels\": {";
    first = true;
    for (const auto& kv : s.levels) {
        if (!first) os << ",";
        first = false;
        os << "\n    \"" << json_escape(kv.first) << "\": " << kv.second;
    }
    os << (first ? "}" : "\n  }") << ",\n";

    auto emit_pairs = [&os](const char* key,
                            const std::vector<std::pair<std::string,
                                                        std::uint64_t>>& v,
                            bool trailing_comma) {
        os << "  \"" << key << "\": [";
        bool f = true;
        for (const auto& kv : v) {
            if (!f) os << ",";
            f = false;
            os << "\n    {\"key\": \"" << json_escape(kv.first)
               << "\", \"count\": " << kv.second << "}";
        }
        os << (f ? "]" : "\n  ]") << (trailing_comma ? ",\n" : "\n");
    };

    emit_pairs("top_ips", ips, true);
    emit_pairs("top_endpoints", eps, true);

    os << "  \"histogram_bucket\": \"" << bucket_label(bucket) << "\",\n";
    os << "  \"histogram\": [";
    first = true;
    for (const auto& kv : s.histogram) {
        if (!first) os << ",";
        first = false;
        os << "\n    {\"bucket\": \"" << format_bucket_key(kv.first, bucket)
           << "\", \"count\": " << kv.second << "}";
    }
    os << (first ? "]" : "\n  ]") << "\n";
    os << "}\n";
}

}  // namespace loga

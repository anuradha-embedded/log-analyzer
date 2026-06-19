#include "analyzer.hpp"

#include <algorithm>
#include <cctype>
#include <istream>
#include <string>

namespace loga {

namespace {

std::string upper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::toupper(c); });
    return s;
}

// Map an HTTP status code to its leading class digit (2xx -> 2, etc.).
int status_class_of(int status) {
    if (status >= 100 && status < 600) {
        return status / 100;
    }
    return 0;
}

// Stable top-N selection: highest count first, ties broken by ascending key.
std::vector<std::pair<std::string, std::uint64_t>> top_n(
    const std::unordered_map<std::string, std::uint64_t>& counts,
    std::size_t n) {
    std::vector<std::pair<std::string, std::uint64_t>> v(counts.begin(),
                                                         counts.end());
    std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
        if (a.second != b.second) return a.second > b.second;
        return a.first < b.first;
    });
    if (v.size() > n) {
        v.resize(n);
    }
    return v;
}

}  // namespace

bool Filter::accepts(const LogEntry& e) const {
    if (has_level) {
        if (upper(e.level) != upper(level)) return false;
    }
    if (has_status) {
        if (e.status != status) return false;
    }
    if (has_status_class) {
        if (status_class_of(e.status) != status_class) return false;
    }
    if (has_grep) {
        if (!std::regex_search(e.raw, grep)) return false;
    }
    if (has_since) {
        if (!e.has_time || e.time < since) return false;
    }
    if (has_until) {
        if (!e.has_time || e.time > until) return false;
    }
    return true;
}

double Stats::error_rate() const {
    if (matched == 0) return 0.0;
    std::uint64_t errors = 0;
    // Access-log errors: 4xx + 5xx.
    auto it4 = status_class.find(4);
    auto it5 = status_class.find(5);
    if (it4 != status_class.end()) errors += it4->second;
    if (it5 != status_class.end()) errors += it5->second;
    // Severity errors: ERROR and above.
    for (const auto& kv : levels) {
        const std::string& lvl = kv.first;
        if (lvl == "ERROR" || lvl == "ERR" || lvl == "CRIT" ||
            lvl == "CRITICAL" || lvl == "ALERT" || lvl == "EMERG" ||
            lvl == "FATAL") {
            errors += kv.second;
        }
    }
    return static_cast<double>(errors) / static_cast<double>(matched);
}

std::vector<std::pair<std::string, std::uint64_t>> Stats::top_ips(
    std::size_t n) const {
    return top_n(ip_counts, n);
}

std::vector<std::pair<std::string, std::uint64_t>> Stats::top_endpoints(
    std::size_t n) const {
    return top_n(endpoint_counts, n);
}

Analyzer::Analyzer(Format format, Bucket bucket, Filter filter)
    : format_(format), bucket_(bucket), filter_(std::move(filter)) {}

std::time_t Analyzer::bucket_start(std::time_t t) const {
    if (bucket_ == Bucket::Hour) {
        return t - (t % 3600);
    }
    return t - (t % 60);
}

void Analyzer::ingest(const LogEntry& entry) {    stats_.total_lines += 1;
    if (!entry.valid) {
        stats_.skipped += 1;
        return;
    }
    stats_.parsed += 1;

    if (!filter_.accepts(entry)) {
        stats_.filtered_out += 1;
        return;
    }
    stats_.matched += 1;

    // Byte accounting and status classes (access logs).
    if (entry.status != 0) {
        stats_.status_class[status_class_of(entry.status)] += 1;
    }
    stats_.total_bytes += entry.bytes;

    if (!entry.level.empty()) {
        stats_.levels[entry.level] += 1;
    }
    if (!entry.ip.empty()) {
        stats_.ip_counts[entry.ip] += 1;
    }
    if (!entry.endpoint.empty()) {
        stats_.endpoint_counts[entry.endpoint] += 1;
    }

    if (entry.has_time) {
        stats_.histogram[bucket_start(entry.time)] += 1;
        if (!stats_.has_time_span) {
            stats_.has_time_span = true;
            stats_.first_time = entry.time;
            stats_.last_time = entry.time;
        } else {
            if (entry.time < stats_.first_time) stats_.first_time = entry.time;
            if (entry.time > stats_.last_time) stats_.last_time = entry.time;
        }
    }
}

const Stats& Analyzer::run(std::istream& in, const Parser& parser) {
    std::string line;
    while (std::getline(in, line)) {
        // Tolerate Windows CRLF input without buffering the file.
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            stats_.total_lines += 1;
            stats_.skipped += 1;
            continue;
        }
        ingest(parser.parse(line));
    }
    return stats_;
}

}  // namespace loga

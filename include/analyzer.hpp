#ifndef LOGANALYZER_ANALYZER_HPP
#define LOGANALYZER_ANALYZER_HPP

#include <cstdint>
#include <ctime>
#include <map>
#include <regex>
#include <string>
#include <unordered_map>
#include <vector>

#include "log_entry.hpp"
#include "parser.hpp"

namespace loga {

// Granularity of the requests-over-time histogram.
enum class Bucket { Minute, Hour };

// Filtering predicates applied to each parsed entry before it contributes to
// the statistics. A filter is "inactive" when its corresponding flag is unset.
struct Filter {
    bool has_level = false;
    std::string level;  // matched case-insensitively against LogEntry::level

    bool has_status = false;
    int status = 0;  // exact HTTP status match

    bool has_status_class = false;
    int status_class = 0;  // 2,3,4,5 -> 2xx,3xx,4xx,5xx

    bool has_grep = false;
    std::regex grep;  // matched against the raw line

    bool has_since = false;
    std::time_t since = 0;

    bool has_until = false;
    std::time_t until = 0;

    // Returns true when the entry passes every active predicate.
    bool accepts(const LogEntry& e) const;
};

// Aggregated results produced by streaming a log through an Analyzer.
struct Stats {
    std::uint64_t total_lines = 0;    // physical lines read
    std::uint64_t parsed = 0;         // lines that matched the parser
    std::uint64_t skipped = 0;        // lines that failed to parse
    std::uint64_t matched = 0;        // parsed lines that passed the filter
    std::uint64_t filtered_out = 0;   // parsed lines rejected by the filter

    std::uint64_t total_bytes = 0;    // sum of access-log byte counts (matched)

    // HTTP status class -> count (keys 2,3,4,5; 1 for 1xx; 0 for unknown).
    std::map<int, std::uint64_t> status_class;
    // Severity level -> count (uppercased).
    std::map<std::string, std::uint64_t> levels;

    // Frequency tables for top-N reporting.
    std::unordered_map<std::string, std::uint64_t> ip_counts;
    std::unordered_map<std::string, std::uint64_t> endpoint_counts;

    // Bucketed event counts keyed by bucket-start time_t (ordered).
    std::map<std::time_t, std::uint64_t> histogram;

    bool has_time_span = false;
    std::time_t first_time = 0;
    std::time_t last_time = 0;

    // Fraction of matched events classified as errors, in [0, 1].
    double error_rate() const;

    // Return the N highest-frequency keys (descending count, then key asc).
    std::vector<std::pair<std::string, std::uint64_t>> top_ips(std::size_t n) const;
    std::vector<std::pair<std::string, std::uint64_t>> top_endpoints(std::size_t n) const;
};

// Streaming analyzer: feed it parsed entries one at a time, then read Stats.
// Keeping the per-entry update separate from I/O makes the core easy to test.
class Analyzer {
public:
    Analyzer(Format format, Bucket bucket, Filter filter);

    // Account for one raw line plus its parsed form. `raw_seen` should be true
    // for every physical line read (so empty/garbage lines count as skipped).
    void ingest(const LogEntry& entry);

    // Stream an open input, parsing and ingesting line by line. Never buffers
    // the whole file. Returns the populated Stats by const reference.
    const Stats& run(std::istream& in, const Parser& parser);

    const Stats& stats() const { return stats_; }
    Format format() const { return format_; }
    Bucket bucket() const { return bucket_; }

private:
    Format format_;
    Bucket bucket_;
    Filter filter_;
    Stats stats_;

    std::time_t bucket_start(std::time_t t) const;
};

}  // namespace loga

#endif  // LOGANALYZER_ANALYZER_HPP

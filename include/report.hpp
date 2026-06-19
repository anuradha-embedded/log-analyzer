#ifndef LOGANALYZER_REPORT_HPP
#define LOGANALYZER_REPORT_HPP

#include <ostream>
#include <string>

#include "analyzer.hpp"

namespace loga {

// Output formats for the final report.
enum class ReportFormat { Text, Json };

ReportFormat report_format_from_string(const std::string& s);

// Render the aggregated statistics. `top_n` controls how many entries appear
// in the top-IP / top-endpoint tables.
void write_text_report(std::ostream& os, const Stats& stats, Format fmt,
                       Bucket bucket, std::size_t top_n);

void write_json_report(std::ostream& os, const Stats& stats, Format fmt,
                       Bucket bucket, std::size_t top_n);

// Escape a string for safe inclusion inside a JSON double-quoted literal.
std::string json_escape(const std::string& s);

}  // namespace loga

#endif  // LOGANALYZER_REPORT_HPP

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

#include "analyzer.hpp"
#include "parser.hpp"
#include "report.hpp"
#include "timeutil.hpp"

namespace {

const char* kUsage =
    "loganalyzer - streaming log analyzer\n"
    "\n"
    "Usage:\n"
    "  loganalyzer [options] <logfile>\n"
    "  loganalyzer [options] -          (read from stdin)\n"
    "\n"
    "Options:\n"
    "  --format <apache|syslog|auto>  Parser preset (default: auto)\n"
    "  --top <N>                      Entries in top-IP/endpoint tables (default 5)\n"
    "  --bucket <minute|hour>         Histogram granularity (default minute)\n"
    "  --report <text|json>           Output format (default text)\n"
    "  --level <LEVEL>                Keep only matching syslog level\n"
    "  --status <CODE>                Keep only this exact HTTP status\n"
    "  --status-class <2|3|4|5>       Keep only this HTTP status class\n"
    "  --grep <REGEX>                 Keep only lines matching REGEX\n"
    "  --since <TIME>                 Keep events at or after TIME\n"
    "  --until <TIME>                 Keep events at or before TIME\n"
    "  -h, --help                     Show this help and exit\n"
    "\n"
    "TIME accepts 'YYYY-MM-DD' or 'YYYY-MM-DDTHH:MM:SS' (interpreted as UTC).\n";

// Fetch the value that must follow a flag; prints an error and returns false
// if the argument list is exhausted.
bool next_value(int argc, char** argv, int& i, const char* flag,
                std::string& out) {
    if (i + 1 >= argc) {
        std::cerr << "error: option " << flag << " requires a value\n";
        return false;
    }
    out = argv[++i];
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    using namespace loga;

    Format format = Format::Auto;
    Bucket bucket = Bucket::Minute;
    ReportFormat report = ReportFormat::Text;
    std::size_t top = 5;
    Filter filter;
    std::string path;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        std::string val;

        if (arg == "-h" || arg == "--help") {
            std::cout << kUsage;
            return 0;
        } else if (arg == "--format") {
            if (!next_value(argc, argv, i, "--format", val)) return 2;
            format = format_from_string(val);
        } else if (arg == "--top") {
            if (!next_value(argc, argv, i, "--top", val)) return 2;
            long n = std::strtol(val.c_str(), nullptr, 10);
            if (n < 0) n = 0;
            top = static_cast<std::size_t>(n);
        } else if (arg == "--bucket") {
            if (!next_value(argc, argv, i, "--bucket", val)) return 2;
            bucket = (val == "hour") ? Bucket::Hour : Bucket::Minute;
        } else if (arg == "--report") {
            if (!next_value(argc, argv, i, "--report", val)) return 2;
            report = report_format_from_string(val);
        } else if (arg == "--level") {
            if (!next_value(argc, argv, i, "--level", val)) return 2;
            filter.has_level = true;
            filter.level = val;
        } else if (arg == "--status") {
            if (!next_value(argc, argv, i, "--status", val)) return 2;
            filter.has_status = true;
            filter.status = static_cast<int>(std::strtol(val.c_str(), nullptr, 10));
        } else if (arg == "--status-class") {
            if (!next_value(argc, argv, i, "--status-class", val)) return 2;
            filter.has_status_class = true;
            filter.status_class =
                static_cast<int>(std::strtol(val.c_str(), nullptr, 10));
        } else if (arg == "--grep") {
            if (!next_value(argc, argv, i, "--grep", val)) return 2;
            try {
                filter.grep = std::regex(val);
                filter.has_grep = true;
            } catch (const std::regex_error& e) {
                std::cerr << "error: invalid --grep regex: " << e.what() << "\n";
                return 2;
            }
        } else if (arg == "--since") {
            if (!next_value(argc, argv, i, "--since", val)) return 2;
            if (!parse_user_time(val, filter.since)) {
                std::cerr << "error: cannot parse --since time '" << val << "'\n";
                return 2;
            }
            filter.has_since = true;
        } else if (arg == "--until") {
            if (!next_value(argc, argv, i, "--until", val)) return 2;
            if (!parse_user_time(val, filter.until)) {
                std::cerr << "error: cannot parse --until time '" << val << "'\n";
                return 2;
            }
            filter.has_until = true;
        } else if (arg == "-") {
            path = "-";
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "error: unknown option '" << arg << "'\n\n" << kUsage;
            return 2;
        } else {
            if (!path.empty() && path != "-") {
                std::cerr << "error: multiple input files given\n";
                return 2;
            }
            path = arg;
        }
    }

    if (path.empty()) {
        std::cerr << "error: no input file given\n\n" << kUsage;
        return 2;
    }

    // Resolve Auto by sniffing the leading lines. We read a small sample from
    // the source, then rewind (file) or replay (stdin) so the stream is intact.
    std::ifstream file;
    std::istream* in = &std::cin;
    if (path != "-") {
        file.open(path);
        if (!file) {
            std::cerr << "error: cannot open '" << path << "'\n";
            return 1;
        }
        in = &file;
    }

    std::vector<std::string> sample;
    std::string buffered;  // for stdin replay
    if (format == Format::Auto) {
        std::string line;
        int taken = 0;
        while (taken < 50 && std::getline(*in, line)) {
            buffered += line;
            buffered += '\n';
            if (!line.empty() && line.back() == '\r') line.pop_back();
            sample.push_back(line);
            ++taken;
        }
        format = detect_format(sample);

        if (path != "-") {
            file.clear();
            file.seekg(0);
        }
    }

    std::unique_ptr<Parser> parser = make_parser(format);
    Analyzer analyzer(format, bucket, std::move(filter));

    if (path == "-" && !buffered.empty()) {
        // Replay the sniffed prefix, then continue streaming the remainder.
        std::istringstream prefix(buffered);
        analyzer.run(prefix, *parser);
        analyzer.run(*in, *parser);
    } else {
        analyzer.run(*in, *parser);
    }

    const Stats& stats = analyzer.stats();
    if (report == ReportFormat::Json) {
        write_json_report(std::cout, stats, format, bucket, top);
    } else {
        write_text_report(std::cout, stats, format, bucket, top);
    }
    return 0;
}

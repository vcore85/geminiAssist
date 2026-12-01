#include "pcli/log.hpp"

#include <cstdio>
#include <ctime>
#include <iostream>
#include <mutex>

namespace pcli {
namespace log {

std::atomic<int> g_log_level(kInfo);
std::atomic<bool> g_boot_quiet(false);

namespace {

std::atomic<bool> g_cli_explicit(false);
std::atomic<Sink> g_sink(static_cast<Sink>(0));
#if defined(__ANDROID__)
std::atomic<Sink> g_android_sink(static_cast<Sink>(0));
#endif
std::mutex g_log_mutex;

void FormatTimestamp(char* buf, std::size_t size) {
  const std::time_t now = std::time(0);
  tm tm_val;
#ifdef _WIN32
  localtime_s(&tm_val, &now);
#else
  localtime_r(&now, &tm_val);
#endif
  std::strftime(buf, size, "%Y-%m-%d %H:%M:%S", &tm_val);
}

}  // namespace

void SetLevel(Level level) {
  g_log_level.store(static_cast<int>(level), std::memory_order_relaxed);
}

void SetConfigLevel(Level level) {
  if (!g_cli_explicit.load(std::memory_order_relaxed)) {
    g_log_level.store(static_cast<int>(level), std::memory_order_relaxed);
  }
}

void SetCliLevel(Level level) {
  g_log_level.store(static_cast<int>(level), std::memory_order_relaxed);
  g_cli_explicit.store(true, std::memory_order_relaxed);
}

void SetBootQuiet(bool quiet) {
  g_boot_quiet.store(quiet, std::memory_order_relaxed);
}

const char* LevelTag(Level level) {
  switch (level) {
    case kDebug:
      return "DEBUG";
    case kInfo:
      return "INFO";
    case kWarn:
      return "WARN";
    case kError:
      return "ERROR";
    default:
      return "UNKNOWN";
  }
}

bool ParseLevel(const std::string& text, Level* out) {
  std::string lower = text;
  for (std::size_t i = 0; i < lower.size(); ++i) {
    if (lower[i] >= 'A' && lower[i] <= 'Z') {
      lower[i] = static_cast<char>(lower[i] - 'A' + 'a');
    }
  }
  if (lower == "debug") {
    if (out != 0) {
      *out = kDebug;
    }
    return true;
  }
  if (lower == "info") {
    if (out != 0) {
      *out = kInfo;
    }
    return true;
  }
  if (lower == "warn" || lower == "warning") {
    if (out != 0) {
      *out = kWarn;
    }
    return true;
  }
  if (lower == "error") {
    if (out != 0) {
      *out = kError;
    }
    return true;
  }
  return false;
}

void WriteLog(Level level, const std::string& message) {
  if (!ShouldLog(level)) {
    return;
  }
  char time_buf[32];
  FormatTimestamp(time_buf, sizeof(time_buf));
  std::ostream& os = (level == kError || level == kWarn) ? std::cerr : std::cout;
  {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    os << "[" << time_buf << "] [" << LevelTag(level) << "] " << message;
    if (message.empty() || message[message.size() - 1] != '\n') {
      os << '\n';
    }
  }
#if defined(__ANDROID__)
  const Sink android_sink = g_android_sink.load(std::memory_order_acquire);
  if (android_sink != 0) android_sink(level, message);
#endif
  const Sink sink = g_sink.load(std::memory_order_acquire);
  if (sink != 0) {
    sink(level, message);
  }
}

void SetSink(Sink sink) { g_sink.store(sink, std::memory_order_release); }
#if defined(__ANDROID__)
void SetAndroidSink(Sink sink) { g_android_sink.store(sink, std::memory_order_release); }
#endif

LogLine::LogLine(Level level)
    : level_(level), enabled_(ShouldLog(level)) {}

LogLine::~LogLine() {
  if (enabled_) {
    WriteLog(level_, buf_);
  }
}

void LogLine::AppendInt(long long v) {
  if (!enabled_) {
    return;
  }
  char tmp[32];
  std::snprintf(tmp, sizeof(tmp), "%lld", v);
  buf_.append(tmp);
}

void LogLine::AppendUint(unsigned long long v) {
  if (!enabled_) {
    return;
  }
  char tmp[32];
  std::snprintf(tmp, sizeof(tmp), "%llu", v);
  buf_.append(tmp);
}

LogLine& LogLine::operator<<(const char* v) {
  if (enabled_) {
    buf_.append(v != 0 ? v : "(null)");
  }
  return *this;
}

LogLine& LogLine::operator<<(const std::string& v) {
  if (enabled_) {
    buf_.append(v);
  }
  return *this;
}

LogLine& LogLine::operator<<(Hex v) {
  if (enabled_) {
    char tmp[32];
    std::snprintf(tmp, sizeof(tmp), "%llx", v.v);
    buf_.append(tmp);
  }
  return *this;
}

LogLine& LogLine::operator<<(char v) {
  if (enabled_) {
    buf_.push_back(v);
  }
  return *this;
}

LogLine& LogLine::operator<<(signed char v) {
  AppendInt(v);
  return *this;
}

LogLine& LogLine::operator<<(unsigned char v) {
  AppendUint(v);
  return *this;
}

LogLine& LogLine::operator<<(short v) {
  AppendInt(v);
  return *this;
}

LogLine& LogLine::operator<<(unsigned short v) {
  AppendUint(v);
  return *this;
}

LogLine& LogLine::operator<<(int v) {
  AppendInt(v);
  return *this;
}

LogLine& LogLine::operator<<(unsigned v) {
  AppendUint(v);
  return *this;
}

LogLine& LogLine::operator<<(long v) {
  AppendInt(v);
  return *this;
}

LogLine& LogLine::operator<<(unsigned long v) {
  AppendUint(v);
  return *this;
}

LogLine& LogLine::operator<<(long long v) {
  AppendInt(v);
  return *this;
}

LogLine& LogLine::operator<<(unsigned long long v) {
  AppendUint(v);
  return *this;
}

LogLine& LogLine::operator<<(float v) {
  if (enabled_) {
    char tmp[64];
    std::snprintf(tmp, sizeof(tmp), "%g", static_cast<double>(v));
    buf_.append(tmp);
  }
  return *this;
}

LogLine& LogLine::operator<<(double v) {
  if (enabled_) {
    char tmp[64];
    std::snprintf(tmp, sizeof(tmp), "%g", v);
    buf_.append(tmp);
  }
  return *this;
}

LogLine& LogLine::operator<<(const void* v) {
  if (enabled_) {
    char tmp[32];
    std::snprintf(tmp, sizeof(tmp), "%p", v);
    buf_.append(tmp);
  }
  return *this;
}

}  // namespace log
}  // namespace pcli

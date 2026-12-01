#pragma once

#include <atomic>
#include <cstdint>
#include <string>

namespace pcli {
namespace log {

/// 日志严重度分级。门槛越高输出越少。
enum Level {
  kDebug = 0,
  kInfo = 1,
  kWarn = 2,
  kError = 3
};

/// 当前门槛与启动自检静音。定义在 src/log.cpp，热路径 inline 读。
extern std::atomic<int> g_log_level;
extern std::atomic<bool> g_boot_quiet;

/// 设置全局日志输出门槛（默认 kInfo）
void SetLevel(Level level);

/// 由配置文件设置日志级别（仅在命令行未显式覆盖时生效）
void SetConfigLevel(Level level);

/// 由命令行参数显式设置日志级别（最高优先级）
void SetCliLevel(Level level);

/// 静态自检期间关掉 logger，避免污染 version/check 的 stdout。
void SetBootQuiet(bool quiet);

/// 获取全局日志输出门槛
inline Level GetLevel() {
  return static_cast<Level>(g_log_level.load(std::memory_order_relaxed));
}

/// 解析字符串为日志级别（大小写不敏感）
bool ParseLevel(const std::string& text, Level* out);

/// 获取级别对应的标签大写字符串（如 DEBUG, INFO, WARN, ERROR）
const char* LevelTag(Level level);

/// 热路径：inline 原子比较，被过滤的级别不进流式拼接。
inline bool ShouldLog(Level level) {
#if defined(PCLI_GEMINI_MIXED)
  (void)level;
  return false;  // no user-controlled labels, addresses or config in app logs
#else
  if (g_boot_quiet.load(std::memory_order_relaxed)) {
    return false;
  }
  return static_cast<int>(level) >= g_log_level.load(std::memory_order_relaxed);
#endif
}

/// 同一调用点 interval_ms 内最多放行一次（宽松，允许竞态多打一条）。
inline bool AllowRate(std::atomic<std::int64_t>* last_ms, std::int64_t now_ms,
                      std::int64_t interval_ms) {
  if (last_ms == 0) {
    return true;
  }
  const std::int64_t prev = last_ms->load(std::memory_order_relaxed);
  if (prev != 0 && now_ms >= prev && now_ms - prev < interval_ms) {
    return false;
  }
  last_ms->store(now_ms, std::memory_order_relaxed);
  return true;
}

/// 输出一条已格式化好的日志（自动附加时间戳与级别标签）
void WriteLog(Level level, const std::string& message);

/// 日志旁路（clash_api /logs）。任意线程调用，须自己加锁、不能再打日志。0 表示关。
typedef void (*Sink)(Level level, const std::string& message);
void SetSink(Sink sink);
#if defined(__ANDROID__)
void SetAndroidSink(Sink sink);
#endif

/// 小写十六进制，无 0x 前缀。
struct Hex {
  unsigned long long v;
  explicit Hex(unsigned long long x) : v(x) {}
};

/// 流式写入；类型过载在 .cpp，头文件不拉 <sstream>。
class LogLine {
 public:
  explicit LogLine(Level level);
  ~LogLine();
  LogLine(const LogLine&) = delete;
  LogLine& operator=(const LogLine&) = delete;

  LogLine& operator<<(const char* v);
  LogLine& operator<<(const std::string& v);
  LogLine& operator<<(Hex v);
  LogLine& operator<<(char v);
  LogLine& operator<<(signed char v);
  LogLine& operator<<(unsigned char v);
  LogLine& operator<<(short v);
  LogLine& operator<<(unsigned short v);
  LogLine& operator<<(int v);
  LogLine& operator<<(unsigned v);
  LogLine& operator<<(long v);
  LogLine& operator<<(unsigned long v);
  LogLine& operator<<(long long v);
  LogLine& operator<<(unsigned long long v);
  LogLine& operator<<(float v);
  LogLine& operator<<(double v);
  LogLine& operator<<(const void* v);

 private:
  void AppendInt(long long v);
  void AppendUint(unsigned long long v);
  Level level_;
  bool enabled_;
  std::string buf_;
};

}  // namespace log
}  // namespace pcli

#define PCLI_LOG(lvl) \
  if (!pcli::log::ShouldLog(pcli::log::lvl)) {} else pcli::log::LogLine(pcli::log::lvl)

#define PCLI_LOG_DEBUG PCLI_LOG(kDebug)
#define PCLI_LOG_INFO  PCLI_LOG(kInfo)
#define PCLI_LOG_WARN  PCLI_LOG(kWarn)
#define PCLI_LOG_ERROR PCLI_LOG(kError)

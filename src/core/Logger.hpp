#pragma once
// Log thread-safe consumido pelo console em tempo real da interface.

#include <format>
#include <mutex>
#include <string>
#include <vector>

namespace ufr {

enum class LogLevel { Info, Success, Warning, Error };

struct LogEntry {
    LogLevel level;
    std::string time;  // HH:MM:SS
    std::string text;
};

class Logger {
public:
    static Logger& Get();

    void Write(LogLevel level, std::string text);
    void Clear();
    size_t Size() const;
    // Copia as entradas a partir de 'first' (para a UI renderizar sem segurar o lock).
    std::vector<LogEntry> Snapshot(size_t first = 0) const;
    std::string ToText() const;

private:
    Logger() = default;
    mutable std::mutex mutex_;
    std::vector<LogEntry> entries_;
};

template <class... Args>
void LogInfo(std::format_string<Args...> fmt, Args&&... args) {
    Logger::Get().Write(LogLevel::Info, std::format(fmt, std::forward<Args>(args)...));
}
template <class... Args>
void LogSuccess(std::format_string<Args...> fmt, Args&&... args) {
    Logger::Get().Write(LogLevel::Success, std::format(fmt, std::forward<Args>(args)...));
}
template <class... Args>
void LogWarn(std::format_string<Args...> fmt, Args&&... args) {
    Logger::Get().Write(LogLevel::Warning, std::format(fmt, std::forward<Args>(args)...));
}
template <class... Args>
void LogError(std::format_string<Args...> fmt, Args&&... args) {
    Logger::Get().Write(LogLevel::Error, std::format(fmt, std::forward<Args>(args)...));
}

}  // namespace ufr

#include "core/Logger.hpp"

#include <windows.h>

#include <cstdio>

namespace ufr {

Logger& Logger::Get() {
    static Logger instance;
    return instance;
}

void Logger::Write(LogLevel level, std::string text) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char time[16];
    std::snprintf(time, sizeof(time), "%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond);

    // Também vai para o depurador (útil ao rodar pelo Visual Studio).
    std::string debug_line = std::string("[UFR] ") + text + "\n";
    OutputDebugStringA(debug_line.c_str());

    std::lock_guard lock(mutex_);
    // Sem descarte de entradas antigas: a UI consome incrementalmente pelo índice.
    entries_.push_back(LogEntry{level, time, std::move(text)});
}

void Logger::Clear() {
    std::lock_guard lock(mutex_);
    entries_.clear();
}

size_t Logger::Size() const {
    std::lock_guard lock(mutex_);
    return entries_.size();
}

std::vector<LogEntry> Logger::Snapshot(size_t first) const {
    std::lock_guard lock(mutex_);
    if (first >= entries_.size()) return {};
    return std::vector<LogEntry>(entries_.begin() + static_cast<std::ptrdiff_t>(first), entries_.end());
}

std::string Logger::ToText() const {
    std::lock_guard lock(mutex_);
    std::string out;
    for (const auto& e : entries_) {
        const char* tag = e.level == LogLevel::Error ? "ERRO" : e.level == LogLevel::Warning ? "AVISO" : e.level == LogLevel::Success ? "OK" : "INFO";
        out += "[" + e.time + "] [" + tag + "] " + e.text + "\r\n";
    }
    return out;
}

}  // namespace ufr

#pragma once

#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <string>
#include <string_view>

#include "platform.hpp"

namespace pwm {

inline void logEvent(std::string_view level, std::string_view event) {
    const auto now = std::chrono::system_clock::now();
    const std::time_t timestamp = std::chrono::system_clock::to_time_t(now);
    std::tm utc{};
#ifdef _WIN32
    gmtime_s(&utc, &timestamp);
#else
    gmtime_r(&timestamp, &utc);
#endif

    std::ostringstream line;
    line << "{\"timestamp\":\"" << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ")
         << "\",\"level\":\"" << level << "\",\"event\":\"" << event << "\"}";

    static std::mutex logMutex;
    const std::lock_guard<std::mutex> lock(logMutex);
    const std::filesystem::path dataDirectory(platform::getUserDataDirectory());
    std::error_code error;
    std::filesystem::create_directories(dataDirectory, error);
    if (error) {
        throw std::runtime_error("Could not create the application log directory: " +
                                 error.message());
    }

    std::ofstream logFile(dataDirectory / ".logs", std::ios::app);
    if (!logFile) {
        throw std::runtime_error("Could not open the application log file");
    }
    logFile << line.str() << '\n';
    logFile.flush();
    if (!logFile) {
        throw std::runtime_error("Could not write to the application log file");
    }
}

}  // namespace pwm

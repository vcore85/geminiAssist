#pragma once

#if defined(_WIN32)
#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace stack {
namespace api {

// Handles are pointer-width and never exposed as CRT descriptors.
std::intptr_t SpawnApiProcess(const std::string& directory, const std::string& command,
                             const std::vector<std::string>& environment,
                             std::intptr_t* output);
bool ReapApiProcess(std::intptr_t process, unsigned long* status);
void StopApiProcess(std::intptr_t process);
// >0 bytes, 0 EOF, -1 no data yet, -2 permanent read failure.
int ReadApiPipe(std::intptr_t pipe, char* data, unsigned long capacity);
void CloseApiPipe(std::intptr_t pipe);

}  // namespace api
}  // namespace stack
}  // namespace pcli
#endif

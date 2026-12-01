#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace pcli {
namespace route { class Table; }
namespace windows {
// Owner-thread only. Addresses are in network byte order.
int AskRealA(route::Table* table, const std::string& name);
int AskDns(route::Table* table, const std::vector<std::uint8_t>& query);
int TakeDns(int id, std::vector<std::uint8_t>* answer);
void CancelDns(int id);
int TakeRealA(int id, std::uint32_t* address);
void CancelRealA(int id);
}  // namespace windows
}  // namespace pcli

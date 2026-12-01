#pragma once

#include "pcli/route/ruleset.hpp"

#include <string>
#include <vector>

namespace pcli {
namespace route {

/// 从 v2ray geoip.dat 抽出 list（如 cn）的 IPv4 区间。跳过 IPv6 与 reverse_match。
bool LoadGeoIpDat(const std::string& path, const std::string& list,
                  std::vector<IpRange>* out);

/// 从 v2ray geoip.dat / geosite.dat 抽出 list。GeoIP 填区间；GeoSite 填域名/后缀。
bool LoadV2rayDat(const std::string& path, const std::string& list,
                  RulesetV2Data* out);

/// 从 MaxMind MMDB 抽出 ISO 国家码（如 CN）的 IPv4 区间。
bool LoadMmdbCountry(const std::string& path, const std::string& cc,
                     std::vector<IpRange>* out);

/// `pcli geogen`：只读本地 dat/mmdb，写出 PCLISET2。
int GeogenMain(const std::vector<std::string>& args);

}  // namespace route
}  // namespace pcli

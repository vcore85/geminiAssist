#pragma once

#if defined(_WIN32)
typedef struct x509_store_st X509_STORE;

namespace pcli {
namespace net {

/// 枚举 Windows 系统证书库（ROOT 与 CA），将根 CA 导入 OpenSSL / picotls 证书存储。
/// 保持系统默认证书校验开启，不静默放行未信任证书。
void LoadWindowsSystemRoots(X509_STORE* store);

}  // namespace net
}  // namespace pcli
#endif

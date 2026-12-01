#include "pcli/net/win_cert_store.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>

// 清除 wincrypt.h 中与 OpenSSL 结构体名重名的 Windows 宏
#undef X509_NAME
#undef X509_EXTENSIONS
#undef X509_CERT_PAIR
#undef PKCS7_ISSUER_AND_SERIAL
#undef PKCS7_SIGNER_INFO
#undef OCSP_REQUEST
#undef OCSP_RESPONSE

#include <openssl/err.h>
#include <openssl/x509.h>

#include <cstddef>

namespace pcli {
namespace net {

void LoadWindowsSystemRoots(X509_STORE* store) {
  if (store == nullptr) {
    return;
  }
  const char* const store_names[] = {"ROOT", "CA"};
  for (std::size_t i = 0; i < sizeof(store_names) / sizeof(store_names[0]); ++i) {
    HCERTSTORE h_store = CertOpenSystemStoreA(0, store_names[i]);
    if (h_store == nullptr) {
      continue;
    }
    PCCERT_CONTEXT p_context = nullptr;
    while ((p_context = CertEnumCertificatesInStore(h_store, p_context)) != nullptr) {
      const unsigned char* encoded = p_context->pbCertEncoded;
      X509* cert = d2i_X509(nullptr, &encoded, static_cast<long>(p_context->cbCertEncoded));
      if (cert != nullptr) {
        X509_STORE_add_cert(store, cert);
        X509_free(cert);
      }
    }
    CertCloseStore(h_store, 0);
  }
  ERR_clear_error();
}

}  // namespace net
}  // namespace pcli
#endif

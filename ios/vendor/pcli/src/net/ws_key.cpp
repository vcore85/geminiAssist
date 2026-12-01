#include "pcli/net/ws.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <limits>
#else
#include <openssl/sha.h>
#endif

namespace pcli {
namespace ws {

#if defined(_WIN32)
namespace {

class Sha1Provider {
 public:
  Sha1Provider() : handle_(0) {
    if (::BCryptOpenAlgorithmProvider(&handle_, BCRYPT_SHA1_ALGORITHM, 0, 0) < 0) {
      handle_ = 0;
    }
  }
  ~Sha1Provider() {
    if (handle_ != 0) {
      ::BCryptCloseAlgorithmProvider(handle_, 0);
    }
  }
  BCRYPT_ALG_HANDLE Handle() const { return handle_; }

 private:
  Sha1Provider(const Sha1Provider&) = delete;
  Sha1Provider& operator=(const Sha1Provider&) = delete;
  BCRYPT_ALG_HANDLE handle_;
};

bool HashSha1(const std::string& input, std::uint8_t* digest) {
  static const Sha1Provider provider;
  BCRYPT_HASH_HANDLE hash = 0;
  if (provider.Handle() == 0 ||
      ::BCryptCreateHash(provider.Handle(), &hash, 0, 0, 0, 0, 0) < 0) {
    return false;
  }
  bool ok = true;
  std::size_t at = 0;
  while (at < input.size()) {
    const std::size_t remaining = input.size() - at;
    const ULONG size = remaining > (std::numeric_limits<ULONG>::max)()
                           ? (std::numeric_limits<ULONG>::max)()
                           : static_cast<ULONG>(remaining);
    if (::BCryptHashData(hash,
                         reinterpret_cast<PUCHAR>(const_cast<char*>(input.data() + at)),
                         size, 0) < 0) {
      ok = false;
      break;
    }
    at += size;
  }
  if (ok) {
    ok = ::BCryptFinishHash(hash, digest, 20, 0) >= 0;
  }
  ::BCryptDestroyHash(hash);
  return ok;
}

}  // namespace
#endif

void B64(const std::uint8_t* in, std::size_t n, std::string* out) {
  static const char kTab[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  out->clear();
  for (std::size_t i = 0; i < n; i += 3) {
    const unsigned a = in[i];
    const unsigned b = (i + 1 < n) ? in[i + 1] : 0;
    const unsigned c = (i + 2 < n) ? in[i + 2] : 0;
    const unsigned v = (a << 16) | (b << 8) | c;
    out->push_back(kTab[(v >> 18) & 63]);
    out->push_back(kTab[(v >> 12) & 63]);
    out->push_back((i + 1 < n) ? kTab[(v >> 6) & 63] : '=');
    out->push_back((i + 2 < n) ? kTab[v & 63] : '=');
  }
}

bool AcceptKey(const std::string& key_b64, std::string* accept) {
  const std::string guid = key_b64 + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
#if defined(_WIN32)
  std::uint8_t dig[20];
  if (!HashSha1(guid, dig)) {
    return false;
  }
#else
  std::uint8_t dig[SHA_DIGEST_LENGTH];
  SHA1(reinterpret_cast<const unsigned char*>(guid.data()), guid.size(), dig);
#endif
  B64(dig, sizeof(dig), accept);
  return true;
}

}  // namespace ws
}  // namespace pcli

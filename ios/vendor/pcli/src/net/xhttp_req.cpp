// XHTTP 请求生成，照 Xray splithttp 的 config.go / xpadding.go 和 common/utils/browser.go（v26.10.21）。
#include "pcli/net/xhttp_req.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <ctime>
#if defined(_WIN32)
#include <time.h>
#endif

#include <openssl/rand.h>

#include "pcli/net/hpack.hpp"

namespace pcli {
namespace xhttp {
namespace {

#if defined(_WIN32)
time_t pcli_timegm(std::tm* t) { return _mkgmtime(t); }
void pcli_gmtime_r(const std::time_t* t, std::tm* out) {
#if defined(_MSC_VER)
  gmtime_s(out, t);
#else
  std::tm* p = std::gmtime(t);
  if (p != 0) {
    *out = *p;
  }
#endif
}
#else
time_t pcli_timegm(std::tm* t) { return timegm(t); }
void pcli_gmtime_r(const std::time_t* t, std::tm* out) { gmtime_r(t, out); }
#endif

std::uint32_t RandU32() {
  std::uint32_t v = 0;
  if (RAND_bytes(reinterpret_cast<unsigned char*>(&v), sizeof(v)) != 1) {
    static std::uint32_t seed = 0x9e3779b9u;
    seed = seed * 1664525u + 1013904223u;
    v = seed;
  }
  return v;
}

/// 进程内固定的 [0,1) 随机数，给浏览器版本号用（同 Xray 每进程定一次）。
double ProcessRand() {
  static const double r = static_cast<double>(RandU32() % 1000000) / 1000000.0;
  return r;
}

long DaysSince(int year, int month, int day) {
  std::tm t = std::tm();
  t.tm_year = year - 1900;
  t.tm_mon = month - 1;
  t.tm_mday = day;
  const long start = static_cast<long>(pcli_timegm(&t)) / 86400;
  return static_cast<long>(std::time(0)) / 86400 - start;
}

std::string Itoa(long v) {
  char buf[24];
  std::snprintf(buf, sizeof(buf), "%ld", v);
  return buf;
}

int ChromeMajor() {
  const double r = ProcessRand();
  const long diff = DaysSince(2026, 1, 13) - 35 - static_cast<long>(std::floor(r * r * 105));
  return 144 + static_cast<int>(diff / 35);
}

std::string ChromeUa() {
  return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" +
         Itoa(ChromeMajor()) + ".0.0.0 Safari/537.36";
}

/// Sec-CH-UA：带 GREASE 的品牌列表（同 Chromium / Xray getGreasedChUa）。
std::string ChromeUaCh(bool edge) {
  static const char* const kNa[] = {" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"};
  static const char* const kVer[] = {"8", "99", "24"};
  static const int kShuffle[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
                                     {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
  const int m = ChromeMajor();
  const std::string v = Itoa(m);
  std::string brands[3];
  brands[0] = std::string("\"Not") + kNa[m % 11] + "A" + kNa[(m + 1) % 11] + "Brand\";v=\"" +
              kVer[m % 3] + "\"";
  brands[1] = "\"Chromium\";v=\"" + v + "\"";
  brands[2] = (edge ? "\"Microsoft Edge\";v=\"" : "\"Google Chrome\";v=\"") + v + "\"";
  std::string out[3];
  for (int i = 0; i < 3; ++i) {
    out[kShuffle[m % 6][i]] = brands[i];
  }
  return out[0] + ", " + out[1] + ", " + out[2];
}

std::string FirefoxUa() {
  const double r = ProcessRand();
  const long diff = DaysSince(2024, 7, 29) - 25 - static_cast<long>(std::floor(r * r * 50));
  const std::string v = Itoa(diff / 30 + 128);
  return "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:" + v + ".0) Gecko/20100101 Firefox/" + v +
         ".0";
}

std::string SafariUa() {
  static const int kMinor[25] = {0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3,
                                 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6};
  const double r = ProcessRand();
  const long delay = static_cast<long>(std::floor(r * r * r * 75));
  const std::time_t now = std::time(0);
  std::tm cur = std::tm();
  pcli_gmtime_r(&now, &cur);
  int year = cur.tm_year + 1900;
  long since = DaysSince(year, 9, 23) - delay;
  if (since < 0) {
    --year;
    since = DaysSince(year, 9, 23) - delay;
  }
  long idx = since / 15;
  idx = idx < 0 ? 0 : (idx > 24 ? 24 : idx);
  return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like "
         "Gecko) Version/" +
         Itoa(year - 1999) + "." + Itoa(kMinor[idx]) + " Safari/605.1.15";
}

std::string CurlUa() {
  const double r = ProcessRand();
  const long diff = DaysSince(2023, 3, 20) - 60 - static_cast<long>(std::floor(r * r * 165));
  return "curl/8." + Itoa(diff / 57) + ".0";
}

std::string Lower(const std::string& s) {
  std::string out = s;
  for (std::size_t i = 0; i < out.size(); ++i) {
    if (out[i] >= 'A' && out[i] <= 'Z') {
      out[i] = static_cast<char>(out[i] - 'A' + 'a');
    }
  }
  return out;
}

typedef std::vector<hpack::Header> Headers;

int FindHeader(const Headers& h, const std::string& name) {
  const std::string key = Lower(name);
  for (std::size_t i = 0; i < h.size(); ++i) {
    if (h[i].first == key) {
      return static_cast<int>(i);
    }
  }
  return -1;
}

void SetHeader(Headers* h, const std::string& name, const std::string& value) {
  const int i = FindHeader(*h, name);
  if (i >= 0) {
    (*h)[static_cast<std::size_t>(i)].second = value;
  } else {
    h->push_back(hpack::Header(Lower(name), value));
  }
}

void SetIfAbsent(Headers* h, const char* name, const char* value) {
  if (FindHeader(*h, name) < 0) {
    SetHeader(h, name, value);
  }
}

/// TryDefaultHeadersWith(header, "fetch")：没写 User-Agent 按 chrome；写成浏览器名时换成该浏览器。
void ApplyBrowser(Headers* h) {
  const int ua = FindHeader(*h, "user-agent");
  std::string browser = ua < 0 ? std::string("chrome") : (*h)[static_cast<std::size_t>(ua)].second;
  if (browser == "chrome" || browser == "edge") {
    const bool edge = browser == "edge";
    SetHeader(h, "sec-ch-ua", ChromeUaCh(edge));
    SetHeader(h, "sec-ch-ua-mobile", "?0");
    SetHeader(h, "sec-ch-ua-platform", "\"Windows\"");
    SetHeader(h, "dnt", "1");
    SetHeader(h, "user-agent",
              edge ? ChromeUa() + " Edg/" + Itoa(ChromeMajor()) + ".0.0.0" : ChromeUa());
    SetHeader(h, "accept-language", "en-US,en;q=0.9");
  } else if (browser == "firefox") {
    SetHeader(h, "user-agent", FirefoxUa());
    SetHeader(h, "dnt", "1");
    SetHeader(h, "accept-language", "en-US,en;q=0.5");
  } else if (browser == "safari") {
    SetHeader(h, "user-agent", SafariUa());
    SetHeader(h, "accept-language", "en-US,en;q=0.9");
  } else if (browser == "golang") {
    SetHeader(h, "user-agent", "Go-http-client/2.0");
    return;
  } else if (browser == "curl") {
    SetHeader(h, "user-agent", CurlUa());
    return;
  } else {
    return;  // 自定义 UA：不伪装
  }
  SetHeader(h, "sec-fetch-mode", "cors");
  SetHeader(h, "sec-fetch-dest", "empty");
  SetHeader(h, "sec-fetch-site", "same-origin");
  if (browser == "chrome" || browser == "edge") {
    SetIfAbsent(h, "priority", "u=1, i");
  } else if (browser == "firefox") {
    SetIfAbsent(h, "priority", "u=4");
  } else {
    SetIfAbsent(h, "priority", "u=3, i");
  }
  SetIfAbsent(h, "cache-control", "no-cache");
  SetIfAbsent(h, "pragma", "no-cache");
  SetIfAbsent(h, "accept", "*/*");
}

void AddCookie(Headers* h, const std::string& name, const std::string& value) {
  const int i = FindHeader(*h, "cookie");
  const std::string pair = name + "=" + value;
  if (i < 0) {
    h->push_back(hpack::Header("cookie", pair));
  } else {
    (*h)[static_cast<std::size_t>(i)].second += "; " + pair;
  }
}

/// Go url.QueryEscape。
std::string QueryEscape(const std::string& s) {
  static const char kHex[] = "0123456789ABCDEF";
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
        c == '_' || c == '.' || c == '~') {
      out.push_back(static_cast<char>(c));
    } else if (c == ' ') {
      out.push_back('+');
    } else {
      out.push_back('%');
      out.push_back(kHex[c >> 4]);
      out.push_back(kHex[c & 15]);
    }
  }
  return out;
}

std::string QueryUnescape(const std::string& s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '+') {
      out.push_back(' ');
    } else if (s[i] == '%' && i + 2 < s.size()) {
      unsigned v = 0;
      if (std::sscanf(s.substr(i + 1, 2).c_str(), "%2x", &v) == 1) {
        out.push_back(static_cast<char>(v));
        i += 2;
      } else {
        out.push_back(s[i]);
      }
    } else {
      out.push_back(s[i]);
    }
  }
  return out;
}

typedef std::vector<std::pair<std::string, std::string> > Query;

Query ParseQuery(const std::string& raw) {
  Query q;
  std::size_t pos = 0;
  while (pos <= raw.size() && !raw.empty()) {
    std::size_t amp = raw.find('&', pos);
    if (amp == std::string::npos) {
      amp = raw.size();
    }
    const std::string part = raw.substr(pos, amp - pos);
    if (!part.empty()) {
      const std::size_t eq = part.find('=');
      q.push_back(std::make_pair(QueryUnescape(part.substr(0, eq)),
                                 eq == std::string::npos ? std::string()
                                                         : QueryUnescape(part.substr(eq + 1))));
    }
    pos = amp + 1;
  }
  return q;
}

/// url.Values.Set + Encode：同名键替换，按键排序。
std::string QuerySet(const std::string& raw, const std::string& key, const std::string& value) {
  Query q = ParseQuery(raw);
  Query out;
  for (std::size_t i = 0; i < q.size(); ++i) {
    if (q[i].first != key) {
      out.push_back(q[i]);
    }
  }
  out.push_back(std::make_pair(key, value));
  std::stable_sort(out.begin(), out.end(),
                   [](const Query::value_type& a, const Query::value_type& b) {
                     return a.first < b.first;
                   });
  std::string enc;
  for (std::size_t i = 0; i < out.size(); ++i) {
    if (!enc.empty()) {
      enc += "&";
    }
    enc += QueryEscape(out[i].first) + "=" + QueryEscape(out[i].second);
  }
  return enc;
}

std::string AppendToPath(const std::string& path, const std::string& value) {
  if (!path.empty() && path[path.size() - 1] == '/') {
    return path + value;
  }
  return path + "/" + value;
}

/// base64.RawURLEncoding
std::string B64Url(const std::uint8_t* p, std::size_t n) {
  static const char kAlpha[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string out;
  std::size_t i = 0;
  for (; i + 3 <= n; i += 3) {
    const std::uint32_t v = (static_cast<std::uint32_t>(p[i]) << 16) |
                            (static_cast<std::uint32_t>(p[i + 1]) << 8) | p[i + 2];
    out.push_back(kAlpha[(v >> 18) & 63]);
    out.push_back(kAlpha[(v >> 12) & 63]);
    out.push_back(kAlpha[(v >> 6) & 63]);
    out.push_back(kAlpha[v & 63]);
  }
  if (n - i == 1) {
    const std::uint32_t v = static_cast<std::uint32_t>(p[i]) << 16;
    out.push_back(kAlpha[(v >> 18) & 63]);
    out.push_back(kAlpha[(v >> 12) & 63]);
  } else if (n - i == 2) {
    const std::uint32_t v =
        (static_cast<std::uint32_t>(p[i]) << 16) | (static_cast<std::uint32_t>(p[i + 1]) << 8);
    out.push_back(kAlpha[(v >> 18) & 63]);
    out.push_back(kAlpha[(v >> 12) & 63]);
    out.push_back(kAlpha[(v >> 6) & 63]);
  }
  return out;
}

Range ChunkSize(const Settings& s) {
  if (!s.chunk_size.Set()) {
    if (s.data_placement == "cookie") {
      return Range(2048, 3072);
    }
    if (s.data_placement == "header") {
      return Range(3000, 4000);
    }
    return s.max_each_post;
  }
  if (s.chunk_size.from < 64) {
    return Range(64, s.chunk_size.to > 64 ? s.chunk_size.to : 64);
  }
  return s.chunk_size;
}

std::size_t HuffLen(const std::string& s) {
  std::vector<std::uint8_t> out;
  hpack::HuffEncode(reinterpret_cast<const std::uint8_t*>(s.data()), s.size(), &out);
  return out.size();
}

/// Xray GenerateTokenishPaddingBase62：随机 base62，HPACK Huffman 长度落在目标 ±2 内。
std::string Tokenish(std::size_t target) {
  static const char kBase62[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  std::size_t n = static_cast<std::size_t>(std::ceil(static_cast<double>(target) / 0.8));
  n = n < 1 ? 1 : n;
  std::string s(n, '0');
  for (std::size_t i = 0; i < n; ++i) {
    s[i] = kBase62[RandU32() % 62];
  }
  char adjust = 'X';
  for (int iter = 0; iter < 150; ++iter) {
    const long diff = static_cast<long>(HuffLen(s)) - static_cast<long>(target);
    if (diff >= -2 && diff <= 2) {
      break;
    }
    if (diff < 0) {
      s.push_back(adjust);
      adjust = adjust == 'X' ? 'Z' : 'X';
    } else if (s.size() > 1) {
      s.erase(s.size() - 1);
    } else {
      break;
    }
  }
  return s;
}

}  // namespace

std::int32_t Range::Pick() const {
  if (to <= 0) {
    return 0;
  }
  if (to <= from) {
    return from;
  }
  return from + static_cast<std::int32_t>(RandU32() % static_cast<std::uint32_t>(to - from + 1));
}

Settings::Settings()
    : padding_bytes(100, 1000), padding_obfs(false), padding_key("x_padding"),
      padding_header("X-Padding"), padding_placement("queryInHeader"),
      padding_method("repeat-x"), uplink_method("POST"), session_placement("path"),
      seq_placement("path"), data_placement("auto"), data_key("X-Data"), no_grpc_header(false),
      max_each_post(1000000, 1000000), min_post_interval_ms(30, 30) {
  path = "/";
  xmux.max_connections = Range(3, 3);
  xmux.h_max_request_times = Range(600, 900);
  xmux.h_max_reusable_secs = Range(1800, 3000);
}

std::string MakePadding(const std::string& method, std::size_t length) {
  if (length == 0) {
    return std::string();
  }
  // 'X' / 'Z' 在 HPACK / QPACK Huffman 表里都是 8 位，压缩后长度不变。
  return method == "tokenish" ? Tokenish(length) : std::string(length, 'X');
}

std::string NewSessionId(const Settings& s) {
  const std::int32_t length = s.session_length.Pick();
  if (!s.session_table.empty() && length > 0) {
    std::string id(static_cast<std::size_t>(length), '0');
    for (std::size_t i = 0; i < id.size(); ++i) {
      id[i] = s.session_table[RandU32() % s.session_table.size()];
    }
    return id;
  }
  static const char kHex[] = "0123456789abcdef";
  std::string h(32, '0');
  for (std::size_t i = 0; i < h.size(); ++i) {
    h[i] = kHex[RandU32() & 15];
  }
  h[12] = '4';
  h[16] = "89ab"[RandU32() & 3];
  return h.substr(0, 8) + "-" + h.substr(8, 4) + "-" + h.substr(12, 4) + "-" + h.substr(16, 4) +
         "-" + h.substr(20, 12);
}

bool BuildRequest(const Settings& s, const ReqIn& in, h2::Request* out) {
  out->headers.clear();
  for (std::size_t i = 0; i < s.headers.size(); ++i) {
    SetHeader(&out->headers, s.headers[i].first, s.headers[i].second);
  }
  ApplyBrowser(&out->headers);
  const bool packet = in.kind == kReqPacket;
  const bool body_data = packet && s.data_placement != "header" && s.data_placement != "cookie";
  if (packet && !body_data && in.payload_len > 0) {
    // 数据放头 / cookie：base64url 后按 uplinkChunkSize 切成 <key>-i / <key>_i。
    const std::string enc = B64Url(in.payload, in.payload_len);
    const Range chunk = ChunkSize(s);
    std::size_t off = 0;
    for (int i = 0; off < enc.size(); ++i) {
      std::size_t n = static_cast<std::size_t>(chunk.Pick());
      n = n == 0 ? enc.size() : n;
      n = n < enc.size() - off ? n : enc.size() - off;
      char idx[16];
      std::snprintf(idx, sizeof(idx), "%d", i);
      if (s.data_placement == "header") {
        SetHeader(&out->headers, s.data_key + "-" + idx, enc.substr(off, n));
      } else {
        AddCookie(&out->headers, s.data_key + "_" + idx, enc.substr(off, n));
      }
      off += n;
    }
  }
  std::string path = s.path;
  std::string query = s.query;
  const std::string scheme = in.tls ? "https://" : "http://";
  // padding 先于会话号放：Referer 里的 URL 是不带会话号的基础路径（同 Xray）。
  const std::string pad =
      MakePadding(s.padding_obfs ? s.padding_method : std::string("repeat-x"),
                  static_cast<std::size_t>(s.padding_bytes.Pick()));
  const std::string placement = s.padding_obfs ? s.padding_placement : std::string("queryInHeader");
  const std::string key = s.padding_obfs ? s.padding_key : std::string("x_padding");
  const std::string header = s.padding_obfs ? s.padding_header : std::string("Referer");
  if (placement == "queryInHeader") {
    SetHeader(&out->headers, header, scheme + in.authority + path + "?" + key + "=" + pad);
  } else if (placement == "header") {
    SetHeader(&out->headers, header, pad);
  } else if (placement == "cookie") {
    AddCookie(&out->headers, key, pad);
  } else if (placement == "query") {
    query = QuerySet(query, key, pad);
  }
  const bool with_session = in.kind != kReqStreamOne && !in.session.empty();
  if (with_session) {
    if (s.session_placement == "path") {
      path = AppendToPath(path, in.session);
    } else if (s.session_placement == "query") {
      query = QuerySet(query, s.session_key, in.session);
    } else if (s.session_placement == "header") {
      SetHeader(&out->headers, s.session_key, in.session);
    } else {
      AddCookie(&out->headers, s.session_key, in.session);
    }
  }
  if (packet) {
    char seq[24];
    std::snprintf(seq, sizeof(seq), "%llu", static_cast<unsigned long long>(in.seq));
    if (s.seq_placement == "path") {
      path = AppendToPath(path, seq);
    } else if (s.seq_placement == "query") {
      query = QuerySet(query, s.seq_key, seq);
    } else if (s.seq_placement == "header") {
      SetHeader(&out->headers, s.seq_key, seq);
    } else {
      AddCookie(&out->headers, s.seq_key, seq);
    }
  }
  if (packet && body_data) {
    char len[24];
    std::snprintf(len, sizeof(len), "%lu", static_cast<unsigned long>(in.payload_len));
    SetHeader(&out->headers, "content-length", len);
  } else if ((in.kind == kReqStreamOne || in.kind == kReqStreamUp) && !s.no_grpc_header) {
    SetHeader(&out->headers, "content-type", "application/grpc");
  }
  out->method = in.kind == kReqDownload ? std::string("GET") : s.uplink_method;
  out->path = query.empty() ? path : path + "?" + query;
  out->authority = in.authority;
  out->end_stream = in.kind == kReqDownload || (packet && (!body_data || in.payload_len == 0));
  return packet && body_data && in.payload_len > 0;
}

bool ReqSelfCheck() {
  Settings s;
  s.path = "/x/";
  ReqIn in;
  in.kind = kReqPacket;
  in.tls = true;
  in.authority = "a.com";
  in.session = "sid";
  in.seq = 7;
  const std::uint8_t data[3] = {1, 2, 3};
  in.payload = data;
  in.payload_len = 3;
  h2::Request r;
  if (!BuildRequest(s, in, &r) || r.path != "/x/sid/7" || r.method != "POST" ||
      FindHeader(r.headers, "content-length") < 0 || FindHeader(r.headers, "referer") < 0) {
    return false;
  }
  const std::string ref = r.headers[static_cast<std::size_t>(FindHeader(r.headers, "referer"))].second;
  if (ref.compare(0, 26, "https://a.com/x/?x_padding") != 0) {
    return false;
  }
  s.data_placement = "header";
  s.session_placement = "query";
  s.session_key = "x_session";
  if (BuildRequest(s, in, &r) || r.path != "/x/7?x_session=sid" ||
      FindHeader(r.headers, "x-data-0") < 0 || !r.end_stream) {
    return false;
  }
  const std::string id = NewSessionId(Settings());
  return id.size() == 36 && id[14] == '4' && QuerySet("b=1&a=2", "c", "x y") == "a=2&b=1&c=x+y" &&
         B64Url(data, 3) == "AQID" && MakePadding("repeat-x", 5) == "XXXXX";
}

}  // namespace xhttp
}  // namespace pcli

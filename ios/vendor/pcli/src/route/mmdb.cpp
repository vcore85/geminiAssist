#include "pcli/config_diagnostics.hpp"
#include "pcli/route/geogen.hpp"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace pcli {
namespace route {
namespace {

const char kMark[14] = {'\xab', '\xcd', '\xef', 'M', 'a', 'x', 'M', 'i',
                        'n',    'd',    '.',   'c', 'o', 'm'};

struct Cur {
  const std::uint8_t* p;
  const std::uint8_t* end;
};

struct Ctx {
  const std::uint8_t* file;
  std::size_t n;
  std::size_t ptr0;
};

struct Mmdb {
  Ctx ctx;
  std::uint32_t node_count;
  std::uint16_t record_bits;
  std::uint16_t ip_version;
  std::uint32_t node_bytes;
  std::size_t tree_size;
  std::size_t data0;
};

bool SameCc(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    unsigned char ca = static_cast<unsigned char>(a[i]);
    unsigned char cb = static_cast<unsigned char>(b[i]);
    if (ca >= 'A' && ca <= 'Z') {
      ca = static_cast<unsigned char>(ca - 'A' + 'a');
    }
    if (cb >= 'A' && cb <= 'Z') {
      cb = static_cast<unsigned char>(cb - 'A' + 'a');
    }
    if (ca != cb) {
      return false;
    }
  }
  return true;
}

bool Need(const Cur& c, std::size_t n) {
  return static_cast<std::size_t>(c.end - c.p) >= n;
}

std::uint32_t Be(const std::uint8_t* p, int n) {
  std::uint32_t v = 0;
  for (int i = 0; i < n; ++i) {
    v = (v << 8) | p[i];
  }
  return v;
}

bool ReadCtrl(Cur* c, int* type, std::uint32_t* size) {
  if (!Need(*c, 1)) {
    return false;
  }
  const std::uint8_t ctrl = *c->p++;
  int t = ctrl >> 5;
  if (t == 0) {
    if (!Need(*c, 1)) {
      return false;
    }
    t = static_cast<int>(*c->p++) + 7;
  }
  if (t == 1) {
    const int ss = (ctrl >> 3) & 3;
    const std::uint32_t vvv = ctrl & 7;
    if (ss == 0) {
      if (!Need(*c, 1)) {
        return false;
      }
      *size = (vvv << 8) | *c->p++;
    } else if (ss == 1) {
      if (!Need(*c, 2)) {
        return false;
      }
      *size = (vvv << 16) | Be(c->p, 2);
      c->p += 2;
      *size += 2048;
    } else if (ss == 2) {
      if (!Need(*c, 3)) {
        return false;
      }
      *size = (vvv << 24) | Be(c->p, 3);
      c->p += 3;
      *size += 526336u;
    } else {
      if (!Need(*c, 4)) {
        return false;
      }
      *size = Be(c->p, 4);
      c->p += 4;
    }
    *type = 1;
    return true;
  }
  std::uint32_t sz = ctrl & 0x1f;
  if (sz == 29) {
    if (!Need(*c, 1)) {
      return false;
    }
    sz = 29 + *c->p++;
  } else if (sz == 30) {
    if (!Need(*c, 2)) {
      return false;
    }
    sz = 285 + Be(c->p, 2);
    c->p += 2;
  } else if (sz == 31) {
    if (!Need(*c, 3)) {
      return false;
    }
    sz = 65821 + Be(c->p, 3);
    c->p += 3;
  }
  *type = t;
  *size = sz;
  return true;
}

bool SkipPayload(const Ctx& cx, Cur* c, int type, std::uint32_t size, int depth = 0);

bool SkipVal(const Ctx& cx, Cur* c, int depth = 0) {
  if (depth > 32) {
    return false;
  }
  int type = 0;
  std::uint32_t size = 0;
  if (!ReadCtrl(c, &type, &size)) {
    return false;
  }
  if (type == 1) {
    return true;
  }
  return SkipPayload(cx, c, type, size, depth);
}

bool SkipPayload(const Ctx& cx, Cur* c, int type, std::uint32_t size, int depth) {
  if (depth > 32) {
    return false;
  }
  if (type == 2 || type == 4 || type == 5 || type == 6 || type == 8 || type == 9 ||
      type == 10) {
    if (!Need(*c, size)) {
      return false;
    }
    c->p += size;
    return true;
  }
  if (type == 3) {
    if (!Need(*c, 8)) {
      return false;
    }
    c->p += 8;
    return true;
  }
  if (type == 15) {
    if (!Need(*c, 4)) {
      return false;
    }
    c->p += 4;
    return true;
  }
  if (type == 14) {
    return true;
  }
  if (type == 7) {
    for (std::uint32_t i = 0; i < size; ++i) {
      if (!SkipVal(cx, c, depth + 1) || !SkipVal(cx, c, depth + 1)) {
        return false;
      }
    }
    return true;
  }
  if (type == 11) {
    for (std::uint32_t i = 0; i < size; ++i) {
      if (!SkipVal(cx, c, depth + 1)) {
        return false;
      }
    }
    return true;
  }
  return false;
}

bool Resolve(const Ctx& cx, Cur* c, int* type, std::uint32_t* size) {
  for (int hop = 0; hop < 5; ++hop) {
    if (!ReadCtrl(c, type, size)) {
      return false;
    }
    if (*type != 1) {
      return true;
    }
    if (cx.ptr0 + *size >= cx.n) {
      return false;
    }
    c->p = cx.file + cx.ptr0 + *size;
    c->end = cx.file + cx.n;
  }
  return false;
}

bool ReadStr(const Ctx& cx, Cur* c, std::string* out) {
  int type = 0;
  std::uint32_t size = 0;
  if (!Resolve(cx, c, &type, &size)) {
    return false;
  }
  if (type != 2) {
    SkipPayload(cx, c, type, size);
    return false;
  }
  if (!Need(*c, size)) {
    return false;
  }
  out->assign(reinterpret_cast<const char*>(c->p), size);
  c->p += size;
  return true;
}

bool ReadU64(const Ctx& cx, Cur* c, std::uint64_t* out) {
  int type = 0;
  std::uint32_t size = 0;
  if (!Resolve(cx, c, &type, &size)) {
    return false;
  }
  if (type == 14) {
    *out = size ? 1 : 0;
    return true;
  }
  if (type != 5 && type != 6 && type != 8 && type != 9 && type != 10) {
    SkipPayload(cx, c, type, size);
    return false;
  }
  if (size > 8 || !Need(*c, size)) {
    return false;
  }
  *out = 0;
  for (std::uint32_t i = 0; i < size; ++i) {
    *out = (*out << 8) | c->p[i];
  }
  c->p += size;
  return true;
}

struct IsoScan {
  const Ctx* cx;
  std::string* iso;
  int depth;
};

bool ScanIso(IsoScan* s, Cur c) {
  if (s->depth > 6) {
    return false;
  }
  int type = 0;
  std::uint32_t npair = 0;
  if (!Resolve(*s->cx, &c, &type, &npair) || type != 7) {
    return false;
  }
  for (std::uint32_t i = 0; i < npair; ++i) {
    std::string key;
    if (!ReadStr(*s->cx, &c, &key)) {
      return false;
    }
    const Cur nested = c;
    if (!SkipVal(*s->cx, &c)) {
      return false;
    }
    if (key == "iso_code" || key == "country_code") {
      Cur v = nested;
      std::string val;
      if (ReadStr(*s->cx, &v, &val) && s->iso->empty()) {
        *s->iso = val;
      }
    } else if ((key == "country" || key == "registered_country") && s->depth == 0) {
      IsoScan inner = *s;
      inner.depth = s->depth + 1;
      std::string got;
      inner.iso = &got;
      if (ScanIso(&inner, nested) && !got.empty()) {
        if (key == "country" || s->iso->empty()) {
          *s->iso = got;
        }
      }
    }
  }
  return true;
}

bool ReadMeta(const Ctx& cx, Cur c, Mmdb* db) {
  int type = 0;
  std::uint32_t npair = 0;
  if (!Resolve(cx, &c, &type, &npair) || type != 7) {
    return false;
  }
  std::uint64_t major = 0;
  db->node_count = 0;
  db->record_bits = 0;
  db->ip_version = 0;
  for (std::uint32_t i = 0; i < npair; ++i) {
    std::string key;
    if (!ReadStr(cx, &c, &key)) {
      return false;
    }
    std::uint64_t num = 0;
    const bool is_num = ReadU64(cx, &c, &num);
    if (!is_num) {
      continue;
    }
    if (key == "node_count") {
      if (num > 0xffffffffu) {
        return false;
      }
      db->node_count = static_cast<std::uint32_t>(num);
    } else if (key == "record_size") {
      if (num > 65535u) {
        return false;
      }
      db->record_bits = static_cast<std::uint16_t>(num);
    } else if (key == "ip_version") {
      if (num > 65535u) {
        return false;
      }
      db->ip_version = static_cast<std::uint16_t>(num);
    } else if (key == "binary_format_major_version") {
      major = num;
    }
  }
  return major == 2 && db->node_count > 0 &&
         (db->record_bits == 24 || db->record_bits == 28 || db->record_bits == 32) &&
         (db->ip_version == 4 || db->ip_version == 6);
}

std::uint32_t ReadRecord(const Mmdb& db, std::uint32_t node, int right) {
  if (node >= db.node_count) {
    return db.node_count;
  }
  const std::uint8_t* p = db.ctx.file + static_cast<std::size_t>(node) * db.node_bytes;
  if (db.record_bits == 24) {
    p += right ? 3 : 0;
    return Be(p, 3);
  }
  if (db.record_bits == 28) {
    if (right == 0) {
      return ((p[3] >> 4) << 24) | Be(p, 3);
    }
    return ((p[3] & 0x0f) << 24) | Be(p + 4, 3);
  }
  p += right ? 4 : 0;
  return Be(p, 4);
}

bool IsoAt(const Mmdb& db, std::uint32_t rec, const std::string& want) {
  if (rec <= db.node_count || rec - db.node_count <= 15) {
    return false;
  }
  const std::size_t off = db.tree_size + (rec - db.node_count);
  if (off >= db.ctx.n) {
    return false;
  }
  Ctx cx = db.ctx;
  cx.ptr0 = db.data0;
  Cur c;
  c.p = db.ctx.file + off;
  c.end = db.ctx.file + db.ctx.n;
  std::string iso;
  IsoScan scan;
  scan.cx = &cx;
  scan.iso = &iso;
  scan.depth = 0;
  if (!ScanIso(&scan, c)) {
    return false;
  }
  return SameCc(iso, want);
}

struct WalkCtx {
  const Mmdb* db;
  const std::string* want;
  std::vector<IpRange>* out;
  std::uint32_t node;
  std::uint32_t bits;
  int depth;
};

void Walk(WalkCtx* cx) {
  if (cx->depth >= 32 || cx->node >= cx->db->node_count) {
    return;
  }
  for (int side = 0; side < 2; ++side) {
    const std::uint32_t rec = ReadRecord(*cx->db, cx->node, side);
    const int nd = cx->depth + 1;
    const std::uint32_t nb = (cx->bits << 1) | static_cast<std::uint32_t>(side);
    if (rec < cx->db->node_count) {
      WalkCtx child = *cx;
      child.node = rec;
      child.bits = nb;
      child.depth = nd;
      Walk(&child);
      continue;
    }
    if (rec == cx->db->node_count) {
      continue;
    }
    if (!IsoAt(*cx->db, rec, *cx->want)) {
      continue;
    }
    IpRange r;
    if (nd >= 32) {
      r.start = nb;
      r.end = nb;
    } else {
      r.start = nb << (32 - nd);
      r.end = r.start | ((1u << (32 - nd)) - 1);
    }
    cx->out->push_back(r);
  }
}

bool OpenMmdb(const std::vector<std::uint8_t>& buf, Mmdb* db) {
  if (buf.size() < 32) {
    return false;
  }
  const std::uint8_t* p = &buf[0];
  const std::size_t n = buf.size();
  const std::size_t window = n > 131072 ? n - 131072 : 0;
  std::size_t mark = n;
  for (std::size_t i = n - 14;; --i) {
    if (i < window) {
      break;
    }
    if (std::memcmp(p + i, kMark, 14) == 0) {
      mark = i;
      break;
    }
    if (i == 0) {
      break;
    }
  }
  if (mark >= n) {
    return false;
  }
  Ctx meta;
  meta.file = p;
  meta.n = n;
  meta.ptr0 = mark + 14;
  Cur c;
  c.p = p + mark + 14;
  c.end = p + n;
  if (!ReadMeta(meta, c, db)) {
    return false;
  }
  db->node_bytes = (static_cast<std::uint32_t>(db->record_bits) * 2u) / 8u;
  const std::uint64_t tree_bytes =
      static_cast<std::uint64_t>(db->node_count) * db->node_bytes;
  if (mark < 16 || tree_bytes >= mark - 16) {
    return false;
  }
  db->tree_size = static_cast<std::size_t>(tree_bytes);
  db->data0 = db->tree_size + 16;
  db->ctx.file = p;
  db->ctx.n = n;
  db->ctx.ptr0 = db->data0;
  return true;
}

bool Ipv4Root(const Mmdb& db, std::uint32_t* node, std::uint32_t* cover) {
  *node = 0;
  *cover = 0;
  if (db.ip_version == 4) {
    return true;
  }
  for (int i = 0; i < 96; ++i) {
    const std::uint32_t rec = ReadRecord(db, *node, 0);
    if (rec < db.node_count) {
      *node = rec;
    } else if (rec == db.node_count) {
      return false;
    } else {
      *cover = rec;
      return true;
    }
  }
  return true;
}

bool ReadAll(const std::string& path, std::vector<std::uint8_t>* out) {
  std::ifstream in(path.c_str(), std::ios::binary);
  if (!in) {
    PCLI_CONFIG_ERR << "geogen open failed: " << path << "\n";
    return false;
  }
  in.seekg(0, std::ios::end);
  const std::streamoff n = in.tellg();
  if (n <= 0 || n > 64 * 1024 * 1024) {
    PCLI_CONFIG_ERR << "geogen file empty or too large: " << path << "\n";
    return false;
  }
  in.seekg(0);
  out->resize(static_cast<std::size_t>(n));
  in.read(reinterpret_cast<char*>(&(*out)[0]), n);
  return static_cast<bool>(in);
}

}  // namespace

bool LoadMmdbCountry(const std::string& path, const std::string& cc,
                     std::vector<IpRange>* out) {
  if (out == 0 || cc.empty()) {
    return false;
  }
  std::vector<std::uint8_t> buf;
  if (!ReadAll(path, &buf)) {
    return false;
  }
  Mmdb db;
  if (!OpenMmdb(buf, &db)) {
    PCLI_CONFIG_ERR << "geogen mmdb invalid\n";
    return false;
  }
  out->clear();
  std::uint32_t root = 0;
  std::uint32_t cover = 0;
  if (!Ipv4Root(db, &root, &cover)) {
    PCLI_CONFIG_ERR << "geogen mmdb has no ipv4\n";
    return false;
  }
  if (cover != 0) {
    if (IsoAt(db, cover, cc)) {
      IpRange r;
      r.start = 0;
      r.end = 0xffffffffu;
      out->push_back(r);
    }
  } else {
    WalkCtx wx;
    wx.db = &db;
    wx.want = &cc;
    wx.out = out;
    wx.node = root;
    wx.bits = 0;
    wx.depth = 0;
    Walk(&wx);
  }
  MergeIpRanges(out);
  PCLI_CONFIG_OUT << "geogen mmdb cc=" << cc << " ranges=" << out->size() << "\n";
  return true;
}

}  // namespace route
}  // namespace pcli

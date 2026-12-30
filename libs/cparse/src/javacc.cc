#include "javacc.hh"

#include <algorithm>

namespace geryon::cparse {

// --- Token references -------------------------------------------------------------------------

void release_token(Token* t) {
  // The chain behind a dropped token goes with it while nothing else holds it; iteratively, so
  // that a long chain doesn't recurse.
  while (t != nullptr && --t->refs == 0) {
    Token* next = std::exchange(t->next.p_, nullptr);
    delete t;
    t = next;
  }
}

TokenRef::TokenRef(Token* t) : p_(t) {
  if (p_ != nullptr) ++p_->refs;
}
TokenRef::TokenRef(const TokenRef& o) : p_(o.p_) {
  if (p_ != nullptr) ++p_->refs;
}
TokenRef& TokenRef::operator=(const TokenRef& o) {
  if (o.p_ != nullptr) ++o.p_->refs;
  release_token(std::exchange(p_, o.p_));
  return *this;
}
TokenRef& TokenRef::operator=(TokenRef&& o) noexcept {
  if (this != &o) release_token(std::exchange(p_, std::exchange(o.p_, nullptr)));
  return *this;
}
TokenRef::~TokenRef() { release_token(p_); }

TokenRef make_token(int kind, std::u16string image) {
  auto* t = new Token;
  t->kind = kind;
  t->image = std::move(image);
  return TokenRef(t);
}

std::u16string jdec(std::int64_t v) {
  std::u16string out;
  const bool neg = v < 0;
  auto u = neg ? 0 - static_cast<std::uint64_t>(v) : static_cast<std::uint64_t>(v);
  do {
    out.push_back(static_cast<char16_t>(u'0' + u % 10));
    u /= 10;
  } while (u != 0);
  if (neg) out.push_back(u'-');
  std::ranges::reverse(out);
  return out;
}

// --- Errors -----------------------------------------------------------------------------------

std::u16string add_escapes(std::u16string_view str) {
  std::u16string retval;
  for (const char16_t ch : str) {
    switch (ch) {
      case 0: continue;
      case u'\b': retval += u"\\b"; continue;
      case u'\t': retval += u"\\t"; continue;
      case u'\n': retval += u"\\n"; continue;
      case u'\f': retval += u"\\f"; continue;
      case u'\r': retval += u"\\r"; continue;
      case u'"': retval += u"\\\""; continue;
      case u'\'': retval += u"\\'"; continue;
      case u'\\': retval += u"\\\\"; continue;
      default:
        if (ch < 0x20 || ch > 0x7e) {
          static constexpr char16_t kHex[] = u"0123456789abcdef";
          retval += u"\\u";
          for (int shift = 12; shift >= 0; shift -= 4) retval.push_back(kHex[(ch >> shift) & 0xf]);
        } else {
          retval.push_back(ch);
        }
        continue;
    }
  }
  return retval;
}

TokenMgrError::TokenMgrError(bool EOFSeen, int /*lexState*/, int errorLine, int errorColumn,
                             const std::u16string& errorAfter, char16_t curChar, int reason)
    : errorCode(reason) {
  message = u"Lexical error at line " + jdec(errorLine) + u", column " + jdec(errorColumn) + u".  Encountered: " +
            (EOFSeen ? std::u16string(u"<EOF> ")
                     : u"\"" + add_escapes(std::u16string(1, curChar)) + u"\"" + u" (" + jdec(curChar) + u"), ") +
            u"after : \"" + add_escapes(errorAfter) + u"\"";
}

ParseException::ParseException(const Token& currentToken, const std::vector<std::vector<int>>& expected,
                               const char16_t* const* tokenImage)
    : has_token(true), token_end_line(currentToken.endLine), token_image(currentToken.image) {
  const std::u16string eol = u"\n";  // line.separator on the hosts Ghidra runs on here
  std::u16string exp;
  std::size_t maxSize = 0;
  for (const auto& seq : expected) {
    maxSize = std::max(maxSize, seq.size());
    for (const int k : seq) exp.append(tokenImage[k]).push_back(u' ');
    if (seq.back() != 0) exp += u"...";
    exp += eol + u"    ";
  }
  std::u16string retval = u"Encountered \"";
  const Token* tok = currentToken.next.get();
  for (std::size_t i = 0; i < maxSize; i++) {
    if (i != 0) retval += u" ";
    if (tok->kind == 0) {
      retval += tokenImage[0];
      break;
    }
    retval += u" ";
    retval += tokenImage[tok->kind];
    retval += u" \"";
    retval += add_escapes(tok->image);
    retval += u" \"";
    tok = tok->next.get();
  }
  retval += u"\" at line " + jdec(currentToken.next->beginLine) + u", column " + jdec(currentToken.next->beginColumn);
  retval += u"." + eol;
  retval += expected.size() == 1 ? u"Was expecting:" + eol + u"    " : u"Was expecting one of:" + eol + u"    ";
  retval += exp;
  message = std::move(retval);
}

// --- Charset ----------------------------------------------------------------------------------

namespace {
bool cont(unsigned char b) { return (b & 0xc0) == 0x80; }
}  // namespace

std::u16string java_decode_utf8(std::string_view in) {
  // sun.nio.cs.UTF_8.Decoder with CodingErrorAction.REPLACE: each malformed sequence is one
  // U+FFFD covering malformedN's length; an incomplete sequence at the end is one U+FFFD.
  std::u16string out;
  out.reserve(in.size());
  const auto* s = reinterpret_cast<const unsigned char*>(in.data());
  const std::size_t n = in.size();
  std::size_t i = 0;
  auto bad = [&](std::size_t len) {
    out.push_back(0xfffd);
    i += len;
  };
  while (i < n) {
    const unsigned b1 = s[i];
    if (b1 < 0x80) {
      out.push_back(static_cast<char16_t>(b1));
      ++i;
    } else if ((b1 >> 5) == 0x6 && (b1 & 0x1e) != 0) {  // 2 bytes, not overlong
      if (n - i < 2) {
        bad(n - i);
        continue;
      }
      const unsigned b2 = s[i + 1];
      if (!cont(static_cast<unsigned char>(b2))) {
        bad(1);
        continue;
      }
      out.push_back(static_cast<char16_t>(((b1 << 6) ^ b2) ^ (0xc0u << 6 ^ 0x80u)));
      i += 2;
    } else if ((b1 >> 4) == 0xe) {  // 3 bytes
      const std::size_t rem = n - i;
      if (rem < 3) {
        // isMalformed3_2 on what's there decides between one replacement and the rest at the end.
        if (rem > 1) {
          const unsigned b2 = s[i + 1];
          if ((b1 == 0xe0 && (b2 & 0xe0) == 0x80) || !cont(static_cast<unsigned char>(b2))) {
            bad(1);
            continue;
          }
        }
        bad(rem);
        continue;
      }
      const unsigned b2 = s[i + 1];
      const unsigned b3 = s[i + 2];
      if ((b1 == 0xe0 && (b2 & 0xe0) == 0x80) || !cont(static_cast<unsigned char>(b2)) ||
          !cont(static_cast<unsigned char>(b3))) {
        bad(((b1 == 0xe0 && (b2 & 0xe0) == 0x80) || !cont(static_cast<unsigned char>(b2))) ? 1 : 2);
        continue;
      }
      const auto c = static_cast<char16_t>((b1 << 12) ^ (b2 << 6) ^ (b3 ^ ((0xe0u << 12) ^ (0x80u << 6) ^ 0x80u)));
      if (c >= 0xd800 && c <= 0xdfff) {
        bad(3);
        continue;
      }
      out.push_back(c);
      i += 3;
    } else if ((b1 >> 3) == 0x1e) {  // 4 bytes
      const std::size_t rem = n - i;
      auto malformed_n = [&]() -> std::size_t {
        const unsigned b2 = rem > 1 ? s[i + 1] : 0;
        if (b1 > 0xf4 || (b1 == 0xf0 && (b2 < 0x90 || b2 > 0xbf)) || (b1 == 0xf4 && (b2 & 0xf0) != 0x80) ||
            !cont(static_cast<unsigned char>(b2)))
          return 1;
        if (rem < 3 || !cont(s[i + 2])) return 2;
        return 3;
      };
      if (rem < 4) {
        // isMalformed4_2 / _3 on what's there, else the rest at the end.
        const unsigned b2 = rem > 1 ? s[i + 1] : 0;
        if (rem > 1 && (b1 > 0xf4 || (b1 == 0xf0 && (b2 < 0x90 || b2 > 0xbf)) || (b1 == 0xf4 && (b2 & 0xf0) != 0x80) ||
                        !cont(static_cast<unsigned char>(b2)))) {
          bad(1);
          continue;
        }
        if (rem > 2 && !cont(s[i + 2])) {
          bad(2);
          continue;
        }
        bad(rem);
        continue;
      }
      const unsigned b2 = s[i + 1];
      const unsigned b3 = s[i + 2];
      const unsigned b4 = s[i + 3];
      const std::uint32_t uc = (b1 << 18) ^ (b2 << 12) ^ (b3 << 6) ^ (b4 ^ ((0xf0u << 18) ^ (0x80u << 12) ^ (0x80u << 6) ^ 0x80u));
      if (!cont(static_cast<unsigned char>(b2)) || !cont(static_cast<unsigned char>(b3)) ||
          !cont(static_cast<unsigned char>(b4)) || uc < 0x10000 || uc > 0x10ffff) {
        bad(malformed_n());
        continue;
      }
      const std::uint32_t v = uc - 0x10000;
      out.push_back(static_cast<char16_t>(0xd800 + (v >> 10)));
      out.push_back(static_cast<char16_t>(0xdc00 + (v & 0x3ff)));
      i += 4;
    } else {
      bad(1);
    }
  }
  return out;
}

std::string java_encode_utf8(std::u16string_view text) {
  std::string out;
  out.reserve(text.size());
  for (std::size_t i = 0; i < text.size(); ++i) {
    std::uint32_t c = text[i];
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.size() && text[i + 1] >= 0xdc00 && text[i + 1] <= 0xdfff) {
      c = 0x10000 + ((c - 0xd800) << 10) + (text[i + 1] - 0xdc00u);
      ++i;
    } else if (c >= 0xd800 && c <= 0xdfff) {
      out.push_back('?');
      continue;
    }
    if (c < 0x80) {
      out.push_back(static_cast<char>(c));
    } else if (c < 0x800) {
      out.push_back(static_cast<char>(0xc0 | (c >> 6)));
      out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
    } else if (c < 0x10000) {
      out.push_back(static_cast<char>(0xe0 | (c >> 12)));
      out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
    } else {
      out.push_back(static_cast<char>(0xf0 | (c >> 18)));
      out.push_back(static_cast<char>(0x80 | ((c >> 12) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
    }
  }
  return out;
}

// --- SimpleCharStream -------------------------------------------------------------------------

SimpleCharStream::SimpleCharStream(std::u16string text, int startline, int startcolumn, int buffersize)
    : input_(std::move(text)), bufsize(buffersize), available(buffersize), column(startcolumn - 1), line(startline) {
  buffer.assign(static_cast<std::size_t>(buffersize), 0);
  bufline.assign(static_cast<std::size_t>(buffersize), 0);
  bufcolumn.assign(static_cast<std::size_t>(buffersize), 0);
}

int SimpleCharStream::read(std::size_t off, int len) {
  if (closed_) return -1;
  if (len == 0) return 0;
  const std::size_t left = input_.size() - input_pos_;
  if (left == 0) return -1;
  const std::size_t n = std::min(left, static_cast<std::size_t>(len));
  std::copy_n(input_.begin() + static_cast<std::ptrdiff_t>(input_pos_), n, buffer.begin() + static_cast<std::ptrdiff_t>(off));
  input_pos_ += n;
  return static_cast<int>(n);
}

void SimpleCharStream::ExpandBuff(bool wrapAround) {
  const auto grow = static_cast<std::size_t>(bufsize + 2048);
  std::vector<char16_t> newbuffer(grow);
  std::vector<int> newbufline(grow);
  std::vector<int> newbufcolumn(grow);
  const auto tb = static_cast<std::ptrdiff_t>(tokenBegin);
  const auto bs = static_cast<std::ptrdiff_t>(bufsize);
  const auto bp = static_cast<std::ptrdiff_t>(bufpos);
  if (wrapAround) {
    std::copy(buffer.begin() + tb, buffer.begin() + bs, newbuffer.begin());
    std::copy(buffer.begin(), buffer.begin() + bp, newbuffer.begin() + (bs - tb));
    std::copy(bufline.begin() + tb, bufline.begin() + bs, newbufline.begin());
    std::copy(bufline.begin(), bufline.begin() + bp, newbufline.begin() + (bs - tb));
    std::copy(bufcolumn.begin() + tb, bufcolumn.begin() + bs, newbufcolumn.begin());
    std::copy(bufcolumn.begin(), bufcolumn.begin() + bp, newbufcolumn.begin() + (bs - tb));
    maxNextCharInd = (bufpos += (bufsize - tokenBegin));
  } else {
    std::copy(buffer.begin() + tb, buffer.begin() + bs, newbuffer.begin());
    std::copy(bufline.begin() + tb, bufline.begin() + bs, newbufline.begin());
    std::copy(bufcolumn.begin() + tb, bufcolumn.begin() + bs, newbufcolumn.begin());
    maxNextCharInd = (bufpos -= tokenBegin);
  }
  buffer = std::move(newbuffer);
  bufline = std::move(newbufline);
  bufcolumn = std::move(newbufcolumn);
  bufsize += 2048;
  available = bufsize;
  tokenBegin = 0;
}

void SimpleCharStream::FillBuff() {
  if (maxNextCharInd == available) {
    if (available == bufsize) {
      if (tokenBegin > 2048) {
        bufpos = maxNextCharInd = 0;
        available = tokenBegin;
      } else if (tokenBegin < 0) {
        bufpos = maxNextCharInd = 0;
      } else {
        ExpandBuff(false);
      }
    } else if (available > tokenBegin) {
      available = bufsize;
    } else if ((tokenBegin - available) < 2048) {
      ExpandBuff(true);
    } else {
      available = tokenBegin;
    }
  }
  const int i = read(static_cast<std::size_t>(maxNextCharInd), available - maxNextCharInd);
  if (i == -1) {
    closed_ = true;
    --bufpos;
    backup(0);
    if (tokenBegin == -1) tokenBegin = bufpos;
    throw IOException{};
  }
  maxNextCharInd += i;
}

char16_t SimpleCharStream::BeginToken() {
  tokenBegin = -1;
  const char16_t c = readChar();
  tokenBegin = bufpos;
  return c;
}

void SimpleCharStream::UpdateLineColumn(char16_t c) {
  column++;
  if (prevCharIsLF) {
    prevCharIsLF = false;
    line += (column = 1);
  } else if (prevCharIsCR) {
    prevCharIsCR = false;
    if (c == u'\n') {
      prevCharIsLF = true;
    } else {
      line += (column = 1);
    }
  }
  switch (c) {
    case u'\r': prevCharIsCR = true; break;
    case u'\n': prevCharIsLF = true; break;
    case u'\t':
      column--;
      column += (tabSize - (column % tabSize));
      break;
    default: break;
  }
  bufline[static_cast<std::size_t>(bufpos)] = line;
  bufcolumn[static_cast<std::size_t>(bufpos)] = column;
}

char16_t SimpleCharStream::readChar() {
  if (inBuf > 0) {
    --inBuf;
    if (++bufpos == bufsize) bufpos = 0;
    return buffer[static_cast<std::size_t>(bufpos)];
  }
  if (++bufpos >= maxNextCharInd) FillBuff();
  const char16_t c = buffer[static_cast<std::size_t>(bufpos)];
  UpdateLineColumn(c);
  return c;
}

void SimpleCharStream::backup(int amount) {
  inBuf += amount;
  if ((bufpos -= amount) < 0) bufpos += bufsize;
}

std::u16string SimpleCharStream::GetImage() const {
  const auto* b = buffer.data();
  if (bufpos >= tokenBegin) return {b + tokenBegin, static_cast<std::size_t>(bufpos - tokenBegin + 1)};
  return std::u16string(b + tokenBegin, static_cast<std::size_t>(bufsize - tokenBegin)) +
         std::u16string(b, static_cast<std::size_t>(bufpos + 1));
}

std::u16string SimpleCharStream::GetSuffix(int len) const {
  const auto* b = buffer.data();
  if ((bufpos + 1) >= len) return {b + (bufpos - len + 1), static_cast<std::size_t>(len)};
  return std::u16string(b + (bufsize - (len - bufpos - 1)), static_cast<std::size_t>(len - bufpos - 1)) +
         std::u16string(b, static_cast<std::size_t>(bufpos + 1));
}

}  // namespace geryon::cparse

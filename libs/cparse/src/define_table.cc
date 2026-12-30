#include "define_table.hh"

#include "geryon/base/java_char.hh"

namespace geryon::cparse {

using jlang::jstring;
using jlang::jview;

namespace {

constexpr int kArbitraryMaxReplacements = 900000;

bool ident_char(char16_t c) { return java_char::is_java_identifier_start(c) || java_char::is_java_identifier_part(c); }

std::uint64_t edge(std::uint32_t node, char16_t c) { return (static_cast<std::uint64_t>(node) << 16) | c; }

}  // namespace

PPRef DefineTable::get(jview name) const {
  auto* self = const_cast<DefineTable*>(this);  // Hashtable::get isn't const
  auto* v = self->defs_.get(name);
  return v == nullptr ? PPRef() : *v;
}

const std::vector<PPRef>* DefineTable::getArgs(jview name) const {
  auto* self = const_cast<DefineTable*>(this);
  return self->args_.get(name);
}

void DefineTable::put(const jstring& name, PPRef val) {
  defs_.put(name, std::move(val));
  std::uint32_t node = 0;
  for (const char16_t c : name) {
    auto [it, added] = edges_.try_emplace(edge(node, c), static_cast<std::uint32_t>(ends_.size()));
    if (added) ends_.push_back(false);
    node = it->second;
  }
  ends_[node] = true;
}

PPRef DefineTable::remove(jview name) {
  auto removed = defs_.remove(name);
  PPRef token = removed ? std::move(*removed) : PPRef();
  std::uint32_t node = 0;
  for (const char16_t c : name) {
    const auto it = edges_.find(edge(node, c));
    if (it == edges_.end()) return token;
    node = it->second;
  }
  ends_[node] = false;
  return token;
}

std::optional<jstring> DefineTable::getValue(jview name) const {
  const PPRef t = get(name);
  if (!t) return std::nullopt;
  return t->image;
}

std::optional<jstring> DefineTable::getDefinitionPath(jview name) const {
  const PPRef t = get(name);
  if (!t) return std::nullopt;
  return t->path;
}

std::size_t DefineTable::getDefineAt(jview buf, std::size_t pos) const {
  // The longest define name that buf has at pos.
  std::size_t found = 0;
  std::uint32_t node = 0;
  for (std::size_t i = pos; i < buf.size(); ++i) {
    const auto it = edges_.find(edge(node, buf[i]));
    if (it == edges_.end()) break;
    node = it->second;
    if (ends_[node]) found = i + 1 - pos;
  }
  return found;
}

jstring DefineTable::macroSub(jview image, std::size_t pos, const std::vector<jstring>* initialList) {
  int replaceCount = 0;
  jstring buf(image);
  std::size_t lastReplPos = pos;
  const bool initialListSupplied = initialList != nullptr;
  std::vector<jstring> sublist;
  if (initialList != nullptr) sublist = *initialList;
  while (pos < buf.size() && replaceCount < kArbitraryMaxReplacements) {
    if (pos == lastReplPos) {
      sublist.clear();
      if (initialList != nullptr) sublist = *initialList;
    }
    const std::size_t len = getDefineAt(buf, pos);
    if (len != 0 && shouldReplace(buf, jview(buf).substr(pos, len), pos)) {
      const jstring defName = buf.substr(pos, len);
      const std::ptrdiff_t replPos = replace(buf, defName, pos, sublist, initialListSupplied);
      if (replPos == -1) {
        pos++;
      } else {
        lastReplPos = static_cast<std::size_t>(replPos);
        replaceCount++;
        if (step_) step_();
      }
    } else {
      pos++;
    }
  }
  return buf;
}

bool DefineTable::shouldReplace(jview buf, jview defName, std::size_t pos) const {
  const auto currIndex = jlang::index_of(buf, defName, static_cast<std::ptrdiff_t>(pos));
  if (currIndex < 0) return false;
  const auto ci = static_cast<std::size_t>(currIndex);
  if (ci > 0 && ident_char(buf[ci - 1])) return false;
  const std::size_t afterIndex = ci + defName.size();
  if (afterIndex < buf.size() && ident_char(buf[afterIndex])) return false;
  const PPRef def = get(defName);
  return def->image != defName;
}

std::ptrdiff_t DefineTable::replace(jstring& buf, const jstring& currKey, std::size_t fromIndex,
                                    std::vector<jstring>& sublist, bool initialList) {
  const auto found = jlang::index_of(buf, currKey, static_cast<std::ptrdiff_t>(fromIndex));
  if (found < 0) return -1;
  const auto currIndex = static_cast<std::size_t>(found);
  if (currIndex > 0 && ident_char(buf[currIndex - 1])) return -1;
  const std::size_t afterIndex = currIndex + currKey.size();
  if (afterIndex < buf.size() && ident_char(buf[afterIndex])) return -1;
  jstring replacementString = get(currKey)->image;
  if (replacementString == currKey) return -1;
  const std::vector<PPRef>* argv = getArgs(currKey);
  std::size_t replacedSubpieceLen = currKey.size();
  if (argv == nullptr && std::ranges::find(sublist, currKey) != sublist.end()) {
    (void)initialList;  // Java prints "DONT Replace" to stderr when no initial list was given
    return -1;
  }
  if (argv != nullptr) {
    jstring parms = getParams(buf, static_cast<std::ptrdiff_t>(currIndex + currKey.size()), 0);
    const std::size_t parmslen = parms.size();
    if (parmslen < 2) return -1;
    parms = jlang::trim(parms);
    if (!parms.starts_with(u"(") || !parms.ends_with(u")")) return -1;
    parms = parms.substr(1, parms.size() - 2);
    const std::vector<PPRef> args = *argv;  // subParams may not change the table, but copy as Java holds it
    replacementString = subParams(replacementString, parms, args);
    replacementString = joinPdPd(replacementString);
    replacedSubpieceLen += parmslen;
  }
  sublist.push_back(currKey);
  buf.replace(currIndex, replacedSubpieceLen, replacementString);
  return static_cast<std::ptrdiff_t>(currIndex + replacementString.size());
}

jstring DefineTable::subParams(const jstring& replString, jview parms, const std::vector<PPRef>& argv) {
  const jstring& substString = replString;
  std::vector<std::size_t> beginPos;
  std::vector<std::size_t> endPos;
  std::vector<jstring> subValue;
  std::size_t index = 0;
  std::size_t pos = 0;
  bool isVarArg = false;
  bool hadVarArgs = false;
  while (pos < parms.size() || index < argv.size()) {
    jstring argValue;
    const std::size_t origPos = pos;
    if (pos < parms.size()) argValue = getParams(parms, static_cast<std::ptrdiff_t>(pos), u',');
    pos += argValue.size() + 1;
    if (index >= argv.size()) {
      // Msg.error: "Define parameter mismatch for macro ..."
      return replString;
    }
    jstring curArgName = argv[index]->image;
    if (index == argv.size() - 1 && curArgName == u"...") {
      isVarArg = true;
      curArgName = u"__VA_ARGS__";
      argValue = getParams(parms, static_cast<std::ptrdiff_t>(origPos), 0);
      pos += argValue.size() + 1;
    }
    index++;
    argValue = jlang::trim(argValue);
    if (isVarArg && !argValue.empty()) hadVarArgs = true;
    std::ptrdiff_t curpos = -1;
    do {
      curpos = jlang::index_of(substString, curArgName, curpos + 1);
      if (curpos < 0) continue;
      const auto cp = static_cast<std::size_t>(curpos);
      if (cp > 0 && ident_char(substString[cp - 1])) continue;
      const std::size_t afterIndex = cp + curArgName.size();
      if (afterIndex < substString.size() && ident_char(substString[afterIndex])) continue;
      std::size_t insertLoc = 0;
      for (; insertLoc < beginPos.size(); insertLoc++) {
        if (beginPos[insertLoc] > cp) break;
      }
      beginPos.insert(beginPos.begin() + static_cast<std::ptrdiff_t>(insertLoc), cp);
      endPos.insert(endPos.begin() + static_cast<std::ptrdiff_t>(insertLoc), cp + curArgName.size());
      subValue.insert(subValue.begin() + static_cast<std::ptrdiff_t>(insertLoc), argValue);
    } while (curpos >= 0);
  }
  jstring buf;
  std::size_t startpos = 0;
  for (std::size_t i = 0; i < beginPos.size(); i++) {
    // Two arguments of one name match at the same place: substring(startpos, begin) then
    // throws StringIndexOutOfBoundsException, which nothing on the way catches.
    if (beginPos[i] < startpos) throw jlang::RuntimeException{u"begin > end in substring"};
    buf.append(jview(substString).substr(startpos, beginPos[i] - startpos));
    buf.append(subValue[i]);
    startpos = endPos[i];
  }
  buf.append(jview(substString).substr(startpos));
  if (isVarArg) {
    // replace_VaOpt
    const auto optIdx = jlang::index_of(buf, u"__VA_OPT__");
    if (optIdx >= 0) {
      const auto lparen = jlang::index_of(buf, u"(", optIdx + 1);
      if (lparen >= 0) {
        const auto rparen = jlang::index_of(buf, u")", lparen + 1);
        if (rparen >= 0) {
          const jstring replarg = jlang::substring(buf, lparen + 1, rparen);
          buf.replace(static_cast<std::size_t>(optIdx), static_cast<std::size_t>(rparen + 1 - optIdx),
                      hadVarArgs ? replarg : jstring());
        }
      }
    }
  }
  return buf;
}

jstring DefineTable::getParams(jview buf, std::ptrdiff_t start, char16_t endChar) {
  const auto len = static_cast<std::ptrdiff_t>(buf.size());
  int depth = 0;
  std::ptrdiff_t pos = start;
  if (pos >= len) return {};
  char16_t lastChar = 0;
  bool hitQuote = false;
  bool hitTick = false;
  while (pos < len) {
    const char16_t ch = buf[static_cast<std::size_t>(pos++)];
    if (ch == u'"' && lastChar != u'\\') hitQuote = !hitQuote;
    if (ch == u'\'' && lastChar != u'\\') hitTick = !hitTick;
    if (!(hitQuote || hitTick) && ch == endChar && depth == 0) {
      pos--;
      break;
    }
    if (!(hitQuote || hitTick) && ch == u')') {
      depth--;
      if (depth == 0 && endChar == 0) break;
      if (depth < 0) {
        pos--;
        break;
      }
    }
    if (!(hitQuote || hitTick) && ch == u'(') depth++;
    lastChar = ch;
  }
  return jlang::substring(buf, start, pos);
}

jstring DefineTable::expand(jview image, bool join, const std::vector<jstring>* list) {
  jstring out = macroSub(image, 0, list);
  if (join) out = joinPdPd(out);
  if (!out.empty() && out[0] == u'#') out = u"\"" + out.substr(1) + u"\"";
  return out;
}

jstring DefineTable::joinPdPd(jview image) {
  auto currIndex = static_cast<std::ptrdiff_t>(image.size());
  jstring buf(image);
  do {
    currIndex = jlang::last_index_of(image, u"##", currIndex);
    if (currIndex >= 0) {
      bool inString = false;
      auto quotePos = static_cast<std::ptrdiff_t>(image.size());
      do {
        quotePos = jlang::last_index_of(image, u"\"", quotePos);
        if (quotePos > currIndex && quotePos >= 0) inString = !inString;
        quotePos--;
      } while (quotePos > currIndex);
      std::ptrdiff_t afterIndex = currIndex + 2;
      while (currIndex > 0 && image[static_cast<std::size_t>(currIndex - 1)] == u' ') currIndex--;
      while (afterIndex < static_cast<std::ptrdiff_t>(image.size()) && image[static_cast<std::size_t>(afterIndex)] == u' ')
        afterIndex++;
      if (!inString) {
        // buf.replace(currIndex, afterIndex, ""): positions are image's, which buf matches
        // only right of the first join made; Java does the same.
        const auto b = static_cast<std::size_t>(std::min<std::ptrdiff_t>(currIndex, static_cast<std::ptrdiff_t>(buf.size())));
        const auto e = static_cast<std::size_t>(std::min<std::ptrdiff_t>(afterIndex, static_cast<std::ptrdiff_t>(buf.size())));
        buf.erase(b, e - b);
        currIndex--;
      } else {
        currIndex -= 2;
      }
    }
  } while (currIndex > 0);
  return buf;
}

std::optional<jstring> DefineTable::expandDefine(jview name) {
  if (isArg(name)) return std::nullopt;
  const auto value = getValue(name);
  const std::vector<jstring> list{jstring(name)};
  // getValue can't be null here: the name comes from the defines.
  return expand(value.value_or(jstring()), true, &list);
}

std::optional<std::int64_t> DefineTable::getCValue(jview in) {
  jstring v = jlang::to_lower(in);
  std::size_t start = 0;
  int radix = 10;
  if (v.starts_with(u"0x")) {
    start = 2;
    radix = 16;
  } else if (v.starts_with(u"0")) {
    start = 1;
    radix = 8;
  }
  if (v.ends_with(u"ul") || v.ends_with(u"ll")) {
    v.resize(v.size() - 2);
  } else if (v.ends_with(u"l") || v.ends_with(u"u")) {
    v.resize(v.size() - 1);
  }
  if (start != 0) {
    if (start > v.size()) return std::nullopt;  // substring throws: a RuntimeException, caught
    v = v.substr(start);
  }
  return jlang::parse_long(v, radix);
}

jstring DefineTable::stripCast(jview in) {
  jstring v = jlang::trim(in);
  std::ptrdiff_t pos = 0;
  while (pos < static_cast<std::ptrdiff_t>(v.size())) {
    int procLen = 1;
    const auto startPos = jlang::index_of(v, u'(', pos);
    if (startPos == -1) return v;
    pos = startPos;
    const auto endParen = jlang::index_of(v, u')', pos + 1);
    if (endParen != -1) {
      const jstring subStr = jlang::trim(jlang::substring(v, pos + 1, endParen));
      if (!subStr.empty()) {
        std::size_t subPos = 0;
        bool isValid = java_char::is_java_identifier_start(subStr[0]);
        while (isValid && subPos < subStr.size()) {
          const char16_t ch = subStr[subPos++];
          isValid |= java_char::is_java_identifier_part(ch);
        }
        if (isValid) {
          v = jlang::substring(v, 0, pos) + jlang::substring(v, endParen + 1);
          procLen = 0;
        }
      }
    } else {
      return v;
    }
    pos = pos + procLen;
  }
  return v;
}

std::optional<jstring> DefineTable::getFileName(const std::optional<jstring>& path) {
  if (!path) return std::nullopt;
  auto slashpos = jlang::last_index_of(*path, u'/');
  if (slashpos < 0) slashpos = jlang::last_index_of(*path, u'\\');
  if (slashpos < 0) return path;
  return jlang::substring(*path, slashpos + 1);
}

}  // namespace geryon::cparse

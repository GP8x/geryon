// The generated parsers' runtime: what JavaCC writes into each parser class after its
// productions, the same for the preprocessor and the C parser. Included inside the parser class,
// after its lookahead routines (gen/*_lookahead.inc), whose tables it reads; the class gives
// `TokenManager`, `jj_rescan_token` and `monitor_tick`.
// clang-format off

std::unique_ptr<SimpleCharStream> jj_input_stream;
std::unique_ptr<TokenManager> token_source;
TokenRef token;
Token* jj_nt = nullptr;
int jj_ntk_ = -1;
Token* jj_scanpos = nullptr;
Token* jj_lastpos = nullptr;
int jj_la = 0;
std::uint32_t jj_scanned = 0;  ///< tokens the lookahead has looked at, for the monitor
int jj_gen = 0;
bool jj_ls = false;  ///< a LookaheadSuccess thrown
bool jj_rescan = false;
bool jj_lookingAhead = false;
bool jj_semLA = false;
int jj_gc = 0;
std::vector<std::vector<int>> jj_expentries;
int jj_kind = -1;
std::array<int, 100> jj_lasttokens{};
int jj_endpos = 0;
std::array<int, kLa1> jj_la1{};
std::array<JJCalls, kTwoRoutines> jj_2_rtns;

void init_parser(std::u16string text) {
  jj_input_stream = std::make_unique<SimpleCharStream>(std::move(text), 1, 1);
  token_source = std::make_unique<TokenManager>(*jj_input_stream);
  reset_parser();
}
void reset_parser() {
  token = make_token(0, std::u16string());
  jj_ntk_ = -1;
  jj_gen = 0;
  jj_la1.fill(-1);
  for (auto& c : jj_2_rtns) c = JJCalls{};
}
/// ReInit(InputStream): a new stream; the token manager keeps its paren nesting.
void ReInit(const std::string& bytes) {
  jj_input_stream = std::make_unique<SimpleCharStream>(java_decode_utf8(bytes), 1, 1);
  token_source->ReInit(*jj_input_stream);
  reset_parser();
}

TokenRef jj_consume_token(int kind) {
  TokenRef oldToken = token;
  if (token->next) {
    token = token->next;
  } else {
    token->next = token_source->getNextToken();
    token = token->next;
  }
  jj_ntk_ = -1;
  if (token->kind == kind) {
    jj_gen++;
    if (++jj_gc > 100) {
      jj_gc = 0;
      for (auto& head : jj_2_rtns) {
        for (JJCalls* c = &head; c != nullptr; c = c->next.get()) {
          if (c->gen < jj_gen) c->first = TokenRef();
        }
      }
    }
    return token;
  }
  token = oldToken;
  jj_kind = kind;
  throw generateParseException();
}

bool jj_scan_token(int kind) {
  // Every 4096th token the lookahead looks at ticks the monitor: nested parentheses make it try
  // each way in again at every level, which Ghidra grinds through for as long (Cancel). On
  // linux_64's headers a tick at every token cost about 8 %, every 4096th under 1 %.
  if ((++jj_scanned & 0xFFFU) == 0) monitor_tick();
  if (jj_scanpos == jj_lastpos) {
    jj_la--;
    if (!jj_scanpos->next) jj_scanpos->next = token_source->getNextToken();
    jj_lastpos = jj_scanpos = jj_scanpos->next.get();
  } else {
    jj_scanpos = jj_scanpos->next.get();
  }
  if (jj_rescan) {
    int i = 0;
    Token* tok = token.get();
    while (tok != nullptr && tok != jj_scanpos) {
      i++;
      tok = tok->next.get();
    }
    if (tok != nullptr) jj_add_error_token(kind, i);
  }
  if (jj_scanpos->kind != kind) return true;
  if (jj_la == 0 && jj_scanpos == jj_lastpos) {
    jj_ls = true;  // throw jj_ls
    return true;
  }
  return false;
}

int jj_ntk() {
  if ((jj_nt = token->next.get()) == nullptr) {
    token->next = token_source->getNextToken();
    return (jj_ntk_ = token->next->kind);
  }
  return (jj_ntk_ = jj_nt->kind);
}
int ntk() { return jj_ntk_ == -1 ? jj_ntk() : jj_ntk_; }

void jj_save(int index, int xla) {
  JJCalls* p = &jj_2_rtns[static_cast<std::size_t>(index)];
  while (p->gen > jj_gen) {
    if (!p->next) {
      p->next = std::make_unique<JJCalls>();
      p = p->next.get();
      break;
    }
    p = p->next.get();
  }
  // Java's jj_gen + xla - jj_la wraps through Integer.MAX_VALUE (the syntactic lookaheads' xla)
  // and back: the tokens scanned, added without the overflow C++ doesn't define.
  p->gen = jj_gen + (xla - jj_la);
  p->first = token;
  p->arg = xla;
}

void jj_add_error_token(int kind, int pos) {
  if (pos >= 100) return;
  if (pos == jj_endpos + 1) {
    jj_lasttokens[static_cast<std::size_t>(jj_endpos++)] = kind;
  } else if (jj_endpos != 0) {
    // JavaCC 5's loop: the entry is added only where an equal one is there already.
    std::vector<int> entry(jj_lasttokens.begin(), jj_lasttokens.begin() + jj_endpos);
    for (const auto& old : jj_expentries) {
      if (old == entry) {
        jj_expentries.push_back(entry);
        break;
      }
    }
    if (pos != 0) jj_lasttokens[static_cast<std::size_t>((jj_endpos = pos) - 1)] = kind;
  }
}

ParseException generateParseException() {
  jj_expentries.clear();
  std::array<bool, kLa1Tokens> la1tokens{};
  if (jj_kind >= 0) {
    la1tokens[static_cast<std::size_t>(jj_kind)] = true;
    jj_kind = -1;
  }
  for (int i = 0; i < kLa1; i++) {
    if (jj_la1[static_cast<std::size_t>(i)] == jj_gen) {
      for (int j = 0; j < 32; j++) {
        for (int w = 0; w < kLa1Words; w++) {
          if ((jj_la1_table[w][i] & (1U << j)) != 0) la1tokens[static_cast<std::size_t>(32 * w + j)] = true;
        }
      }
    }
  }
  for (int i = 0; i < kLa1Tokens; i++) {
    if (la1tokens[static_cast<std::size_t>(i)]) jj_expentries.push_back({i});
  }
  jj_endpos = 0;
  jj_rescan_token();
  jj_add_error_token(0, 0);
  return ParseException(*token, jj_expentries, kTokenImage);
}

/// getToken(index): from the scan position while a semantic lookahead looks, else from the token.
TokenRef getToken(int index) {
  TokenRef t = jj_lookingAhead ? TokenRef(jj_scanpos) : token;
  for (int i = 0; i < index; i++) {
    if (!t->next) t->next = token_source->getNextToken();
    t = t->next;
  }
  return t;
}

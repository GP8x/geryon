// CParser: Ghidra's generated C parser, its productions ported in their shape from
// CParser.java (the lexer and the lookahead routines are translated: gen/cp_*). What its actions
// make are DataTypeImpls built with edit's TypeMaker and resolved into the archive with the
// replace handler, as CParserUtils.parseHeaderFiles has it. Java's objects are kept as Java has
// them: a type the archive holds is its DB object, read again by its id before anything inside it
// is looked at (another change may have changed it since), and edited through the Editor.

#include "c_parser.hh"

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "define_table.hh"
#include "gen/cp_constants.hh"
#include "gen/cp_token_manager.hh"
#include "geryon/cparse/ghidra_preprocessor.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/data_types.hh"
#include "javacc.hh"
#include "jlang.hh"
#include "monitor_tick.hh"

namespace geryon::cparse {

using jlang::jstring;
using jlang::jview;

namespace cp {
namespace {

using edit::DataType;
using JType = edit::DataTypePtr;
using K = DataType::Kind;

std::string U8(jview s) { return jlang::to_utf8(jstring(s)); }
jstring J(std::string_view s) { return jlang::from_utf8(s); }

// --- Java's throwables other than ParseException -----------------------------------------------

/// A Java exception or error by its class: an Exception (RuntimeExceptions and the checked ones
/// the parser catches) or an Error.
struct JavaThrowable {
  jstring cls;
  std::optional<jstring> message;
  bool error = false;
  [[nodiscard]] jstring getMessage() const { return message.value_or(u"null"); }
  /// Throwable.toString: the class's name, and ": " and the message if it has one.
  [[nodiscard]] jstring text() const { return message ? cls + u": " + *message : cls; }
};

[[noreturn]] void throw_java(jstring cls, std::optional<jstring> message) { throw JavaThrowable{std::move(cls), std::move(message), false}; }
[[noreturn]] void throw_npe() { throw_java(u"java.lang.NullPointerException", std::nullopt); }
[[noreturn]] void throw_iae(jstring message) { throw_java(u"java.lang.IllegalArgumentException", std::move(message)); }

/// The archive's store failing: nothing Java would see, so the parse ends.
struct StoreFailure {
  Error error;
};

/// What edit's errors are in Java: an IllegalArgumentException, an InvalidDataTypeException, an
/// AssertException; the rest are the store's.
[[noreturn]] void throw_error(const Error& e) {
  switch (e.code) {
    case Errc::InvalidArgument: throw_iae(J(e.message));
    case Errc::Unsupported: throw_java(u"ghidra.program.model.data.InvalidDataTypeException", J(e.message));
    case Errc::Internal: throw_java(u"ghidra.util.exception.AssertException", J(e.message));
    default: throw StoreFailure{e};
  }
}

template <class T>
T must(Result<T> r) {
  if (!r) throw_error(r.error());
  if constexpr (!std::is_void_v<T>) return std::move(*r);
}

// --- What expressions evaluate to: Java objects ----------------------------------------------

struct Value {
  enum class Kind : std::uint8_t { Null, Long, Integer, Double, Character, String, Token };
  Kind kind = Kind::Null;
  std::int64_t num = 0;  ///< Long, Integer, Character
  double dbl = 0;
  jstring str;
  TokenRef tok;

  Value() = default;
  Value(std::nullptr_t) {}  // NOLINT(google-explicit-constructor): Java's null
  Value(TokenRef t) : kind(Kind::Token), tok(std::move(t)) {}  // NOLINT(google-explicit-constructor)
  static Value Long(std::int64_t v) {
    Value o;
    o.kind = Kind::Long;
    o.num = v;
    return o;
  }
  static Value Integer(std::int32_t v) {
    Value o;
    o.kind = Kind::Integer;
    o.num = v;
    return o;
  }
  static Value Character(char16_t v) {
    Value o;
    o.kind = Kind::Character;
    o.num = v;
    return o;
  }
  static Value Double(double v) {
    Value o;
    o.kind = Kind::Double;
    o.dbl = v;
    return o;
  }
  static Value String(jstring v) {
    Value o;
    o.kind = Kind::String;
    o.str = std::move(v);
    return o;
  }
  [[nodiscard]] bool isNull() const { return kind == Kind::Null; }
};

/// Two Longs are the same object (==) when Long.valueOf took both from its cache.
bool same_long(std::int64_t a, std::int64_t b) { return a == b && a >= -128 && a <= 127; }

// --- Declaration and the rest of the parser's own classes ---------------------------------------

struct JDeclaration {
  std::optional<std::vector<int>> qualifierList;
  JType dt;
  std::optional<jstring> name;
  std::optional<jstring> comment;
  int bitSize = -1;

  [[nodiscard]] const JType& getDataType() const { return dt; }
  [[nodiscard]] jstring getName() const { return name.value_or(jstring()); }
  [[nodiscard]] const std::optional<jstring>& getComment() const { return comment; }
  [[nodiscard]] std::vector<int> getQualifiers() const { return qualifierList.value_or(std::vector<int>{}); }
  [[nodiscard]] bool hasQualifier(int q) const { return qualifierList && std::ranges::find(*qualifierList, q) != qualifierList->end(); }
  void setName(jstring s) { name = std::move(s); }
  void setComment(jstring s) { comment = std::move(s); }
  void addQualifier(int q) {
    if (!qualifierList) qualifierList.emplace();
    qualifierList->push_back(q);
  }
  void addQualifiers(const JDeclaration& dec) {
    if (!dec.qualifierList) return;
    if (!qualifierList) qualifierList.emplace();
    qualifierList->insert(qualifierList->end(), dec.qualifierList->begin(), dec.qualifierList->end());
  }
  [[nodiscard]] bool isBitField() const { return bitSize >= 0; }
  [[nodiscard]] int getBitFieldSize() const { return bitSize; }
};
/// A Java reference to a Declaration: a call through null throws NullPointerException, as Java's
/// does, wherever the grammar's actions make one (the fuzzer found Pointer's on a null `dec`).
struct DeclRef : std::shared_ptr<JDeclaration> {
  using std::shared_ptr<JDeclaration>::shared_ptr;
  DeclRef() = default;
  DeclRef(std::shared_ptr<JDeclaration> p) : std::shared_ptr<JDeclaration>(std::move(p)) {}  // NOLINT: as Java assigns
  JDeclaration* operator->() const {
    if (get() == nullptr) throw_npe();
    return get();
  }
  JDeclaration& operator*() const {
    if (get() == nullptr) throw_npe();
    return *get();
  }
};

struct EnumMember {
  jstring name;
  std::int64_t value = 0;
};

/// A HashMap<String, DataType>.
using Table = std::unordered_map<jstring, JType>;

/// Java's ++ on an int that started at 1.
int post_increment(int& v) {
  const int old = v;
  v = static_cast<int>(static_cast<std::uint32_t>(v) + 1U);
  return old;
}

/// Integer.parseInt for a pragma's or line's number: none where Java throws.
std::optional<std::int32_t> parse_int(jview s) { return jlang::parse_int(s, 10); }

class CParser {
 public:
  CParser(edit::TypeMaker& maker, jstring parse_file_name) : mk_(maker), parseFileName(std::move(parse_file_name)) {
    init_parser(jstring());
  }

  /// Watched by `monitor` as each external declaration is read; `lines` the input's.
  void set_monitor(const ParseMonitor* monitor, int lines) {
    tick_.set(monitor);
    lines_ = lines;
  }
  /// Before each external declaration and as the lookahead looks at tokens: where it is, and
  /// Cancel.
  void monitor_tick() {
    tick_.tick([&] {
      ParseProgress at;
      at.stage = ParseProgress::Stage::Parsing;
      at.file = jlang::to_utf8(parseFileName);
      at.line = jj_input_stream ? jj_input_stream->current_line() : 0;
      at.total = lines_;
      return at;
    });
  }

  /// parse(InputStream).
  void parse(std::string_view bytes) {
    ReInit(std::string(bytes));
    jstring parseMessage;
    parseSuccess = false;
    try {
      TranslationUnit();
      parseSuccess = true;
    } catch (const ParseException& e) {
      if (!headerFileName) throw;
      const std::int64_t endLine = e.has_token ? e.token_end_line : 0;
      const std::int64_t subLinenum = (endLine - headerFileLineOffset) + headerFileLine;
      parseMessage = u"C Parser:  Encountered errors during parse.\n";
      parseMessage += u"         in " + *headerFileName + u" near line " + jdec(subLinenum) + u"\n";
      parseMessage += u"Error: " + e.text() + u"\n";
      parseMessage += u"         near token: " + (e.has_token ? e.token_image : jstring(u"null")) + u"\n";
      parseMessage += u"Possibly Undefined : " + possiblyUndefinedType.value_or(u"null") + u"\n";
      parseMessage += u"         Last Valid Datatype: " + (lastDataType ? displayName(lastDataType) : jstring(u"- none -")) + u"\n";
      parseMessage += u"         Check around " + parseFileName + u" around line: " + jdec(jj_input_stream->getBeginLine()) + u"\n";
      ParseException parseException(parseMessage);
      parseException.has_token = e.has_token;
      parseException.token_end_line = e.token_end_line;
      parseException.token_image = e.token_image;
      throw parseException;
    } catch (const TokenMgrError&) {
      // An Error.
      if (!headerFileName) throw;
      throw problem_parsing(true);
    } catch (const JavaThrowable& t) {
      if (t.error && !headerFileName) throw;
      throw problem_parsing(t.error);
    }
  }

  [[nodiscard]] jstring getParseMessages() const { return parseMessages; }
  /// Where the parse has got to, for a failure of the store: the header and its line.
  [[nodiscard]] std::string location() const {
    const std::int64_t line = (static_cast<std::int64_t>(jj_input_stream->current_line()) - headerFileLineOffset) + headerFileLine;
    return " (parsing " + (headerFileName ? java_encode_utf8(*headerFileName) : std::string("?")) + " near line " + std::to_string(line) +
           ", output line " + std::to_string(jj_input_stream->current_line()) + ")";
  }
  [[nodiscard]] bool didParseSucceed() const { return parseSuccess; }

 private:
  using TokenManager = cp::TokenManager;

  edit::TypeMaker& mk_;
  MonitorTick tick_{256};
  int lines_ = 0;

  Table types, composites, functions, enums, declarations, internalTypes;
  JType lastDataType = edit::TypeMaker::default_type();
  std::optional<jstring> possiblyUndefinedType;
  int cnt = 1;
  int func_cnt = 1;
  std::optional<jstring> headerFileName;
  int headerFileLine = 1;
  int headerFileLineOffset = 0;
  jstring currentCategoryName;
  std::vector<bool> typedefParsingStack;
  jstring parseMessages;
  bool parseSuccess = false;
  int packSize = 0;
  std::vector<int> packStack;
  std::vector<jstring> packStackID;
  jstring parseFileName;

  static constexpr const char16_t* ANONYMOUS_STRUCT_PREFIX = u"_struct_";
  static constexpr const char16_t* ANONYMOUS_UNION_PREFIX = u"_union_";
  static constexpr const char16_t* ANONYMOUS_FUNC_PREFIX = u"_func_";

  // ---- The generated parser's state and runtime
#include "gen/cp_lookahead.inc"
#include "jj_runtime.inc"

  /// The message the Error and Exception catches make (with the line of the last #line).
  ParseException problem_parsing(bool error) {
    jstring parseMessage = u"C Parser:  Problem Parsing.\n";
    if (headerFileName) parseMessage += u"          in " + *headerFileName + u" near line " + jdec(headerFileLine) + u"\n";
    parseMessage += u"         Last Valid Datatype: " + (lastDataType ? displayName(lastDataType) : jstring(u"- none -")) + u"\n";
    parseMessage += u"         Check around " + parseFileName + u" around line: " + jdec(jj_input_stream->getBeginLine()) + u"\n";
    ParseException parseException(parseMessage);
    if (error && token) {
      // The Error catch sets currentToken to the parser's token.
      parseException.has_token = true;
      parseException.token_end_line = token->endLine;
      parseException.token_image = token->image;
    }
    return parseException;
  }

  // ---- Types as Java sees them

  /// A type the archive holds, as its DB object is now.
  JType fresh(const JType& t) {
    if (t && t->program_id) return must(mk_.stored(*t->program_id));
    return t;
  }
  static bool isDB(const JType& t) { return t && t->program_id.has_value(); }
  static bool isComposite(const JType& t) { return t && (t->kind == K::Structure || t->kind == K::Union); }
  static bool isEnum(const JType& t) { return t && t->kind == K::Enum; }
  static bool isFunctionDefinition(const JType& t) { return t && t->kind == K::Function; }
  static bool isTypeDef(const JType& t) { return t && t->kind == K::Typedef; }
  static bool isPointer(const JType& t) { return t && t->kind == K::Pointer; }
  static bool isArray(const JType& t) { return t && t->kind == K::Array; }
  static bool isPointerDataType(const JType& t) { return isPointer(t) && !isDB(t); }
  static bool isAbstractInteger(const JType& t) { return t && edit::TypeMaker::is_integer(*t); }
  static bool isBuiltinClass(const JType& t, std::string_view simple) {
    return t && t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->class_name == "ghidra.program.model.data." + std::string(simple);
  }
  static bool isVoidDataType(const JType& t) { return isBuiltinClass(t, "VoidDataType"); }

  jstring name(const JType& t) {
    if (!t) throw_npe();
    return J(edit::TypeMaker::name_of(*fresh(t)));
  }
  jstring displayName(const JType& t) { return name(t); }
  int length(const JType& t) {
    if (!t) throw_npe();
    return mk_.length(*t);
  }
  /// TypeDef.getBaseDataType.
  JType baseDataType(const JType& t) {
    JType at = fresh(t);
    for (int i = 0; at && at->kind == K::Typedef && i < 64; ++i) at = fresh(at->target);
    return at;
  }
  /// TypeDef.getDataType, Pointer.getDataType, Array.getDataType.
  JType targetOf(const JType& t) { return fresh(t)->target; }

  bool isSigned(const JType& t) {
    if (isBuiltinClass(t, "CharDataType")) return mk_.organization().signed_char;
    return t->builtin != nullptr && t->builtin->is_signed == 1;
  }
  /// AbstractIntegerDataType.getOppositeSignednessDataType: cloned into the same manager.
  JType oppositeSignedness(const JType& t) {
    static constexpr std::pair<std::string_view, std::string_view> kPairs[] = {
        {"SignedByteDataType", "ByteDataType"},           {"ShortDataType", "UnsignedShortDataType"},
        {"IntegerDataType", "UnsignedIntegerDataType"},   {"LongDataType", "UnsignedLongDataType"},
        {"LongLongDataType", "UnsignedLongLongDataType"}, {"SignedCharDataType", "UnsignedCharDataType"},
        {"SignedWordDataType", "WordDataType"},           {"SignedDWordDataType", "DWordDataType"},
        {"SignedQWordDataType", "QWordDataType"},         {"Integer16DataType", "UnsignedInteger16DataType"},
        {"Integer3DataType", "UnsignedInteger3DataType"}, {"Integer5DataType", "UnsignedInteger5DataType"},
        {"Integer6DataType", "UnsignedInteger6DataType"}, {"Integer7DataType", "UnsignedInteger7DataType"},
        {"Int8TDataType", "UInt8TDataType"},              {"Int16TDataType", "UInt16TDataType"},
        {"Int32TDataType", "UInt32TDataType"},            {"Int64TDataType", "UInt64TDataType"},
        {"PointerSizedIntegerDataType", "UnsignedPointerSizedIntegerDataType"},
    };
    std::string_view to;
    for (const auto& [s, u] : kPairs) {
      if (isBuiltinClass(t, s)) to = u;
      if (isBuiltinClass(t, u)) to = s;
    }
    if (isBuiltinClass(t, "CharDataType")) to = isSigned(t) ? "UnsignedCharDataType" : "SignedCharDataType";
    if (to.empty()) return t;
    JType out = mk_.builtin(to);
    out->managed = t->managed || isDB(t);
    return out;
  }

  /// X.dataType: the built-in's own instance.
  JType builtin(std::string_view cls) { return mk_.builtin(cls); }

  // ---- The parser's helpers, as CParser has them

  [[nodiscard]] edit::TypeMaker::Path getCategory(const jstring& catName) const {
    if (catName.empty()) return {};
    return {U8(catName)};
  }
  [[nodiscard]] edit::TypeMaker::Path getCurrentCategoryPath() const { return getCategory(currentCategoryName); }
  [[nodiscard]] edit::TypeMaker::Path getCurrentCategoryPath(const jstring& sub) const {
    auto p = getCategory(currentCategoryName);
    p.push_back(U8(sub));
    return p;
  }

  static jstring getFileName(const jstring& path) {
    auto slashpos = jlang::last_index_of(path, u'/');
    if (slashpos < 0) slashpos = jlang::last_index_of(path, u'\\');
    if (slashpos < 0) return path;
    return path.substr(static_cast<std::size_t>(slashpos) + 1);
  }

  bool isType(const jstring& type) { return getType(type) != nullptr; }

  JType addTypedef(const std::optional<jstring>& type, JType dt) {
    if (!type || !dt) {
      addNearParseMessage(u"Problem with type " + type.value_or(u"null") + u" : " + (dt ? displayName(dt) : jstring(u"null")));
      return dt;
    }
    if (*type == name(dt)) {
      // these already get a typedef elsewhere
      if (isComposite(dt)) return addDef(composites, *type, dt);
      if (isEnum(dt)) return addDef(enums, *type, dt);
    }
    // if typedef-ing an anonymous structure, rename structure/union
    if (isComposite(dt)) {
      const jstring n = name(dt);
      if (n.starts_with(ANONYMOUS_STRUCT_PREFIX) || n.starts_with(ANONYMOUS_UNION_PREFIX)) {
        composites.erase(n);
        if (setName(dt, *type)) return addDef(composites, *type, dt);
        // InvalidNameException, DuplicateNameException: handled below
      }
    }
    JType td = must(mk_.typedef_type(getCurrentCategoryPath(), U8(*type), fresh(dt)));
    dt = must(mk_.typedef_replacement(td, false));
    return addDef(types, *type, dt);
  }

  JType getType(const jstring& type) {
    if (auto it = composites.find(type); it != composites.end() && it->second) return fresh(it->second);
    if (auto it = types.find(type); it != types.end() && it->second) return fresh(it->second);
    if (auto it = enums.find(type); it != enums.end() && it->second) return fresh(it->second);
    // only return a function as a type IF we are defining a typedef
    const bool functionsOK = !typedefParsingStack.empty();
    if (functionsOK) {
      if (auto it = functions.find(type); it != functions.end() && it->second) return fresh(it->second);
    }
    JType dt = findDataType(type);
    if (dt && (functionsOK || !isFunctionDefinition(dt))) return dt;
    // check the BuiltinTypeManager
    if (JType bdt = mk_.find_builtin(U8(type))) return bdt;
    possiblyUndefinedType = type;
    return nullptr;
  }

  JType findDataType(const jstring& dataTypeString) {
    auto list = must(mk_.find_data_types(U8(dataTypeString)));
    return list.empty() ? nullptr : list.front();
  }

  /// lastDataType, then the table's equivalent one or the type resolved into the archive.
  JType addDef(Table& table, const jstring& defName, JType dt) {
    lastDataType = dt;
    if (auto it = table.find(defName); it != table.end() && it->second) {
      JType existingDT = fresh(it->second);
      if (must(mk_.editor().equivalent(dt, existingDT))) return existingDT;
    }
    // (no other open archives: findEquivalentInOpenDTMgrs gives dt back)
    try {
      dt = must(mk_.resolve(dt, edit::ConflictHandler::Replace));
    } catch (const JavaThrowable& e) {
      if (e.error) throw;
      addNearParseMessage(u"Problem adding DataType " + displayName(dt) + u"\n" + u"    " + e.getMessage());
    }
    table[defName] = dt;
    lastDataType = dt;
    return dt;
  }

  /// resolveInternal(X.dataType): the built-in cloned into the archive, once by its name.
  JType resolveInternal(std::string_view cls) {
    JType datatype = builtin(cls);
    const jstring key = J(datatype->name);
    if (auto it = internalTypes.find(key); it != internalTypes.end()) return it->second;
    datatype->managed = true;
    internalTypes[key] = datatype;
    return datatype;
  }

  JType defineForwardDeclaredComposite(const TokenRef& symName, JType comp) {
    JType dt = findAnyComposite(symName->image);
    if (isComposite(dt)) comp = dt;
    if (!dt) {
      const jstring nameStr = symName->image;
      (void)setName(comp, nameStr);  // should not fail
      comp = addDef(composites, nameStr, comp);
    }
    return comp;
  }

  JType defineNamedComposite(const TokenRef& nm, const TokenRef& parentName, JType comp) {
    const jstring nameStr = nm->image;
    JType dt = findAnyComposite(nameStr);
    // if existing composite is found
    bool hasNoComponents = false;
    bool hasSameSourceArchive = true;
    if (dt) {
      if (!isComposite(dt)) throw_java(u"java.lang.ClassCastException", std::nullopt);
      JType now = fresh(dt);
      // getNumDefinedComponents: a packed one's count is its defined ones'.
      if (now->packing >= 0) {
        hasNoComponents = now->num_components == 0;
      } else {
        now = isDB(dt) ? must(mk_.whole(*dt->program_id)) : now;
        hasNoComponents = now->components.empty();
      }
      hasSameSourceArchive = sameSourceArchive(now);
    }
    // make sure comp is a Composite, if existing dt is empty, in same category and archive
    if (isComposite(comp) && hasNoComponents && hasSameSourceArchive) {
      // existing composite was an empty placeholder: its insides replaced with comp's
      if (!isDB(dt)) throw_java(u"java.lang.UnsupportedOperationException", std::nullopt);
      must(mk_.replace_stored_with(*dt->program_id, fresh(comp)));
      comp = fresh(dt);
    } else {
      // check if a parent name was specified, and if so insert it (only single parent supported)
      if (parentName) {
        JType superDt = findAnyComposite(parentName->image);
        if (!superDt) {
          addNearParseMessage(u"Parent structure " + parentName->image + u" for " + nameStr + u" undefined ");
        } else {
          compInsert(comp, 0, superDt);
        }
      }
      (void)setName(comp, nameStr);  // should not fail
      comp = addDef(composites, nameStr, comp);
    }
    return comp;
  }

  /// Objects.equals(dt.getSourceArchive(), dtMgr.getLocalSourceArchive()).
  bool sameSourceArchive(const JType& now) {
    if (!isDB(now)) return !now->source.has_value();
    return now->source && now->source->id == mk_.editor().manager_id();
  }

  JType findAnyComposite(const jstring& n) {
    // (types are stored as they're made: no search of the archive)
    if (auto it = composites.find(n); it != composites.end() && it->second) return fresh(it->second);
    return nullptr;
  }

  JType getEnumDef(const jstring& n) {
    if (auto it = enums.find(n); it != enums.end() && it->second) return fresh(it->second);
    return nullptr;
  }

  JType allocateEnumDT(const TokenRef& t, const DeclRef& underlyingTypeDecl, const std::optional<std::vector<EnumMember>>& list, bool isPacked) {
    const jstring enumName = t ? t->image : u"enum_" + jdec(post_increment(cnt));
    const int defaultSize = mk_.organization().int_size;
    int initialEnumSize = defaultSize;
    if (underlyingTypeDecl) {
      const JType resolvedUnderlyingType = underlyingTypeDecl->getDataType();
      if (!resolvedUnderlyingType) {
        addNearParseMessage(u"Error: Enum '" + enumName + u"' has undefined underlying type '" + underlyingTypeDecl->getName() +
                            u"'. Using default integer size (" + jdec(defaultSize) + u").");
      } else {
        const int typeLength = length(resolvedUnderlyingType);
        if (typeLength == 1 || typeLength == 2 || typeLength == 4 || typeLength == 8) {
          initialEnumSize = typeLength;
        } else {
          addNearParseMessage(u"Warning: Enum '" + enumName + u"' specified underlying type '" + displayName(resolvedUnderlyingType) +
                              u"' has a non-standard length (" + jdec(typeLength) +
                              u"). Enums should have a length of 1, 2, 4, or 8. Using default integer size (" + jdec(defaultSize) + u").");
        }
        if (!isAbstractInteger(resolvedUnderlyingType)) {
          addNearParseMessage(u"Warning: Enum '" + enumName + u"' has underlying type '" + displayName(resolvedUnderlyingType) +
                              u"' which is not a standard C integer or char type. Behavior may be unexpected.");
        }
      }
    }
    JType enumDT = mk_.enumeration(getCurrentCategoryPath(), U8(enumName), initialEnumSize);
    if (list) {
      for (const EnumMember& member : *list) {
        try {
          must(mk_.add_value(*enumDT, U8(member.name), member.value));
        } catch (const JavaThrowable& exc) {
          if (exc.cls != u"java.lang.IllegalArgumentException") throw;
          addNearParseMessage(u"duplicate enum value: " + enumName + u" : " + member.name + u" : " + jdec(member.value));
        }
      }
    }
    const int minLen = enumMinimumLength(*enumDT);
    const int finalEnumLength = !underlyingTypeDecl && isPacked ? minLen : std::max(minLen, initialEnumSize);
    enumSetLength(*enumDT, finalEnumLength);
    return addDef(enums, J(enumDT->name), enumDT);
  }

  /// EnumDataType.getMinimumPossibleLength.
  static int enumMinimumLength(const DataType& e) {
    if (e.values.empty()) return 1;
    std::int64_t minValue = e.values.front().value, maxValue = minValue;
    for (const auto& v : e.values) {
      minValue = std::min(minValue, v.value);
      maxValue = std::max(maxValue, v.value);
    }
    const bool hasNegativeValues = minValue < 0;
    for (int size = 1; size < 8; size *= 2) {
      int bits = size * 8;
      const std::int64_t minPossible = hasNegativeValues ? -(std::int64_t{1} << (bits - 1)) : 0;
      if (hasNegativeValues) bits -= 1;
      const std::int64_t maxPossible = (std::int64_t{1} << bits) - 1;
      if (minValue >= minPossible && maxValue <= maxPossible) return size;
    }
    return 8;
  }
  /// EnumDataType.setLength.
  static void enumSetLength(DataType& e, int newLength) {
    if (newLength == e.length) return;
    const int minLength = enumMinimumLength(e);
    if (newLength < minLength || newLength > 8) throw_iae(u"Enum length must be between " + jdec(minLength) + u"and 8 inclusive");
    e.length = newLength;
  }

  void addNearParseMessage(const jstring& message) {
    parseMessages += message + u"\n";
    parseMessages += u"   In file " + headerFileName.value_or(u"null") + u"\n";
    parseMessages += u"  Near datatype: " + (lastDataType ? name(lastDataType) : jstring(u"- none -")) + u"\n";
    const int endLine = jj_input_stream->current_line();
    const std::int64_t subLinenum = (static_cast<std::int64_t>(endLine) - headerFileLineOffset) + headerFileLine;
    if (headerFileName) parseMessages += u"         in " + *headerFileName + u" near line " + jdec(subLinenum) + u"\n";
  }

  JType newAnonymousFunction(const JType& currentFuncDT) {
    if (currentFuncDT) return currentFuncDT;
    return mk_.function(getCurrentCategoryPath(u"functions"), U8(ANONYMOUS_FUNC_PREFIX + jdec(post_increment(func_cnt))));
  }

  void checkReturnDataType(const JType& retDT) {
    if (!retDT) return;  // treat as void type
    JType dt = retDT;
    const int len = length(dt);
    if (len == 0 && isTypeDef(dt)) dt = baseDataType(dt);
    if (len <= 0 && !isVoidEquivalent(dt)) {
      throw ParseException(u"'" + name(retDT) + u"'" + u" is not fixed length.  Function return must be fixed length data type or void.");
    }
  }
  /// dt.isEquivalent(DataType.VOID).
  bool isVoidEquivalent(const JType& dt) { return must(mk_.editor().equivalent(dt, builtin("VoidDataType"))); }

  /// Add a definition to the correct category for funcDT, and replace any use of funcDT in dec.
  void defineAndReplaceFunction(const DeclRef& dec, const JType& funcDT) {
    JType newDT = addDef(functions, dec->getName(), funcDT);
    JType newDecDT = newDT;
    JType repDT = dec->getDataType();
    const JType origDT = repDT;
    // shove the data type into any pointer definition.
    while (repDT) {
      if (isPointer(repDT)) {
        if (isDB(repDT)) throw_java(u"java.lang.ClassCastException", std::nullopt);
        if (isFunctionDefinition(repDT->target)) {
          dataTypeReplaced(repDT, repDT->target, newDT);
          newDecDT = origDT;
          break;
        }
        repDT = repDT->target;
      } else if (isArray(repDT)) {
        if (isDB(repDT)) throw_java(u"java.lang.ClassCastException", std::nullopt);
        if (isFunctionDefinition(repDT->target)) {
          dataTypeReplaced(repDT, repDT->target, newDT);
          newDecDT = origDT;
          break;
        }
        repDT = repDT->target;
      } else {
        break;
      }
    }
    setDataType(dec, newDecDT);
  }

  /// PointerDataType's and ArrayDataType's dataTypeReplaced: what they hold, if it's oldDt.
  void dataTypeReplaced(const JType& holder, const JType& oldDt, JType newDt) {
    if (holder->target != oldDt) return;
    if (newDt == holder) newDt = edit::TypeMaker::default_type();
    holder->target = newDt;
    if (holder->kind == K::Pointer) {
      // a pointer moves to newDt's category
      holder->category = fresh(newDt)->category;
    } else if (length(newDt) >= 0) {
      // the element length its aligned length now (where not given for a dynamic one)
      if (holder->length >= 0) holder->length = mk_.aligned_length(*newDt);
    }
  }

  /// Apply any accumulated function qualifiers from dec to funcDT.
  void applyFunctionQualifiers(const DeclRef& dec, const JType& funcDT) {
    const std::vector<int> qualifierList = dec->getQualifiers();
    if (std::ranges::find(qualifierList, NORETURN) != qualifierList.end()) setNoReturn(funcDT, true);
    std::optional<std::string> convention;
    for (const int qualifier : qualifierList) {
      switch (qualifier) {
        case CDECL: convention = "__cdecl"; break;
        case STDCALL: convention = "__stdcall"; break;
        case FASTCALL: convention = "__fastcall"; break;
        case VECTORCALL: convention = "__vectorcall"; break;
        case RUSTCALL: convention = "__rustcall"; break;
        case PASCALCALL: convention = "__pascal"; break;
        default: break;
      }
    }
    if (convention) setCallingConvention(funcDT, *convention);
  }

  void setNoReturn(const JType& funcDT, bool v) {
    if (!isDB(funcDT)) {
      funcDT->noreturn = v;
      return;
    }
    // A definition already stored (an attribute after its declarator): FunctionDefinitionDB's.
    auto r = mk_.editor().set_definition_noreturn(*funcDT->program_id, v);
    mk_.forget_views();
    if (!r) throw StoreFailure{r.error()};
  }

  /// FunctionDefinitionDataType.setCallingConvention; an InvalidInputException is passed over.
  void setCallingConvention(const JType& funcDT, const std::string& conventionName) {
    if (isDB(funcDT)) {
      // FunctionDefinitionDB's, restrictive; its InvalidInputException is passed over.
      auto r = mk_.editor().set_definition_convention(*funcDT->program_id, conventionName);
      mk_.forget_views();
      if (!r && r.error().code != Errc::InvalidArgument) throw StoreFailure{r.error()};
      return;
    }
    // A generic convention's name, or one the archive knows (its compiler spec's, or the generic
    // ones without one).
    static constexpr std::string_view kGeneric[] = {"__stdcall", "__cdecl", "__fastcall", "__thiscall", "__vectorcall"};
    const auto lower = [](std::string v) {
      for (char& ch : v) ch = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
      return v;
    };
    const bool generic = std::ranges::any_of(kGeneric, [&](std::string_view g) { return lower(std::string(g)) == lower(conventionName); });
    if (!generic && !must(mk_.editor().knows_calling_convention(conventionName))) return;
    funcDT->convention = conventionName;
  }

  static int getConstantValue(const Value& obj, int defaultValue) {
    switch (obj.kind) {
      case Value::Kind::Null: return defaultValue;
      case Value::Kind::Integer: return static_cast<int>(obj.num);
      case Value::Kind::Long: return static_cast<int>(static_cast<std::uint32_t>(static_cast<std::uint64_t>(obj.num)));
      case Value::Kind::Character: return static_cast<int>(obj.num);
      default: return defaultValue;
    }
  }

  /// typedefParsingStack.pop().
  void popTypedef() {
    if (typedefParsingStack.empty()) throw_java(u"java.util.EmptyStackException", std::nullopt);
    typedefParsingStack.pop_back();
  }

  void pushPack(const TokenRef& iD, int packingSize) {
    packStack.push_back(packingSize);
    packStackID.push_back(iD ? iD->image : jstring());
  }

  int popPack(const TokenRef& iD) {
    if (packStack.empty()) return packSize;
    const jstring n = iD ? iD->image : jstring();
    // keep popping looking for ID, stop when found
    int popVal = packSize;
    do {
      const jstring ID = packStackID.back();
      packStackID.pop_back();
      popVal = packStack.back();
      packStack.pop_back();
      if (n == ID) break;
    } while (!packStack.empty());
    return popVal;
  }

  static Value computeBinaryValue(const Value& obj1, const TokenRef& operation, const Value& obj2) {
    if (obj1.kind != Value::Kind::Long || obj2.kind != Value::Kind::Long) return nullptr;
    const std::int64_t val1 = obj1.num, val2 = obj2.num;
    const auto u = [](std::int64_t v) { return static_cast<std::uint64_t>(v); };
    const auto s = [](std::uint64_t v) { return static_cast<std::int64_t>(v); };
    const jstring& op = operation->image;
    if (op == u"<<") return Value::Long(s(u(val1) << (u(val2) & 63)));
    if (op == u">>") return Value::Long(val1 >> (u(val2) & 63));
    if (op == u"+") return Value::Long(s(u(val1) + u(val2)));
    if (op == u"-") return Value::Long(s(u(val1) - u(val2)));
    if (op == u"*") return Value::Long(s(u(val1) * u(val2)));
    if (op == u"/" || op == u"%") {
      if (val2 == 0) throw_java(u"java.lang.ArithmeticException", u"/ by zero");
      if (val1 == INT64_MIN && val2 == -1) return Value::Long(op == u"/" ? val1 : 0);
      return Value::Long(op == u"/" ? val1 / val2 : val1 % val2);
    }
    if (op == u"|") return Value::Long(val1 | val2);
    if (op == u"&") return Value::Long(val1 & val2);
    if (op == u"^") return Value::Long(val1 ^ val2);
    // Long == Long compares the objects.
    if (op == u"==") return Value::Integer(same_long(val1, val2) ? 1 : 0);
    if (op == u"!=") return Value::Integer(!same_long(val1, val2) ? 1 : 0);
    if (op == u"<") return Value::Integer(val1 < val2 ? 1 : 0);
    if (op == u">") return Value::Integer(val1 > val2 ? 1 : 0);
    if (op == u"<=") return Value::Integer(val1 <= val2 ? 1 : 0);
    if (op == u">=") return Value::Integer(val1 >= val2 ? 1 : 0);
    if (op == u"&&") return Value::Integer((val1 != 0 && val2 != 0) ? 1 : 0);
    if (op == u"||") return Value::Integer((val1 != 0 || val2 != 0) ? 1 : 0);
    return nullptr;
  }

  static Value computeUnaryValue(const Value& obj, const TokenRef& operation) {
    if (obj.kind != Value::Kind::Long) return nullptr;
    const std::int64_t val = obj.num;
    const jstring& op = operation->image;
    if (op == u"+") return obj;
    if (op == u"-") return Value::Long(static_cast<std::int64_t>(0 - static_cast<std::uint64_t>(val)));
    if (op == u"~") return Value::Long(~val);
    if (op == u"!") return Value::Integer(val != 0 ? 0 : 1);
    return nullptr;
  }

  static Value computeTernaryValue(const Value& objTest, const Value& objTrue, const Value& objFalse) {
    if (objTest.kind != Value::Kind::Long) return nullptr;
    return objTest.num != 0 ? objTrue : objFalse;
  }

  /// Object.toString of a parser object: its class and an identity hash (not Java's: messages are
  /// compared with the hash masked).
  static jstring objectText(const DeclRef& d) {
    if (!d) return u"null";
    jstring hex;
    auto v = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(d.get()) >> 4);
    do {
      hex.insert(hex.begin(), u"0123456789abcdef"[v & 15]);
      v >>= 4;
    } while (v != 0);
    return u"ghidra.app.util.cparser.C.Declaration@" + hex;
  }

  // ---- Declaration's constructors and the setters that look at types

  static DeclRef decl() { return std::make_shared<JDeclaration>(); }
  /// new Declaration(Declaration dec): its type and qualifiers.
  static DeclRef decl(const DeclRef& dec) {
    if (!dec) throw_npe();
    auto out = decl();
    out->dt = dec->dt;
    out->qualifierList = dec->qualifierList;
    return out;
  }
  /// new Declaration(Declaration dec, String name).
  static DeclRef decl(const DeclRef& dec, const jstring& n) {
    if (!dec) throw ParseException(u"Undefined data type \"" + n + u"\"");
    auto out = decl();
    out->dt = dec->dt;
    out->name = n;
    return out;
  }
  static DeclRef decl(const JType& dt) {
    auto out = decl();
    out->dt = dt;
    return out;
  }
  static DeclRef decl(const JType& dt, const jstring& n) {
    auto out = decl(dt);
    out->name = n;
    return out;
  }

  /// Declaration.setDataType: an unsigned keyword before a signed type makes it unsigned.
  void setDataType(const DeclRef& dec, JType type) {
    if (!dec) throw_npe();
    if (isAbstractInteger(dec->dt) && isAbstractInteger(type)) {
      if (!isSigned(dec->dt) && isSigned(type)) type = oppositeSignedness(type);
    }
    dec->dt = std::move(type);
  }

  void setBitFieldSize(const DeclRef& dec, int bits) {
    if (bits < 0) {
      if (!dec->dt) throw_npe();
      throw ParseException(u"Negative bitfield size not permitted: " + name(dec->dt));
    }
    dec->bitSize = bits;
  }

  // ---- Edits of types, Java's made here or the archive's

  /// DataType.setName: whether it took (an InvalidNameException or DuplicateNameException not).
  bool setName(const JType& t, const jstring& n) {
    if (!t) throw_npe();
    if (!validName(n)) return false;
    if (!isDB(t)) {
      t->name = U8(n);
      return true;
    }
    auto r = mk_.editor().set_type_name(*t->program_id, U8(n));
    mk_.forget_views();
    if (!r) {
      if (r.error().code == Errc::InvalidArgument) return false;
      throw StoreFailure{r.error()};
    }
    return true;
  }
  /// DataUtilities.isValidDataTypeName.
  static bool validName(const jstring& n) {
    if (std::ranges::all_of(n, [](char16_t c) { return c == u' ' || (c >= u'\t' && c <= u'\r') || (c >= 0x1c && c <= 0x1f); })) return false;
    return std::ranges::none_of(n, [](char16_t c) { return c <= 0x1f || (c >= 0x7f && c <= 0x9f); });
  }

  /// Composite.add(dt, name, comment).
  void compAdd(const JType& comp, const JType& dt, const std::optional<jstring>& n, const std::optional<jstring>& comment) {
    const std::optional<std::string> name8 = n ? std::optional(U8(*n)) : std::nullopt;
    const std::optional<std::string> comment8 = comment ? std::optional(U8(*comment)) : std::nullopt;
    if (!isDB(comp)) {
      must(mk_.add(*comp, fresh(dt), -1, name8, comment8));
      return;
    }
    const JType member = fresh(dt);
    auto r = mk_.editor().edit_stored_composite(*comp->program_id, [&](edit::TypeMaker& m, DataType& c) { return m.add(c, member, -1, name8, comment8); });
    mk_.forget_views();
    must(std::move(r));
  }
  /// Composite.addBitField.
  void compAddBitField(const JType& comp, const JType& base, int bits, const std::optional<jstring>& n, const std::optional<jstring>& comment) {
    const std::optional<std::string> name8 = n ? std::optional(U8(*n)) : std::nullopt;
    const std::optional<std::string> comment8 = comment ? std::optional(U8(*comment)) : std::nullopt;
    if (!isDB(comp)) {
      must(mk_.add_bitfield(*comp, fresh(base), bits, name8, comment8));
      return;
    }
    const JType member = fresh(base);
    auto r = mk_.editor().edit_stored_composite(*comp->program_id,
                                                [&](edit::TypeMaker& m, DataType& c) { return m.add_bitfield(c, member, bits, name8, comment8); });
    mk_.forget_views();
    must(std::move(r));
  }
  /// Composite.insert(ordinal, dt).
  void compInsert(const JType& comp, int ordinal, const JType& dt) {
    if (!isDB(comp)) {
      must(mk_.insert(*comp, ordinal, fresh(dt), -1, std::nullopt, std::nullopt));
      return;
    }
    const JType member = fresh(dt);
    auto r = mk_.editor().edit_stored_composite(*comp->program_id,
                                                [&](edit::TypeMaker& m, DataType& c) { return m.insert(c, ordinal, member, -1, std::nullopt, std::nullopt); });
    mk_.forget_views();
    must(std::move(r));
  }

  /// CompositeHandler.add.
  void handlerAdd(const JType& parent, const DeclRef& dec) {
    if (!dec || !dec->getDataType()) return;
    // not a bitfield, just add the data type to composite
    if (!dec->isBitField()) {
      compAdd(parent, dec->getDataType(), dec->getName(), dec->getComment());
      return;
    }
    // add bit-field component
    try {
      compAddBitField(parent, dec->getDataType(), dec->getBitFieldSize(), dec->getName(), dec->getComment());
    } catch (const JavaThrowable& e) {
      if (e.cls != u"ghidra.program.model.data.InvalidDataTypeException") throw;
      throw_iae(u"Invalid bitfield " + dec->getName() + u" : " + jdec(dec->getBitFieldSize()));
    }
  }

  /// new ArrayDataType(dt, n, len).
  JType newArray(const JType& dt, int n, int elementLength) {
    if (!dt) throw_npe();
    return must(mk_.array(fresh(dt), n, elementLength));
  }
  /// dtMgr.getPointer(dt): a pointer of the archive's size.
  JType getPointer(const JType& dt) { return must(mk_.pointer(fresh(dt), -1)); }
  /// FunctionDefinitionDataType.setReturnType.
  void setReturnType(const JType& funcDT, const JType& retDT) {
    if (isDB(funcDT)) throw_java(u"java.lang.UnsupportedOperationException", std::nullopt);
    must(mk_.set_return(*funcDT, fresh(retDT)));
  }
  /// new ParameterDefinitionImpl(name, dt, null).
  DataType::Parameter parameterDefinition(const jstring& n, const JType& dt) { return must(mk_.parameter(U8(n), fresh(dt), std::nullopt)); }
  /// FunctionDefinitionDataType.setArguments.
  void setArguments(const JType& funcDT, std::vector<DataType::Parameter> args) {
    if (isDB(funcDT)) throw_java(u"java.lang.UnsupportedOperationException", std::nullopt);
    mk_.set_arguments(*funcDT, std::move(args));
  }

  /// Constant's BigInteger: none where Java's NumberFormatException is.
  static std::int64_t bigLong(jview digits, int radix) {
    auto b = jlang::BigInteger::parse(digits, radix);
    if (!b) throw_java(u"java.lang.NumberFormatException", u"For input string: \"" + jstring(digits) + u"\"" + (radix != 10 ? u" under radix " + jdec(radix) : jstring()));
    return b->long_value();
  }

  // ---- The productions
#include "c_parser_grammar.inc"
};

}  // namespace
}  // namespace cp

Result<CParseOutcome> parse_c(edit::TypeMaker& maker, std::string_view text, std::string_view parse_file_name, const ParseMonitor* monitor) {
  maker.cut_stale_views(true);
  // A stored type's own records unless its members are looked at (most lookups are by name).
  maker.shallow_views(true);
  // CParser's tables keep the DB objects of types deleted since (replaced by others of their path).
  maker.editor().keep_deleted_types(true);
  cp::CParser parser(maker, jlang::from_utf8(parse_file_name));
  parser.set_monitor(monitor, static_cast<int>(std::ranges::count(text, '\n')) + 1);
  CParseOutcome out;
  try {
    try {
      parser.parse(text);
    } catch (const ParseException& e) {
      out.thrown = "ghidra.app.util.cparser.C.ParseException: " + java_encode_utf8(e.text());
    } catch (const TokenMgrError& e) {
      out.thrown = "ghidra.app.util.cparser.C.TokenMgrError: " + java_encode_utf8(e.message);
    } catch (const cp::JavaThrowable& t) {
      out.thrown = java_encode_utf8(t.text());
    }
  } catch (const cp::StoreFailure& f) {
    Error e = f.error;
    e.message += parser.location();
    return std::unexpected(e);
  } catch (const ParseCanceled&) {
    return fail(Errc::Canceled, "the parse was canceled");
  }
  out.succeeded = parser.didParseSucceed();
  out.messages = java_encode_utf8(parser.getParseMessages());
  return out;
}

Result<void> add_define_equates(edit::TypeMaker& maker, const std::vector<DefineEquate>& equates) {
  for (const DefineEquate& eq : equates) {
    // new EnumDataType("define_" + name, 8), its value added and its length the least it can be.
    edit::DataTypePtr e = maker.enumeration({}, "define_" + eq.name, 8);
    if (auto r = maker.add_value(*e, eq.name, eq.value); !r) return r;
    std::int64_t lo = eq.value, hi = eq.value;
    const bool negative = lo < 0;
    int len = 8;
    for (int size = 1; size < 8; size *= 2) {
      int bits = size * 8;
      const std::int64_t minPossible = negative ? -(std::int64_t{1} << (bits - 1)) : 0;
      if (negative) bits -= 1;
      if (lo >= minPossible && hi <= (std::int64_t{1} << bits) - 1) {
        len = size;
        break;
      }
    }
    e->length = len;
    e->managed = false;
    e->category = eq.header && !eq.header->empty() ? edit::TypeMaker::Path{*eq.header, "defines"} : edit::TypeMaker::Path{"defines"};
    if (auto r = maker.resolve(e, edit::ConflictHandler::Default); !r) return std::unexpected(r.error());
  }
  return {};
}

}  // namespace geryon::cparse

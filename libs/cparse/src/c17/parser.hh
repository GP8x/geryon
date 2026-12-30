#pragma once

// The standards mode's C parser: C17 with the GNU and MSVC extensions
// headers use, read from the preprocessor's tokens into the C type model (types.hh). Integer
// constant expressions are evaluated in full (sizeof, _Alignof, offsetof, casts, enum constants);
// function bodies are read for their syntax, declarations and names. An error skips its
// declaration (or statement) and the parse goes on. Objective-C's @-blocks are skipped
// with a note and `extern "C" { … }` is taken.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "preprocessor.hh"
#include "types.hh"

namespace geryon::cparse::c17 {

/// What the parse declared, in the order it met it: what Ghidra's types are made of.
struct Entity {
  enum class Kind : std::uint8_t {
    Record,    ///< a structure or union declared (`definition` once its members are given)
    Enum,      ///< an enum defined
    Typedef,   ///< `type` is the CK::Typedef
    Function,  ///< a function declared at file scope (`definition` with its body)
    Object,    ///< an object declared at file scope
  };
  Kind kind = Kind::Object;
  std::string name;
  CTypePtr type;  ///< Record: the CK::Record; Enum: the CK::Enum; Function: the CK::Function
  int file = -1;  ///< where it was declared, as the preprocessor's files() index it
  int line = 0;
  bool definition = false;
  /// Its declaration had an error: nothing is made of it, though the parse knows the name.
  bool invalid = false;
};

struct ParserOptions {
  Target target;
  /// MSVC's extensions to C: a structure member of a tagged or typedef'd structure type without a
  /// declarator is an anonymous member (clang's -fms-extensions), __int8 and the like.
  bool ms_extensions = false;
  /// Recover from an error as GCC does where it differs from clang (a bad enumerator ends its enum),
  /// so the messages are the set's compiler's.
  bool gcc_recovery = false;
  /// A parameter's or variable's function declarator named after it (else _func_N).
  bool name_function_objects = true;
  /// A typedef of an anonymous enum renames it.
  bool rename_typedef_enums = false;
};

/// A translation unit as parsed.
struct Unit {
  std::vector<Entity> entities;
  int skipped = 0;       ///< declarations an error skipped
  int objc_skipped = 0;  ///< Objective-C @-blocks skipped
  /// Every structure and union the parse made. A record's members can point back at it (a list's
  /// `struct node *next`), a cycle of shared pointers, so a unit takes them apart as it goes:
  /// nothing of its types is to be used after it.
  std::vector<std::shared_ptr<Record>> records;

  Unit() = default;
  Unit(Unit&& other) noexcept = default;
  Unit& operator=(Unit&& other) noexcept {
    if (this != &other) {
      release();
      entities = std::move(other.entities);
      skipped = other.skipped;
      objc_skipped = other.objc_skipped;
      records = std::move(other.records);
      other.records.clear();
    }
    return *this;
  }
  Unit(const Unit&) = delete;
  Unit& operator=(const Unit&) = delete;
  ~Unit() { release(); }

 private:
  void release() {
    for (const std::shared_ptr<Record>& r : records) {
      if (r != nullptr) r->members.clear();
    }
    records.clear();
  }
};

class Parser {
 public:
  Parser(Preprocessor& pp, ParserOptions options);
  ~Parser();
  Parser(const Parser&) = delete;
  Parser& operator=(const Parser&) = delete;

  /// Reads every token the preprocessor gives. Throws ParseCanceled where its monitor cancels.
  [[nodiscard]] Unit parse();
  /// Tokens (a macro's expansion) as an integer constant expression, with the file scope's names
  /// as the parse left them: none where they aren't one. Says nothing of why.
  [[nodiscard]] std::optional<std::int64_t> constant(const std::vector<Token>& tokens);

  struct Impl;

 private:
  std::unique_ptr<Impl> impl_;
};

}  // namespace geryon::cparse::c17

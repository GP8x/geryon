#pragma once

// DefineTable: the preprocessor's #defines and macro arguments, and its expansion of
// macros as text (macroSub, subParams, joinPdPd), quirks included.

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <unordered_map>
#include <vector>

#include "jlang.hh"

namespace geryon::cparse {

/// PreProcessor.PPToken: a Token's kind, image and line, with what the productions add to it.
/// Java passes these by reference and some code changes a token it was handed, so they're shared.
struct PPToken {
  int kind = 0;
  jlang::jstring image;
  int beginLine = 0;
  std::optional<jlang::jstring> path;
  bool truth = false;
  bool contradict = false;
  bool emitExecSave = false;
  int comparison = 0;
  std::vector<jlang::jstring> appendList;
  std::vector<bool> expandList;
  /// image is null: append moved it into appendList (a "+=" on it then starts "null").
  bool imageNull = false;
};
using PPRef = std::shared_ptr<PPToken>;

class DefineTable {
 public:
  [[nodiscard]] PPRef get(jlang::jview name) const;
  [[nodiscard]] const std::vector<PPRef>* getArgs(jlang::jview name) const;
  void put(const jlang::jstring& name, PPRef val);
  void putArg(const jlang::jstring& name, std::vector<PPRef> val) { args_.put(name, std::move(val)); }
  [[nodiscard]] bool containsKey(jlang::jview name) const { return defs_.contains_key(name); }
  [[nodiscard]] std::size_t size() const { return defs_.size(); }
  PPRef remove(jlang::jview name);
  [[nodiscard]] bool isArg(jlang::jview name) const { return args_.contains_key(name); }
  void removeArg(jlang::jview name) { args_.remove(name); }
  /// getDefineNames(): the defines' keys in Hashtable order.
  [[nodiscard]] std::vector<jlang::jstring> getDefineNames() const { return defs_.keys(); }
  [[nodiscard]] std::optional<jlang::jstring> getValue(jlang::jview name) const;
  [[nodiscard]] std::optional<jlang::jstring> getDefinitionPath(jlang::jview name) const;

  /// expand(image, join[, list]): macros substituted, ## joined, a leading # quoted.
  [[nodiscard]] jlang::jstring expand(jlang::jview image, bool join, const std::vector<jlang::jstring>* list = nullptr);
  /// getParams(buf, start, endChar).
  [[nodiscard]] static jlang::jstring getParams(jlang::jview buf, std::ptrdiff_t start, char16_t endChar);
  /// expandDefine(name): none for a macro with arguments.
  [[nodiscard]] std::optional<jlang::jstring> expandDefine(jlang::jview name);
  /// Called at each macro replacement, where a monitor looks in: an expansion Ghidra grinds through
  /// (a function-like macro whose body calls it again replaces until its 900000th) can be canceled.
  void set_step(std::function<void()> step) { step_ = std::move(step); }
  /// The rest of populateDefineEquates' helpers.
  [[nodiscard]] static std::optional<std::int64_t> getCValue(jlang::jview value);
  [[nodiscard]] static jlang::jstring stripCast(jlang::jview value);
  [[nodiscard]] static std::optional<jlang::jstring> getFileName(const std::optional<jlang::jstring>& path);

 private:
  [[nodiscard]] std::size_t getDefineAt(jlang::jview buf, std::size_t pos) const;  // length, 0 if none
  jlang::jstring macroSub(jlang::jview image, std::size_t pos, const std::vector<jlang::jstring>* initialList);
  bool shouldReplace(jlang::jview buf, jlang::jview defName, std::size_t pos) const;
  std::ptrdiff_t replace(jlang::jstring& buf, const jlang::jstring& currKey, std::size_t fromIndex,
                         std::vector<jlang::jstring>& sublist, bool initialList);
  jlang::jstring subParams(const jlang::jstring& replString, jlang::jview parms, const std::vector<PPRef>& argv);
  static jlang::jstring joinPdPd(jlang::jview image);

  jlang::Hashtable<PPRef> defs_;
  jlang::Hashtable<std::vector<PPRef>> args_;
  // lookupTable: a trie of the defines' names, char by char; a node is "value" where a name ends.
  std::unordered_map<std::uint64_t, std::uint32_t> edges_;  // (node << 16 | char) → child
  std::vector<bool> ends_{false};
  std::function<void()> step_;
};

}  // namespace geryon::cparse

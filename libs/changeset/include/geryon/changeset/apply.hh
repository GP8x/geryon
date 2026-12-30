#pragma once

#include <chrono>
#include <cstddef>
#include <functional>
#include <optional>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/db/writer.hh"

namespace geryon::decomp {
struct DecodedFunction;
}
namespace geryon::edit {
class Editor;
}
namespace geryon::listing {
class ListingModel;
}

namespace geryon::program {
class DataTypeManager;
}

namespace geryon::changeset {

/// A language's version ("major.minor"), processor and default space size in bits.
struct LanguageInfo {
  std::string version, processor;
  int size = 0;
};

/// What a ChangeSet is applied to.
struct Target {
  edit::Editor& editor;
  const program::Program& program;
  /// Kept up to date as items apply. The ops that work on code, and expectations, need one.
  listing::ListingModel* model = nullptr;
  /// A fresh model, for after a new image base has moved every address.
  std::function<Result<listing::ListingModel*>()> reopen_model;
  /// For the high_ ops: what the decompiler makes of the function at an entry, as it is now.
  std::function<Result<decomp::DecodedFunction>(program::Address)> decompile;
  /// For file_bytes items: the bytes an attachment name stands for.
  std::function<std::optional<std::span<const std::byte>>(std::string_view)> attachment;
  /// What items have to say as they apply (a loader's MessageLog).
  std::function<void(std::string)> log;
  /// Steps made by whoever owns the editor and the model and keeps them (an analysis's Manager,
  /// for a Python analyzer's writes): with it, each step is its, named, and the Applier
  /// neither joins steps nor brings the model up to date itself.
  std::function<Result<void>(const std::string& name, const std::function<Result<void>()>& body)> step;
};

struct ApplyOptions {
  /// One step of undo for the whole set, which is all or nothing, or one step for each item.
  enum class Steps { One, Each } steps = Steps::One;
  /// With a step each, a failed item is reported and the rest go on.
  bool keep_going = false;
  /// Undo and redo may be items, for `geryon-cli edit`.
  bool history = false;
  /// The step's name with Steps::One; the ChangeSet's label otherwise, or "Apply ChangeSet".
  std::string name;
  /// Between items with a step each: Ghidra's comment history groups what happens in the same
  /// millisecond, and an archive's sync states compare its types' change times.
  std::chrono::milliseconds spacing{0};
  /// After each item that applied.
  std::function<void(const Item&, std::size_t)> after_item;
  /// The Applier keeps what each item changed, across the steps it takes (take_changes).
  bool collect_changes = false;
  /// The host's own type managers a type_from_archive, type_copy or category_copy names as its
  /// source (an open archive, with what isn't saved, or a program); none, or a name it doesn't
  /// know, and the name is a .gdt file's path.
  std::function<const program::DataTypeManager*(const std::string& name)> type_sources;
  /// The host's open programs a function_capture names as its source (`from`), by the same names.
  std::function<listing::ListingModel*(const std::string& name)> program_sources;
  /// A language as the install's .ldefs give it, for archive_architecture: its version, and what
  /// ProgramArchitectureTranslator checks of an archive's old one and its new.
  std::function<std::optional<LanguageInfo>(const std::string& language_id)> language_info;
};

struct Failure {
  std::size_t index = 0;
  std::optional<std::int64_t> n;
  Error error;
};

struct Applied {
  std::size_t applied = 0;
  std::vector<Failure> failures;  ///< with keep_going; otherwise the first failure is the error
  bool rebased = false;           ///< an image base moved, and the model was opened again
};

/// Applies the items in order, each seeing what the ones before it did. It checks each
/// against the op table first, then what it expects. With Steps::One the first failure undoes
/// everything and is the error, naming its item.
[[nodiscard]] Result<Applied> apply(Target& target, const ChangeSet& changes, const ApplyOptions& options = {});

/// Applies items one at a time, each seeing what the ones before it did: what a loader streams.
/// What an item made comes back: a symbol's id for create_label, a block's start for the
/// block ops, the file bytes' index for file_bytes; null for the rest. With Steps::One every item
/// joins one step of undo; a failed item is the error, and what came before stays.
class Applier {
 public:
  explicit Applier(Target& target, ApplyOptions options = {});
  ~Applier();
  Applier(const Applier&) = delete;
  Applier& operator=(const Applier&) = delete;

  [[nodiscard]] Result<Value> apply(const Item& item);
  /// With collect_changes, what the last item changed: every step it took, where an item can take
  /// more than one (an analysis command's, a relocation fixup's).
  [[nodiscard]] db::Changes take_changes();
  [[nodiscard]] std::size_t applied() const;
  /// An image base moved, and the model was opened again.
  [[nodiscard]] bool rebased() const;

 private:
  struct State;
  std::unique_ptr<State> state_;
};

/// Applies a ChangeSet to a data type archive's Editor: the type ops alone, which an
/// archive takes as a program does. Anything else, and any expectation (which needs a program),
/// is refused before anything is applied. With Steps::One the set is one step of undo, all or
/// nothing; with Steps::Each a step an item, keep_going reporting a failed one and going on.
[[nodiscard]] Result<Applied> apply_to_archive(edit::Editor& editor, const ChangeSet& changes, const ApplyOptions& options = {});

/// Whether an op is about types alone, so an archive takes it.
[[nodiscard]] bool is_type_op(std::string_view op);

/// Whether what the item expects is so now. The error says what was found instead.
[[nodiscard]] Result<void> check_expectations(const Target& target, const Item& item);

}  // namespace geryon::changeset

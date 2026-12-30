#pragma once

// The evidence view's search in a program: the functions using a type (and
// the callees the pointer is passed to) decompiled behind everything else, and what each says of
// the type kept for the program while it's open, so that an editor opened again shows it at once.
// An edit has only the functions it touched searched again, or all of them when the type or a
// type built on it changed.

#include <QObject>
#include <QPointer>
#include <map>
#include <optional>
#include <memory>
#include <set>
#include <vector>

#include "geryon/edit/evidence.hh"
#include "geryon/program/address.hh"
#include "geryon/ui/program_document.hh"

namespace geryon::ui {

class ArchiveDocument;

/// A type's id in a program: an archive's type by its universal id, else none.
[[nodiscard]] std::optional<std::int64_t> archive_type_in(ArchiveDocument& archive, std::int64_t id, ProgramDocument& program);

/// What's been found of one type in one program.
struct TypeFindings {
  edit::TypeLineage lineage;
  std::map<std::int64_t, std::int64_t> stamps;  ///< each lineage type's last change, as found
  std::vector<edit::EvidenceFunction> functions;
  std::map<program::Address, edit::FunctionEvidence> searched;  ///< by entry
  /// The callees the pointer was passed to: by callee, its parameter and the type it points to.
  std::map<std::tuple<program::Address, program::Address, std::int64_t>, edit::FunctionEvidence> followed;
  std::set<program::Address> failed;  ///< functions that didn't decompile
  int cap = 0;                         ///< how many of `functions` are searched
};

/// A program's findings, by type: the document's child, made when first asked for.
class EvidenceCache : public QObject {
  Q_OBJECT

 public:
  [[nodiscard]] static EvidenceCache& of(ProgramDocument& document);
  [[nodiscard]] std::shared_ptr<TypeFindings> findings(std::int64_t type);

 Q_SIGNALS:
  /// What was found of a type is out of date (some of it, or all of it).
  void invalidated(std::int64_t type);

 private:
  explicit EvidenceCache(ProgramDocument& document);
  void edited(ProgramDocument::Touched touched);

  ProgramDocument& document_;
  std::map<std::int64_t, std::shared_ptr<TypeFindings>> by_type_;
};

/// One editor's search: decompiles what's missing from its type's findings, as it's shown.
class EvidenceSearch : public QObject {
  Q_OBJECT

 public:
  struct Options {
    int functions = 200;  ///< searched at first, and More adds as many again
    edit::EvidenceOptions evidence;
  };
  EvidenceSearch(std::shared_ptr<ProgramDocument> document, std::int64_t type, Options options, QObject* parent = nullptr);
  ~EvidenceSearch() override;

  [[nodiscard]] const std::shared_ptr<ProgramDocument>& document() const { return document_; }
  [[nodiscard]] std::int64_t type() const { return type_; }
  /// Starts, or goes on after an edit: decompiles what isn't found yet.
  void run();
  /// Stops what's under way (the view's hidden).
  void stop();
  /// More functions than the cap: the next lot.
  void more();
  /// Everything found, the searched functions' first (in the order they're listed), then the
  /// callees'.
  [[nodiscard]] std::vector<edit::TypeAccess> accesses() const;
  /// The C of the functions with accesses, by entry (for Ask AI).
  [[nodiscard]] std::map<program::Address, std::vector<std::string>> code() const;
  [[nodiscard]] int listed() const;    ///< functions using the type
  [[nodiscard]] int searching() const;  ///< of them, those searched (the cap)
  [[nodiscard]] int done() const;      ///< of those, decompiled and read
  [[nodiscard]] int followed() const;  ///< callees read
  [[nodiscard]] int pending() const { return static_cast<int>(asked_.size() + asked_follows_.size()); }
  [[nodiscard]] bool running() const { return pending() > 0; }
  /// Nothing under way, and what it found has been told.
  [[nodiscard]] bool settled() const { return !running() && !telling_; }
  /// Why there's nothing to search, if there isn't (a type the program doesn't have).
  [[nodiscard]] QString problem() const { return problem_; }

 Q_SIGNALS:
  /// Something was found, or the search moved on: at most a few times a second.
  void changed();

 private:
  void submit_missing();
  void cancel_all();
  void found(program::Address entry, std::shared_ptr<const DecompiledResult> result, std::uint64_t generation);
  void followed_found(const edit::EvidenceFollow& follow, std::shared_ptr<const DecompiledResult> result, std::uint64_t generation);
  void tell();

  std::shared_ptr<ProgramDocument> document_;
  std::int64_t type_ = 0;
  Options options_;
  std::shared_ptr<TypeFindings> findings_;
  std::map<std::uint64_t, program::Address> tickets_;  ///< under way, by ticket
  std::set<program::Address> asked_;                   ///< functions under way
  std::set<std::tuple<program::Address, program::Address, std::int64_t>> asked_follows_;
  std::uint64_t generation_ = 1;  ///< what arrives from before an edit is passed over
  bool active_ = false;
  bool telling_ = false;
  QString problem_;
};

}  // namespace geryon::ui

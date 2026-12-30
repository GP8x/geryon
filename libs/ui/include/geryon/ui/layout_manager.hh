#pragma once

#include <QObject>
#include <QString>

#include <filesystem>
#include <map>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/listing/format.hh"
#include "geryon/settings/store.hh"

class QFileSystemWatcher;

namespace geryon::ui {

/// The listing's field layouts: the built-in ones and the user's files in the layouts
/// directory, one of which listing.layout.preset names. Layouts are kept as their files' text
/// and read over each program's default formats, so one layout serves every program.
class LayoutManager : public QObject {
  Q_OBJECT

 public:
  /// `config_dir` is Geryon's configuration directory; layouts go in its layouts directory.
  LayoutManager(settings::Store& store, std::filesystem::path config_dir, QObject* parent = nullptr);
  ~LayoutManager() override;

  struct Entry {
    QString id, name;
    bool builtin = false;
  };
  /// The built-in layouts, then the user's by name.
  [[nodiscard]] std::vector<Entry> layouts() const;
  /// The layout in use (an unknown preset means the default's).
  [[nodiscard]] QString current_id() const;
  [[nodiscard]] QString current_name() const;
  /// The layout in use, over a program's default formats.
  [[nodiscard]] listing::Formats current(const listing::Formats& defaults) const;
  void choose(const QString& id);
  /// The layout in use was edited: saved to its file. Built-in layouts stay as they are, so
  /// editing one starts a new layout of the user's, which is then the one in use.
  Result<void> edited(const listing::Formats& formats);
  /// Saves a new layout of the user's and uses it; a name in use gets a number.
  Result<void> save_as(const QString& name, const listing::Formats& formats);
  /// The name save_as gives `name`: itself, or with a number after it when it's taken.
  [[nodiscard]] QString free_name(const QString& name) const;
  /// Copies a layout file in and uses it.
  Result<void> import_file(const std::filesystem::path& file);
  /// Deletes one of the user's layouts; if it was in use, the default takes over.
  Result<void> remove(const QString& id);
  [[nodiscard]] std::filesystem::path directory() const { return dir_; }
  /// Reads the directory again; changed() tells if that changes the layout in use.
  void reload();

 Q_SIGNALS:
  /// The layout in use changed: views read current() again.
  void changed();
  /// The layouts on offer changed.
  void listed();

 private:
  struct User {
    std::string name, text, source;
  };
  [[nodiscard]] Result<void> write(const std::string& id, const std::string& text);
  void use(const std::string& id);
  void watch();

  settings::Store& store_;
  std::filesystem::path config_dir_, dir_;
  settings::Store::Subscription subscription_;
  QFileSystemWatcher* watcher_ = nullptr;
  std::map<std::string, User, std::less<>> user_;
  std::string in_use_;  ///< the preset and its text, for noticing a change
  std::string on_offer_;
};

}  // namespace geryon::ui

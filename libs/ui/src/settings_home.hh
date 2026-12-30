#pragma once

#include <QFont>
#include <QString>

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "geryon/settings/history.hh"
#include "settings_families.hh"

class QBoxLayout;
class QResizeEvent;
class QVBoxLayout;

namespace geryon::ui {
class KeymapManager;
class Theme;
}  // namespace geryon::ui

namespace geryon::ui::settings_window {

/// Home's two columns, side by side where both fit at their narrowest and one above the other
/// where they don't.
class HomeColumns final : public QWidget {
  Q_OBJECT

 public:
  explicit HomeColumns(QWidget* parent);
  [[nodiscard]] QVBoxLayout* left() const { return left_; }
  [[nodiscard]] QVBoxLayout* right() const { return right_; }
  /// Once both are filled: one with nothing in it leaves its room to the other.
  void settle();
  [[nodiscard]] bool side_by_side() const;

 protected:
  void resizeEvent(QResizeEvent* event) override;

 private:
  void arrange();
  bool one_ = false;  ///< only one of them has anything
  QBoxLayout* box_ = nullptr;
  QVBoxLayout* left_ = nullptr;
  QVBoxLayout* right_ = nullptr;
};

/// Home's themes: System, then each theme, drawn small in its own colors; one click chooses it.
class ThemeStrip final : public FamilyView {
  Q_OBJECT

 public:
  ThemeStrip(RowHost& host, QWidget* parent);

  void refresh(const std::vector<std::string>& keys) override;
  [[nodiscard]] const std::vector<std::string>& keys() const override { return keys_; }
  QWidget* show_key(std::string_view key) override;

  /// The thumbnails' themes, "system" first.
  [[nodiscard]] QStringList themes() const;
  void choose(const QString& id);

 private:
  std::vector<std::string> keys_;
  std::vector<QAbstractButton*> thumbs_;
};

/// Home's keys: each preset as a card with its keys for a few everyday commands, the one in use
/// chosen; your own bindings counted under them.
class PresetCards final : public FamilyView {
  Q_OBJECT

 public:
  PresetCards(RowHost& host, const KeymapManager& keymaps, QWidget* parent);

  void refresh(const std::vector<std::string>& keys) override;
  [[nodiscard]] const std::vector<std::string>& keys() const override { return keys_; }
  QWidget* show_key(std::string_view key) override;

  void choose(const QString& id);
  /// The foot (your own bindings, Edit Keymap…) shown or not.
  void set_foot_shown(bool shown);
  /// "Your own bindings: 3 changed on top of Ghidra".
  [[nodiscard]] QString yours() const;

 Q_SIGNALS:
  void edit_keymap();

 private:
  const KeymapManager& keymaps_;
  std::vector<std::string> keys_;
  std::vector<QAbstractButton*> cards_;
  QLabel* yours_ = nullptr;
  QWidget* foot_ = nullptr;
};

/// Home's recently changed: the history's last few, old → new and when, each going to its
/// setting.
class RecentList final : public FamilyView {
  Q_OBJECT

 public:
  /// `words` says a value as the window does, none being "not set".
  RecentList(RowHost& host, const settings::History* history, std::function<QString(const settings::Spec&, const std::optional<settings::Value>&)> words,
             int shown, const QFont& code, QWidget* parent);

  void refresh(const std::vector<std::string>& keys) override;
  [[nodiscard]] const std::vector<std::string>& keys() const override { return keys_; }
  QWidget* show_key(std::string_view key) override;

  /// The lines as they read now.
  [[nodiscard]] QStringList lines() const;

 Q_SIGNALS:
  void open(const QString& key);

 private:
  const settings::History* history_;
  std::function<QString(const settings::Spec&, const std::optional<settings::Value>&)> words_;
  int shown_;
  QFont code_;
  std::vector<std::string> keys_;
  QVBoxLayout* v_ = nullptr;
  std::vector<std::pair<std::string, std::int64_t>> was_;  ///< what it shows: rebuilt when that changes
};

}  // namespace geryon::ui::settings_window

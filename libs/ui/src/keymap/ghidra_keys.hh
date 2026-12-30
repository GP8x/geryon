#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>

#include <vector>

#include "geryon/base/error.hh"

namespace geryon::ui {

/// A key as Java's KeyStroke spells it ("shift ctrl pressed G", or Ghidra's sources' "ctrl G"),
/// in Qt's portable text ("Ctrl+Shift+G"); empty when it isn't a key Geryon can bind.
[[nodiscard]] QString java_key(QStringView text);

/// One of a Ghidra key bindings file's actions whose keys aren't Ghidra's own.
struct GhidraKeyChange {
  QString action;   ///< as the file names it, "Name (Owner)"
  QString command;  ///< the Geryon command its key goes to; empty when there's none
  QStringList was;  ///< Ghidra's default keys (portable text)
  QStringList keys; ///< the file's (portable text); none when it took them away
};

/// A Ghidra key bindings file (.kbxml, Ghidra's Key Bindings export), read against the
/// CodeBrowser's actions and their default keys.
struct GhidraKeys {
  std::vector<GhidraKeyChange> changes;  ///< the Ghidra user's own, in the file's order
  QStringList unknown;  ///< actions with keys that aren't the CodeBrowser's, or keys that can't be bound
  int same = 0;         ///< actions with Ghidra's own keys
};
[[nodiscard]] Result<GhidraKeys> read_ghidra_keys(const QByteArray& xml);

}  // namespace geryon::ui

#pragma once

// Add Bitfield and Edit Bitfield in a structure that isn't packed (Ghidra's BitFieldEditorDialog):
// the base type, its bits, the byte offset and storage size and the bit offset in it, a name and
// a comment, over a strip of the storage's bits showing what else is there.

#include <QDialog>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "geryon/ui/form_dialog.hh"
#include "geryon/changeset/type_session.hh"

class QLineEdit;
class QLabel;
class QSpinBox;

namespace geryon::ui {

class BitStrip;

class BitFieldDialog : public FormDialog {
  Q_OBJECT

 public:
  struct Placement {
    std::string base;
    int bits = 1, byte_offset = 0, byte_width = 4, bit_offset = 0;
    std::optional<std::string> name, comment;
  };
  /// `rows` the structure's; `editing` the bit-field row being edited, or none to add one at
  /// `start`. `measure` gives a base type's length (0 if it isn't one).
  BitFieldDialog(std::vector<changeset::EditorRow> rows, std::optional<int> editing, int start, std::function<int(const QString&)> measure,
                 const QStringList& types, QWidget* parent = nullptr);

  [[nodiscard]] Placement placement() const;

 private:
  void changed();

  std::vector<changeset::EditorRow> rows_;
  std::optional<int> editing_;
  std::function<int(const QString&)> measure_;
  QLineEdit* base_ = nullptr;
  QSpinBox* bits_ = nullptr;
  QSpinBox* offset_ = nullptr;
  QSpinBox* width_ = nullptr;
  QSpinBox* bit_offset_ = nullptr;
  QLineEdit* name_ = nullptr;
  QLineEdit* comment_ = nullptr;
  BitStrip* strip_ = nullptr;
};

}  // namespace geryon::ui

#include "geryon/ui/project_session.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/db/layout.hh"
#include "geryon/importer/set_language.hh"
#include "geryon/ui/drop_down.hh"
#include "geryon/ui/fallback_jobs.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/base/log.hh"
#include "geryon/ui/ghidra_script_dialog.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/script_host.hh"

#include "geryon/ai/ai_settings.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/native_import_dialog.hh"
#include "geryon/ui/set_language_dialog.hh"
#include "geryon/ui/workspace.hh"

#include <QAction>
#include <QCheckBox>
#include <QApplication>
#include <QCursor>
#include <QKeyEvent>
#include <QLabel>
#include <algorithm>
#include <cstdio>
#include <QDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeySequence>
#include <QLineEdit>
#include <QRegularExpression>
#include <QScrollBar>
#include <QPushButton>
#include <QPlainTextEdit>
#include <QStatusBar>
#include <QStringList>
#include <QTabBar>
#include <QTimer>
#include <QLocale>
#include <QDateTime>
#include <QDesktopServices>
#include <QUrl>

#include <array>
#include <memory>
#include <vector>

#include "geryon/analysis/commands.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/edit/auto_structure.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/code_units.hh"
#include "geryon/program/references.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/files.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/data_image.hh"
#include "geryon/ui/decompiler_tab.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/edit_box.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/editor_area.hh"
#include "export_dialog.hh"
#include "refusal.hh"
#include "offset_table_dialog.hh"
#include "charset_picker.hh"
#include "type_editor/settings_dialog.hh"
#include "geryon/ui/function_dialog.hh"
#include "geryon/ui/listing_view.hh"
#include <set>
#include <QGuiApplication>
#include <QClipboard>
#include <QMimeData>
#include "geryon/project/project.hh"
#include <QFile>
#include <QFileInfo>
#include <QFileDialog>
#include <QPointer>
#include "hex/hex_view.hh"
#include "geryon/asm/assembler.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/registers.hh"
#include <QListWidget>
#include <QTimer>
#include "geryon/ui/hex_tab.hh"
#include "geryon/copy/formats.hh"
#include "geryon/copy/markup.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/type_editor_tab.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

constexpr const char* kNote = "Note";

QString shown_address(program::Address a) { return QString::fromStdString(program::ghidra_address_string(a)); }
QString shown_number(std::int64_t n) { return QStringLiteral("0x%1").arg(n, 0, 16); }

QString bytes_text(std::int64_t n) { return count_text(n, "byte(s)"); }

/// The instruction at `at` as the listing has it, its overrides with it; none where there isn't one.
std::shared_ptr<const program::Instruction> instruction_at(listing::ListingModel& model, program::Address at) {
  program::InstructionReader& reader = model.instruction_reader();
  const auto* stored = reader.find(at);
  if (stored == nullptr) return nullptr;
  auto read = reader.view(*stored);
  return read ? *read : nullptr;
}

/// The longest an instruction of `full` bytes can be made short of all of them: a whole number of the
/// language's units, 7 bytes at the most (InstructionDB.setLengthOverride). 0 where it can't be shorter.
int longest_shorter(listing::ListingModel& model, int full) {
  const int step = std::max(1, model.instruction_reader().alignment());
  return std::min(full - 1, 7) / step * step;
}

/// Where a question's "Don't ask" tick is turned back on: editing.confirm_deletes, as the
/// settings editor shows it.
QString confirm_deletes_setting() {
  const std::string_view key = keys::editing_confirm_deletes.name;
  return QString::fromUtf8(key.data(), static_cast<qsizetype>(key.size()));
}

/// The tick of a clearing or deleting question: editing.confirm_deletes off, saved at user scope.
void stop_confirming_deletes(settings::Store& store) {
  if (store.set(keys::editing_confirm_deletes.name, false, settings::Scope::User)) {
    (void)settings::save_scope(store, settings::Scope::User, settings::standard_dirs().user);
  }
}

}  // namespace

QString link_annotation(const QString& what) {
  const QString text = what.trimmed();
  // Annotation.maybeQuote: whitespace or one of {}"\ in it, quoted with those escaped.
  const auto quoted = [](const QString& part) {
    static const QString escapable = QStringLiteral("{}\"\\");
    bool needs = false;
    for (const QChar ch : part) needs = needs || ch.isSpace() || escapable.contains(ch);
    if (!needs) return part;
    QString out = QStringLiteral("\"");
    for (const QChar ch : part) {
      if (escapable.contains(ch)) out += QLatin1Char('\\');
      out += ch;
    }
    return out + QLatin1Char('"');
  };
  static const QRegularExpression address(QStringLiteral("^([A-Za-z_][\\w.]*::?)?(0[xX])?[0-9a-fA-F]+$"));
  if (text.startsWith(QLatin1String("http://")) || text.startsWith(QLatin1String("https://"))) return QStringLiteral("{@url %1}").arg(quoted(text));
  // A name of hex letters alone ("add") is a symbol's; an address has a space, 0x or a digit.
  if (const QRegularExpressionMatch m = address.match(text); m.hasMatch() && (!m.captured(1).isEmpty() || !m.captured(2).isEmpty() || text.contains(QRegularExpression(QStringLiteral("[0-9]"))))) {
    return QStringLiteral("{@address %1}").arg(quoted(text));
  }
  return QStringLiteral("{@symbol %1}").arg(quoted(text));
}

EditCommands::EditCommands(MainWindow& window, CommandRegistry& commands, settings::Store& store)
    : QObject(&window), window_(window), store_(store) {
  const QString edit = tr("Edit");
  undo_ = commands.add(QStringLiteral("edit.undo"), tr("Undo"), edit, [this] { undo(); }, "undo-2");
  redo_ = commands.add(QStringLiteral("edit.redo"), tr("Redo"), edit, [this] { redo(); }, "redo-2");
  save_ = commands.add(QStringLiteral("project.save"), tr("Save Program"), tr("Project"), [this] { save(); }, "save");
  // Plain keys such as L and Delete belong to the programs, not to what's in the panels.
  QWidget* programs = &window.editor();
  edits_ = {
      commands.add(QStringLiteral("edit.label"), tr("Label…"), edit, [this] { edit_label(); }, "tag", programs),
      commands.add(QStringLiteral("edit.add_label"), tr("Add Label…"), edit, [this] { add_label(); }, "tag", programs),
      commands.add(QStringLiteral("edit.apply_enum"), tr("Apply Enum…"), edit, [this] { apply_enum(); }, {}, programs),
      commands.add(QStringLiteral("edit.disassemble_static"), tr("Disassemble (Static)"), edit, [this] { disassemble_static(); }, {}, programs),
      commands.add(QStringLiteral("edit.recreate_function"), tr("Re-create Function"), edit, [this] { recreate_function(); }, {}, programs),
      commands.add(QStringLiteral("edit.create_functions"), tr("Create Multiple Functions"), edit, [this] { create_functions(); }, {}, programs),
      commands.add(QStringLiteral("edit.auto_fallthroughs"), tr("Auto Set Fallthroughs"), edit, [this] { auto_fallthroughs(); }, {}, programs),
      commands.add(QStringLiteral("edit.clear_flow"), tr("Clear Flow and Repair…"), edit, [this] { clear_flow(); }, "eraser", programs),
      commands.add(QStringLiteral("edit.stack_depth"), tr("Set Stack Depth Change…"), edit, [this] { stack_depth(false); }, {}, programs),
      commands.add(QStringLiteral("edit.remove_stack_depth"), tr("Remove Stack Depth Change"), edit, [this] { stack_depth(true); }, {}, programs),
      commands.add(QStringLiteral("edit.default_reference"), tr("Create Default Reference"), edit, [this] { default_reference(); }, "link", programs),
      commands.add(QStringLiteral("edit.operand_label"), tr("Set Operand Label…"), edit, [this] { set_operand_label(); }, {}, programs),
      commands.add(QStringLiteral("edit.label_history"), tr("Label History…"), edit, [this] { label_history(false); }, "clock", programs),
      commands.add(QStringLiteral("edit.label_history_all"), tr("All Label History…"), edit, [this] { label_history(true); }, "clock", programs),
      commands.add(QStringLiteral("edit.remove_label"), tr("Remove Label"), edit, [this] { remove_label(); }, {}, programs),
      commands.add(QStringLiteral("edit.set_primary"), tr("Make Label Primary"), edit, [this] { set_primary(); }, {}, programs),
      commands.add(QStringLiteral("edit.toggle_guess"), tr("Mark or Confirm Guess"), edit, [this] { toggle_guess(); }, {}, programs),
      commands.add(QStringLiteral("edit.comment"), tr("Comment…"), edit, [this] { edit_comment(); }, "message-square", programs),
      delete_comment_ = commands.add(QStringLiteral("edit.delete_comment"), tr("Delete Comment"), edit, [this] { delete_comment(); }, "message-square-x", programs),
      commands.add(QStringLiteral("edit.bookmark"), tr("Bookmark…"), edit, [this] { edit_bookmark(); }, "bookmark-plus", programs),
      commands.add(QStringLiteral("edit.remove_bookmark"), tr("Remove Bookmark"), edit, [this] { remove_bookmark(); }, {}, programs),
      commands.add(QStringLiteral("edit.signature"), tr("Function Signature…"), edit, [this] { edit_signature(); }, "square-function", programs),
      commands.add(QStringLiteral("edit.function"), tr("Edit Function…"), edit, [this] { open_function_dialog(); }, {}, programs),
      commands.add(QStringLiteral("edit.stack_frame"), tr("Edit Stack Frame…"), edit, [this] { open_stack_frame(); }, {}, programs),
      commands.add(QStringLiteral("edit.create_function"), tr("Create Function"), edit, [this] { create_function(); }, {}, programs),
      commands.add(QStringLiteral("edit.delete_function"), tr("Delete Function"), edit, [this] { delete_function(); }, {}, programs),
      commands.add(QStringLiteral("edit.retype"), tr("Set Type…"), edit, [this] { retype(); }, {}, programs),
      auto_structure_ = commands.add(QStringLiteral("edit.auto_structure"), tr("Auto Create Structure"), edit, [this] { auto_create_structure(); }, "braces", programs),
      commands.add(QStringLiteral("edit.make_field"), tr("Make Field"), edit, [this] { make_field(); }, "plus", programs),
      commands.add(QStringLiteral("edit.force_union_field"), tr("Force Union Field…"), edit, [this] { force_union_field(); }, {}, programs),
      commands.add(QStringLiteral("edit.relative_pointer"), tr("Adjust Pointer Offset…"), edit, [this] { relative_pointer(); }, {}, programs),
      commands.add(QStringLiteral("edit.variable_structure"), tr("Edit Structure"), edit, [this] { edit_variable_structure(); }, {}, programs),
      commands.add(QStringLiteral("edit.disassemble"), tr("Disassemble"), edit, [this] { disassemble(); }, {}, programs),
      commands.add(QStringLiteral("edit.clear"), tr("Clear Code Bytes"), edit, [this] { clear_code(); }, {}, programs),
      commands.add(QStringLiteral("edit.clear_options"), tr("Clear with Options…"), edit, [this] { clear_with_options(); }, {}, programs),
      commands.add(QStringLiteral("edit.set_color"), tr("Set Background Color…"), edit, [this] { set_color(); }, {}, programs),
      commands.add(QStringLiteral("edit.clear_color"), tr("Clear Background Color"), edit, [this] { clear_color(); }, {}, programs),
      commands.add(QStringLiteral("edit.flow_override"), tr("Modify Instruction Flow…"), edit, [this] { set_flow_override(); }, {}, programs),
      commands.add(QStringLiteral("edit.fall_through"), tr("Set Fallthrough…"), edit, [this] { set_fall_through(); }, {}, programs),
      commands.add(QStringLiteral("edit.length_override"), tr("Modify Instruction Length…"), edit, [this] { set_length_override(); }, {}, programs),
      commands.add(QStringLiteral("edit.cycle_integer"), tr("Cycle byte, word, dword, qword"), edit, [this] { cycle_integer(); }, {}, programs),
      // Ghidra's Cycle: float,double,longdouble, Recently Used (Y) and Create Structure.
      commands.add(QStringLiteral("edit.cycle_float"), tr("Cycle float, double, long double"), edit, [this] { cycle_float(); }, {}, programs),
      retype_last_ = commands.add(QStringLiteral("edit.retype_last"), tr("Retype with the Last Type"), edit, [this] { retype_last(); }, {}, programs),
      commands.add(QStringLiteral("edit.create_structure"), tr("Create Structure…"), edit, [this] {
        if (!create_structure()) refuse(tr("Select the data to make a structure of"));
      }, "braces", programs),
      commands.add(QStringLiteral("edit.array"), tr("Create Array…"), edit, [this] { make_array(); }, {}, programs),
      commands.add(QStringLiteral("edit.string"), tr("Create String"), edit, [this] { make_string("string"); }, {}, programs),
      commands.add(QStringLiteral("edit.unicode"), tr("Create Unicode String"), edit, [this] { make_string("unicode"); }, {}, programs),
      commands.add(QStringLiteral("edit.patch_instruction"), tr("Patch Instruction…"), edit, [this] { patch_instruction(); }, {}, programs),
      commands.add(QStringLiteral("edit.edit_value"), tr("Edit Value…"), edit, [this] { edit_value(); }, {}, programs),
      // Translate Strings.
      commands.add(QStringLiteral("edit.translate"), tr("Translate…"), edit, [this] { translate(); }, {}, programs),
      commands.add(QStringLiteral("edit.translate_ai"), tr("Translate with the AI"), edit, [this] { translate_with_ai(); }, "sparkles", programs),
      commands.add(QStringLiteral("edit.clear_translation"), tr("Clear Translation"), edit, [this] { translation(Translation::Clear); }, {}, programs),
      commands.add(QStringLiteral("edit.toggle_translation"), tr("Show Translated or Original Value"), edit, [this] { translation(Translation::Toggle); }, {}, programs),
      commands.add(QStringLiteral("edit.patch_bytes"), tr("Patch Bytes…"), edit, [this] { patch_bytes(); }, {}, programs),
      commands.add(QStringLiteral("edit.paste"), tr("Paste"), edit, [this] { paste(); }, {}, programs),
      commands.add(QStringLiteral("select.bytes"), tr("Select Bytes…"), tr("Select"), [this] { select_bytes(); }, {}, programs),
      commands.add(QStringLiteral("memory.save_bytes"), tr("Save Bytes As…"), edit, [this] { save_bytes(false); }, {}, programs),
      commands.add(QStringLiteral("memory.save_original_bytes"), tr("Save Original Bytes As…"), edit, [this] { save_bytes(true); }, {}, programs),
      commands.add(QStringLiteral("data.save_image"), tr("Save Image As…"), edit, [this] { save_image_as(); }, {}, programs),
      commands.add(QStringLiteral("project.extract_import"), tr("Extract and Import…"), edit, [this] { extract_and_import(); }, "package-open", programs),
      commands.add(QStringLiteral("project.export"), tr("Export Program…"), tr("Project"), [this] { export_program(); }, "file-output", programs),
      commands.add(QStringLiteral("edit.add_reference"), tr("Add Reference…"), edit, [this] { add_reference(); }, {}, programs),
      commands.add(QStringLiteral("edit.offset_table"), tr("Create Offset Table…"), edit, [this] { offset_table(); }, {}, programs),
      commands.add(QStringLiteral("edit.edit_reference"), tr("Edit Reference…"), edit, [this] { edit_reference(); }, {}, programs),
      commands.add(QStringLiteral("edit.remove_reference"), tr("Remove References"), edit, [this] { remove_reference(); }, {}, programs),
      commands.add(QStringLiteral("edit.register_value"), tr("Set Register Value…"), edit, [this] { set_register_value(); }, {}, programs),
      commands.add(QStringLiteral("edit.toggle_thumb"), tr("Set ARM/Thumb for This Function"), edit, [this] { set_thumb_for_function(); }, {}, programs),
      commands.add(QStringLiteral("memory.add_block"), tr("Add Memory Block…"), edit, [this] { add_block(); }, {}, programs),
      commands.add(QStringLiteral("memory.block"), tr("Rename Memory Block…"), edit, [this] { rename_block(); }, {}, programs),
      commands.add(QStringLiteral("memory.permissions"), tr("Memory Block Permissions…"), edit, [this] { block_permissions(); }, {}, programs),
      commands.add(QStringLiteral("memory.move"), tr("Move Memory Block…"), edit, [this] { move_block(); }, {}, programs),
      commands.add(QStringLiteral("memory.image_base"), tr("Set Image Base…"), edit, [this] { set_image_base(); }, {}, programs),
      commands.add(QStringLiteral("program.set_language"), tr("Set Language…"), tr("Program"), [this] { set_language(); }, {}, programs),
      commands.add(QStringLiteral("program.revert_saved"), tr("Revert to Saved Version…"), tr("Program"), [this] { revert_saved(); }, "file-clock", programs),
      commands.add(QStringLiteral("program.revert_ghidra_script"), tr("Revert Ghidra Script Run"), tr("Program"), [this] { revert_ghidra_script(); }, "rotate-ccw", programs),
      commands.add(QStringLiteral("program.ghidra_script_changes"), tr("Show What the Ghidra Script Changed"), tr("Program"), [this] { ghidra_script_changes(); }, "diff", programs),
      commands.add(QStringLiteral("memory.split"), tr("Split Memory Block Here"), edit, [this] { split_block(); }, {}, programs),
      commands.add(QStringLiteral("memory.join"), tr("Join Memory Block with Next"), edit, [this] { join_block(); }, {}, programs),
      commands.add(QStringLiteral("memory.expand_up"), tr("Expand Memory Block Up…"), edit, [this] { expand_block(true); }, "arrow-up-to-line", programs),
      commands.add(QStringLiteral("memory.expand_down"), tr("Expand Memory Block Down…"), edit, [this] { expand_block(false); }, "arrow-down-to-line", programs),
      commands.add(QStringLiteral("memory.rename_overlay"), tr("Rename Overlay Space…"), edit, [this] { rename_overlay(); }, {}, programs),
      commands.add(QStringLiteral("memory.remove"), tr("Delete Memory Block…"), edit, [this] { remove_block(); }, {}, programs),
      commands.add(QStringLiteral("edit.equate"), tr("Set Equate…"), edit, [this] { edit_equate(); }, {}, programs),
      commands.add(QStringLiteral("edit.remove_equate"), tr("Remove Equate"), edit, [this] { remove_equate(); }, {}, programs),
      commands.add(QStringLiteral("edit.data_settings"), tr("Data Settings…"), edit, [this] { data_settings(); }, "sliders-horizontal", programs),
      commands.add(QStringLiteral("edit.data_default_settings"), tr("Default Data Settings…"), edit, [this] { data_default_settings(); }, {}, programs),
      commands.add(QStringLiteral("edit.choose_charset"), tr("Choose Charset…"), edit, [this] { choose_charset(); }, "languages", programs),
      commands.add(QStringLiteral("edit.convert_hex"), tr("Convert: Unsigned Hex"), edit, [this] { convert(Convert::Hex); }, {}, programs),
      commands.add(QStringLiteral("edit.convert_signed_hex"), tr("Convert: Signed Hex"), edit, [this] { convert(Convert::SignedHex); }, {}, programs),
      commands.add(QStringLiteral("edit.convert_decimal"), tr("Convert: Unsigned Decimal"), edit, [this] { convert(Convert::Decimal); }, {}, programs),
      commands.add(QStringLiteral("edit.convert_signed_decimal"), tr("Convert: Signed Decimal"), edit, [this] { convert(Convert::SignedDecimal); }, {}, programs),
      commands.add(QStringLiteral("edit.convert_octal"), tr("Convert: Unsigned Octal"), edit, [this] { convert(Convert::Octal); }, {}, programs),
      commands.add(QStringLiteral("edit.convert_binary"), tr("Convert: Unsigned Binary"), edit, [this] { convert(Convert::Binary); }, {}, programs),
      commands.add(QStringLiteral("edit.convert_char"), tr("Convert: Char"), edit, [this] { convert(Convert::Char); }, {}, programs),
      commands.add(QStringLiteral("edit.convert_float"), tr("Convert: Float"), edit, [this] { convert(Convert::Float); }, {}, programs),
      commands.add(QStringLiteral("edit.convert_double"), tr("Convert: Double"), edit, [this] { convert(Convert::Double); }, {}, programs),
      commands.add(QStringLiteral("edit.set_thunk"), tr("Set Thunked Function…"), edit, [this] { set_thunk(); }, {}, programs),
      commands.add(QStringLiteral("edit.revert_thunk"), tr("Revert Thunk Function"), edit, [this] { revert_thunk(); }, {}, programs),
      commands.add(QStringLiteral("edit.override_signature"), tr("Override Signature…"), edit, [this] { override_signature(); }, {}, programs),
      commands.add(QStringLiteral("edit.remove_override"), tr("Remove Signature Override"), edit, [this] { remove_override(); }, {}, programs),
      commands.add(QStringLiteral("edit.isolate"), tr("Split Out as New Variable…"), edit, [this] { isolate_variable(); }, {}, programs),
      commands.add(QStringLiteral("edit.commit_params"), tr("Commit Params/Return"), edit, [this] { commit_parameters(); }, {}, programs),
      commands.add(QStringLiteral("edit.commit_locals"), tr("Commit Locals"), edit, [this] { commit_locals(); }, {}, programs),
  };
  // Every instruction of some languages has one length. Run from the C, the command says why itself.
  const auto from_c = [this] { return qobject_cast<DecompilerTab*>(window_.editor().current_page()) != nullptr; };
  const auto instruction = [this]() -> std::shared_ptr<const program::Instruction> {
    const ListingView* view = window_.current_view();
    const std::shared_ptr<ProgramDocument> doc = document();
    if (view == nullptr || doc == nullptr || !doc->loaded() || !doc->listing().is_instruction(view->cursor_address())) return nullptr;
    return instruction_at(doc->listing(), view->cursor_address());
  };
  commands.set_needs({"edit.length_override"}, tr("put the cursor on an instruction"), [from_c, instruction] { return from_c() || instruction() != nullptr; });
  commands.set_needs({"edit.length_override"}, tr("this one can't be shorter"),
                     [this, from_c, instruction] { return from_c() || longest_shorter(document()->listing(), instruction()->proto_length) > 0; });
  // Del deletes a comment by way of Remove Label, as Ghidra's one key does both: the menus show
  // that key on Delete Comment.
  const auto borrow_keys = [this, registry = &commands] {
    if (const QAction* remove = registry->action(QStringLiteral("edit.remove_label"))) delete_comment_->setProperty("shown_keys", remove->shortcut());
  };
  borrow_keys();
  connect(&commands, &CommandRegistry::keys_changed, this, borrow_keys);
  // Copy As: a command a format, each bindable, and the last again. Copying changes nothing,
  // so they aren't edits.
  const QString copy_category = tr("Copy As");
  for (const copy::Format& f : copy::formats()) {
    const std::string id(f.id);
    commands.add(QStringLiteral("copy.as.") + QString::fromStdString(id), QString::fromUtf8(f.name.data(), static_cast<qsizetype>(f.name.size())), copy_category,
                 [this, id] { copy_as(id); }, {}, programs);
  }
  commands.add(QStringLiteral("copy.again"), tr("Copy Again"), copy_category, [this] { copy_as(last_copy_); }, "files", programs);
  // There's nothing to edit until a program opens.
  undo_->setEnabled(false);
  redo_->setEnabled(false);
  save_->setEnabled(false);
  for (QAction* action : edits_) action->setEnabled(false);
}

std::shared_ptr<ProgramDocument> EditCommands::document() const {
  if (const auto* decompiler = qobject_cast<DecompilerTab*>(window_.editor().current_page())) return decompiler->document();
  if (const auto* hex = qobject_cast<HexTab*>(window_.editor().current_page()); hex != nullptr && hex->view()->document() != nullptr) return hex->view()->document();
  const ProgramTab* tab = window_.editor().current_tab();
  return tab != nullptr ? tab->document() : nullptr;
}

void EditCommands::update() {
  const std::shared_ptr<ProgramDocument> doc = document();
  const bool ready = doc != nullptr && doc->loaded();
  const bool undo = ready && doc->can_undo();
  const bool redo = ready && doc->can_redo();
  undo_->setEnabled(undo);
  redo_->setEnabled(redo);
  undo_->setText(undo ? tr("Undo %1").arg(doc->undo_name()) : tr("Undo"));
  redo_->setText(redo ? tr("Redo %1").arg(doc->redo_name()) : tr("Redo"));
  save_->setEnabled(ready && doc->unsaved());
  // With a program open, off means there is nothing for them.
  undo_->setProperty(CommandRegistry::kWhyOff, ready ? tr("nothing to undo") : QString());
  redo_->setProperty(CommandRegistry::kWhyOff, ready ? tr("nothing to redo") : QString());
  save_->setProperty(CommandRegistry::kWhyOff, ready ? tr("nothing to save") : QString());
  for (QAction* action : edits_) action->setEnabled(ready);
}

void EditCommands::say(const QString& message) const { window_.say(message); }

void EditCommands::refuse(const QString& why) const { window_.refuse(why); }

void EditCommands::refuse(const QString& act, const Error& error) const { window_.refuse(act, error); }

void EditCommands::refuse_change(const ProgramDocument& document) const {
  const QString why = document.read_only_reason();
  refuse(refusal_text(tr("change %1").arg(document.name()), why.isEmpty() ? window_.session().read_only_reason() : why));
}

void EditCommands::failed(const QString& what, const Error& error) const { window_.failed(what, error); }

namespace {

/// The innermost structure member whose bytes hold `a`, in the defined data there: its structure
/// and its offset (the path Ghidra's operand names a field by); none outside one.
std::optional<std::pair<std::int64_t, int>> member_at(const listing::ListingModel& model, program::Address a) {
  const program::DefinedData* d = model.defined_data_containing(a);
  if (d == nullptr || a.space != d->address.space) return std::nullopt;
  const program::DataTypeManager& types = model.types();
  std::int64_t type = d->type;
  std::int64_t offset = static_cast<std::int64_t>(a.offset - d->address.offset);
  std::optional<std::pair<std::int64_t, int>> found;
  for (int depth = 0; depth < 32; ++depth) {
    const program::DataTypeRecord* r = types.find(type);
    while (r != nullptr && r->kind == program::TypeKind::Typedef) r = types.find(r->target);
    if (r == nullptr) break;
    if (r->kind == program::TypeKind::Array) {
      const int element = types.length(r->target);
      if (element <= 0) break;
      offset %= element;
      type = r->target;
      continue;
    }
    // A union's member isn't one place: the path stops there.
    if (r->kind != program::TypeKind::Composite || r->is_union) break;
    const program::TypeComponent* holding = nullptr;
    for (const program::TypeComponent& c : r->components) {
      if (offset >= c.offset && offset < c.offset + std::max(c.length, 1)) holding = &c;
    }
    if (holding == nullptr) break;
    found = std::pair{r->id, holding->offset};
    type = holding->type;
    offset -= holding->offset;
  }
  return found;
}

/// A field's component in its structure (by offset: getComponentAt) or union (by ordinal).
const program::TypeComponent* field_component(const program::DataTypeRecord& holder, int offset) {
  for (const program::TypeComponent& c : holder.components) {
    if (holder.is_union ? c.ordinal == offset : c.offset == offset) return &c;
  }
  return nullptr;
}

/// A component's field name as shown: its own, or getDefaultFieldName.
std::string field_name_of(const program::DataTypeRecord& holder, const program::TypeComponent& c) {
  if (c.name) return *c.name;
  char buf[48];
  if (holder.is_union) {
    std::snprintf(buf, sizeof buf, "field%d", c.ordinal);
  } else {
    std::snprintf(buf, sizeof buf, "field%d_0x%x", c.ordinal, static_cast<unsigned>(c.offset));
  }
  return buf;
}

/// A type as written's alignment (getAlignment): the program's type of that name where it has one,
/// else what the data organization gives a pointer, an array's element or a type of its length.
int alignment_of(const program::DataTypeManager& types, edit::Editor& e, const edit::TypeSpec& t) {
  switch (t.kind) {
    case edit::TypeSpec::Kind::Stored: return t.id == 0 ? 1 : types.alignment(t.id);
    case edit::TypeSpec::Kind::Pointer: return std::max(1, types.organization().default_pointer_alignment);
    case edit::TypeSpec::Kind::Array: return t.target ? alignment_of(types, e, *t.target) : 1;
    default: break;
  }
  if (const program::DataTypeRecord* found = types.listed_named(e.type_text(t))) return types.alignment(found->id);
  const int length = e.type_length(t);
  for (const auto& sa : types.organization().size_alignment) {
    if (sa.size == length) return sa.alignment;
  }
  return std::max(1, types.organization().default_alignment);
}

changeset::Item field_item(std::string op, changeset::Value::Object fields) {
  changeset::Item item;
  item.op = std::move(op);
  item.fields = std::move(fields);
  return item;
}

}  // namespace

std::optional<EditCommands::Spot> EditCommands::spot() {
  const std::shared_ptr<ProgramDocument> doc = document();
  if (doc == nullptr || !doc->loaded()) return std::nullopt;
  if (doc->needs_upgrade()) {
    upgrade(doc);
    return std::nullopt;
  }
  if (!doc->read_only_reason().isEmpty()) {
    refuse_change(*doc);
    return std::nullopt;
  }
  if (const auto* decompiler = qobject_cast<DecompilerTab*>(window_.editor().current_page())) {
    // Proposed shows the function as it would be: nothing there is the program yet.
    if (decompiler->proposed()) {
      refuse(tr("This is Proposed: the function as its waiting proposals would make it. Go back to it as it is to change it."));
      return std::nullopt;
    }
    if (!decompiler->view()->cursor_address() && !decompiler->function_entry()) {
      refuse(tr("Put the cursor in a function first"));
      return std::nullopt;
    }
  }
  return here();
}

std::optional<EditCommands::Spot> EditCommands::here() const {
  Spot s;
  s.document = document();
  if (s.document == nullptr || !s.document->loaded() || s.document->needs_upgrade()) return std::nullopt;
  listing::ListingModel& model = s.document->listing();
  const auto primary_at = [&](program::Address a) -> std::optional<Stored> {
    for (const Stored& symbol : model.symbols_at(a)) {
      if (symbol.primary) return symbol;
    }
    return std::nullopt;
  };
  if (const auto* decompiler = qobject_cast<DecompilerTab*>(window_.editor().current_page())) {
    DecompilerView* view = decompiler->view();
    const std::optional<program::Address> entry = decompiler->function_entry();
    const std::optional<program::Address> place = view->cursor_address();
    if ((!place && !entry) || decompiler->proposed()) return std::nullopt;
    s.host = view->viewport();
    s.at = view->cursor_point();
    s.address = place.value_or(entry.value_or(program::Address{}));
    s.comment_kind = 1;  // what Ghidra's decompiler sets: a pre comment
    if (entry) s.function = model.function_at(*entry);
    const decomp::CToken* token = view->cursor_token();
    if (token != nullptr) s.token = *token;
    s.named = view->cursor_target();
    // The function's own name, in its signature, leads nowhere: it's already here.
    if (!s.named && token != nullptr && token->kind == decomp::CToken::Kind::FunctionName) s.named = entry;
    if (s.named) s.label = primary_at(*s.named);
    if (const std::shared_ptr<const DecompiledResult> shown = decompiler->result(); shown != nullptr && shown->function != nullptr) {
      s.high = shown->function;
      if (token != nullptr) {
        const decomp::DecodedFunction& high = *s.high;
        // ClangToken.getHighSymbol: what the use belongs to, or what's declared.
        std::uint64_t id = token->symbol;
        if (token->varnode >= 0 && high.tree) {
          const int varnode = high.tree->varnode(token->varnode);
          const int variable = varnode >= 0 ? high.tree->varnodes[static_cast<std::size_t>(varnode)].high : -1;
          if (variable >= 0) {
            const decomp::HighVariable& v = high.tree->variables[static_cast<std::size_t>(variable)];
            if (v.kind == decomp::HighVariable::Kind::Local || v.kind == decomp::HighVariable::Kind::Param) {
              id = v.symbol;
              s.high_varnode = varnode;
            } else {
              id = 0;
            }
          }
          // ConvertConstantEquateTask: a constant, known by what reads it.
          if (varnode >= 0) {
            const decomp::HighVarnode& v = high.tree->varnodes[static_cast<std::size_t>(varnode)];
            if (v.space != nullptr && v.space->type == program::SpaceType::Constant && v.size <= 8 && v.reads.size() == 1) {
              const int bits = v.size * 8;
              const bool negative = bits < 64 && (v.offset >> (bits - 1)) != 0;
              s.constant = static_cast<std::int64_t>(negative ? v.offset | (~std::uint64_t{0} << bits) : v.offset);
              s.constant_at = high.tree->ops[static_cast<std::size_t>(v.reads.front())].address;
              s.constant_bits = bits;
              s.constant_hash = decomp::constant_hash(*high.tree, varnode).hash;
              s.constant_text = QString::fromStdString(token->text);
            }
          }
        }
        if (id != 0) s.high_symbol = high.locals.find(id);
      }
    }
    // The return type (ClangReturnType): Retype Return.
    s.on_return = view->cursor_on_return_type();
    // A field token (ClangFieldToken): its structure or union, and its offset there (a union's,
    // its ordinal); a bit-field's (ClangBitFieldToken), its component's ordinal.
    if (token != nullptr && (token->kind == decomp::CToken::Kind::Field || token->kind == decomp::CToken::Kind::BitField)) {
      const program::DataTypeManager& types = model.types();
      const program::DataTypeRecord* holder = types.find(static_cast<std::int64_t>(token->type));
      if (holder == nullptr || holder->kind != program::TypeKind::Composite) {
        holder = nullptr;
        for (const program::DataTypeRecord& t : types.all()) {
          if (t.kind == program::TypeKind::Composite && t.name == token->type_name) holder = &t;
        }
      }
      if (holder != nullptr) {
        s.field_holder = holder->id;
        s.field_offset = static_cast<int>(token->offset);
        s.on_field_name = true;
        s.field_by_ordinal = token->kind == decomp::CToken::Kind::BitField;
      }
    }
    return s;
  }
  ListingView* view = window_.current_view();
  if (view == nullptr || !view->cursor_address().valid()) return std::nullopt;
  s.host = view->viewport();
  s.at = view->cursor_point();
  s.address = view->cursor_address();
  s.named = s.address;
  s.function = model.function_containing(s.address);
  s.variable = view->cursor_variable();
  s.on_return = view->cursor_on_return();
  const QString field = view->cursor_field_name();
  if (field == QLatin1String("Pre-Comment")) s.comment_kind = 1;
  if (field == QLatin1String("Post-Comment")) s.comment_kind = 2;
  if (field == QLatin1String("Plate Comment")) s.comment_kind = 3;
  // The label under the cursor if it's on one, or else the address's primary one.
  if (field == QLatin1String("Label")) {
    const QString text = view->cursor_text();
    for (const Stored& symbol : model.symbols_at(s.address)) {
      const QString name = QString::fromStdString(symbol.shown);
      if (text == name || text.endsWith(QStringLiteral("::") + name)) s.label = symbol;
    }
  }
  if (!s.label) s.label = primary_at(s.address);
  // A structure's or union's member's row in expanded data, or an operand naming a field.
  if (const auto at = view->data_at_cursor(); at && !at->second.empty()) {
    if (const auto unit = model.data_unit(at->first, at->second); unit && unit->parent_composite) {
      if (const program::DataTypeRecord* holder = model.types().find(*unit->parent_composite)) {
        int offset = unit->ordinal;
        if (!holder->is_union) {
          for (const program::TypeComponent& c : holder->components) {
            if (c.ordinal == unit->ordinal) offset = c.offset;
          }
        }
        s.field_holder = holder->id;
        s.field_offset = offset;
        s.on_field_name = field == QLatin1String("Field Name");
      }
    }
  } else if (field == QLatin1String("Operands")) {
    const QString token_text = view->token_at_cursor();
    for (const listing::ListingModel::Xref& ref : model.references_from(s.address)) {
      const auto member = member_at(model, ref.to);
      if (!member) continue;
      const program::DataTypeRecord* holder = model.types().find(member->first);
      const program::TypeComponent* c = holder != nullptr ? field_component(*holder, member->second) : nullptr;
      if (c == nullptr || !token_text.endsWith(QString::fromStdString(field_name_of(*holder, *c)))) continue;
      s.field_holder = member->first;
      s.field_offset = member->second;
      s.on_field_name = true;
      break;
    }
  }
  // An instruction's scalar: the one that reads as the token under the cursor, as a number or by
  // the name an equate gives it there.
  const QString token = view->token_at_cursor();
  if (token.isEmpty()) return s;
  bool number = false;
  const qulonglong value = token.toULongLong(&number, 0);
  const qlonglong negative = token.toLongLong(&number, 0);
  const std::vector<listing::ListingModel::ScalarOperand> scalars = model.scalar_operands(s.address);
  const listing::ListingModel::ScalarOperand* on = nullptr;
  for (const listing::ListingModel::ScalarOperand& operand : scalars) {
    if (static_cast<std::uint64_t>(operand.value) != value && operand.value != negative && QString::number(operand.value) != token) continue;
    on = &operand;
    break;
  }
  if (on == nullptr && !scalars.empty()) {
    if (const auto equates = model.program().equates()) {
      for (const program::Equate& e : *equates) {
        if (QString::fromStdString(e.name) != token) continue;
        for (const listing::ListingModel::ScalarOperand& operand : scalars) {
          if (operand.value == e.value && std::ranges::any_of(e.refs, [&](const program::EquateRef& r) { return r.address == s.address && r.operand == operand.op; })) on = &operand;
        }
      }
    }
  }
  if (on != nullptr) {
    s.constant = on->value;
    s.constant_at = s.address;
    s.constant_op = on->op;
    s.constant_bits = on->bits;
    s.constant_signed = on->is_signed;
    s.constant_text = token;
    if (auto ops = model.pcode_ops(s.address, true)) s.constant_hash = decomp::single_constant_hash(*ops, s.address, on->value);
  }
  return s;
}

namespace {

/// Whether there's an equate where Remove Equate would look for one.
bool equate_at(const EditCommands::Spot& s) {
  if (!s.constant) return false;
  const auto all = s.document->listing().program().equates();
  if (!all) return false;
  return std::ranges::any_of(*all, [&](const program::Equate& e) {
    return std::ranges::any_of(e.refs, [&](const program::EquateRef& r) { return r.address == s.constant_at && (s.constant_op < 0 ? r.hash == s.constant_hash : r.operand == s.constant_op); });
  });
}

/// Whether a function can start there: on code that's in none, or on bytes nothing is defined at.
bool function_can_start(const EditCommands::Spot& s) {
  listing::ListingModel& model = s.document->listing();
  return model.function_containing(s.address) == nullptr && !model.is_data(s.address);
}

/// Whether the C reads or writes a member there that its structure doesn't define.
bool undefined_member_at(const EditCommands::Spot& s) {
  if (s.high == nullptr || !s.high->tree || !s.token || s.function == nullptr) return false;
  const auto editor = s.document->editor();
  return editor && edit::access_at_token(**editor, *s.high, *s.token).has_value();
}

}  // namespace

std::function<bool(const QString& id)> EditCommands::offered() {
  using Test = std::function<bool(const Spot&)>;
  static const std::map<QString, Test> kNeeds = {
      {QStringLiteral("edit.create_function"), function_can_start},
      {QStringLiteral("edit.force_union_field"), [](const Spot& s) { return union_at(s) != nullptr; }},
      {QStringLiteral("edit.isolate"), [](const Spot& s) { return s.high_symbol != nullptr && s.high_varnode >= 0; }},
      {QStringLiteral("edit.make_field"), undefined_member_at},
      {QStringLiteral("edit.relative_pointer"), [](const Spot& s) { return pointer_at(s) > 0; }},
      {QStringLiteral("edit.remove_equate"), equate_at},
      {QStringLiteral("edit.variable_structure"), [](const Spot& s) { return structure_at(s) != 0; }},
  };
  return [this, spot = here()](const QString& id) {
    if (id == QLatin1String("edit.retype_last")) return !last_type_.empty();
    if (id == QLatin1String("edit.delete_comment")) return comment_here().has_value();
    if (id == QLatin1String("edit.auto_fallthroughs")) {
      const ListingView* view = window_.current_view();
      return view != nullptr && !view->selection().empty();
    }
    const auto need = kNeeds.find(id);
    return need == kNeeds.end() || (spot && need->second(*spot));
  };
}

namespace {

/// Where row `row` of the code unit at `a` is in `view` as it's scrolled, from `x` on, painting
/// nothing: over the view or under it once it's out of sight.
QRect listing_row(ListingView& view, program::Address a, int row, int x) {
  const double tall = view.row_height();
  const auto [top, first] = view.first_in_view();
  const int below = 2 * view.viewport()->height();
  const auto at = [&](double y) { return QRect(x, static_cast<int>(std::lround(y)), 1, static_cast<int>(tall)); };
  if (!top.valid() || !a.valid()) return at(0);
  if (a < top) return at(-below);
  double y = (row - first) * tall;
  for (program::Address unit = top; unit != a;) {
    y += static_cast<double>(view.unit_rows(unit).size()) * tall;
    const auto next = view.model().after(unit);
    if (!next || y >= below) return at(below);
    unit = *next;
  }
  return at(y);
}

}  // namespace

std::optional<program::Variable> EditCommands::variable_at(const Spot& where) {
  if (where.variable == 0 || where.function == nullptr || where.document == nullptr) return std::nullopt;
  const program::FunctionManager& functions = where.document->listing().functions();
  // As the listing shows them: a thunk's are its thunked function's.
  for (const auto& list : {functions.parameters(*where.function), functions.local_variables(*where.function)}) {
    for (const program::Variable& v : list) {
      if (v.symbol == where.variable) return v;
    }
  }
  return std::nullopt;
}

EditBox* EditCommands::make_box(const Spot& spot, const EditBox::Title& title, const QString& act) const {
  if (EditBox::bring_back(&window_)) return nullptr;
  auto* box = new EditBox(spot.host, title, act);
  if (store_.get(keys::editing_style) == "dialog") {
    box->set_window(&window_);
    return box;
  }
  // Beside the row the cursor is on now, where that is as the view scrolls and the cursor moves on.
  QWidget* view = spot.host != nullptr ? spot.host->parentWidget() : nullptr;
  if (auto* listing = qobject_cast<ListingView*>(view)) {
    const program::Address at = listing->cursor_address();
    const int x = listing->cursor_place().x(), y = listing->cursor_place().y() - static_cast<int>(listing->row_height()) - 2;
    const bool seen = y >= -static_cast<int>(listing->row_height()) && y < listing->viewport()->height();
    const int row = seen ? static_cast<int>(std::lround((y - listing_row(*listing, at, 0, 0).top()) / listing->row_height())) : 0;
    box->set_anchor([listing = QPointer<ListingView>(listing), at, row, x]() -> std::optional<QRect> {
      return listing != nullptr ? std::optional(listing_row(*listing, at, row, x)) : std::nullopt;
    });
    box->set_scroll([listing = QPointer<ListingView>(listing)](int rows) {
      if (listing != nullptr) listing->scroll_by(rows);
    });
  } else if (auto* c = qobject_cast<DecompilerView*>(view)) {
    const int line = c->cursor_line(), x = c->cursor_point().x();
    box->set_anchor([c = QPointer<DecompilerView>(c), line, x]() -> std::optional<QRect> {
      if (c == nullptr) return std::nullopt;
      const int tall = static_cast<int>(c->row_height());
      return QRect(x, c->fold_point(line).y() - tall / 2, 1, tall);
    });
    box->set_scroll([c = QPointer<DecompilerView>(c)](int rows) {
      if (c != nullptr) c->verticalScrollBar()->setValue(c->verticalScrollBar()->value() + rows);
    });
  } else {
    box->set_anchor([at = spot.at] { return std::optional(QRect(at, QSize(1, 0))); });
  }
  return box;
}

void EditCommands::undo() {
  if (const auto doc = document()) {
    if (auto done = doc->undo(); !done) refuse(tr("undo that"), done.error());
  }
}

void EditCommands::redo() {
  if (const auto doc = document()) {
    if (auto done = doc->redo(); !done) refuse(tr("redo that"), done.error());
  }
}

namespace {

/// Says a save failed, why in plain words, with Retry: the same program saved again.
void say_not_saved(QWidget* where, const std::shared_ptr<ProgramDocument>& doc, const Error& error) {
  Note retry;
  retry.action = EditCommands::tr("Retry");
  retry.act = [w = QPointer<QWidget>(where), weak = std::weak_ptr<ProgramDocument>(doc)] {
    const std::shared_ptr<ProgramDocument> again = weak.lock();
    if (again == nullptr) return;
    if (auto saved = again->save(); !saved) return say_not_saved(w, again, saved.error());
    notify(w, EditCommands::tr("Saved %1").arg(again->name()), Tone::Success);
  };
  notify_failure(where, EditCommands::tr("Couldn't save %1").arg(doc->name()), plain_cause(error), QString::fromStdString(error.message), std::move(retry));
}

}  // namespace

void EditCommands::save() {
  const auto doc = document();
  if (doc == nullptr) return;
  // While the project is being archived, the save waits for it (said in a toast).
  if (window_.save_after_archive(doc)) return;
  if (auto done = doc->save(); !done) {
    say_not_saved(&window_, doc, done.error());
  } else {
    say(tr("Saved %1").arg(doc->path()));
  }
}

std::optional<std::pair<program::Address, int>> EditCommands::comment_here() const {
  if (const auto* decompiler = qobject_cast<DecompilerTab*>(window_.editor().current_page())) {
    const decomp::CToken* token = decompiler->view()->cursor_token();
    const std::shared_ptr<ProgramDocument> doc = decompiler->document();
    if (token == nullptr || token->kind != decomp::CToken::Kind::Comment || !token->address || doc == nullptr) return std::nullopt;
    // The C shows a comment's lines as tokens: the kind at its address whose text has this one's.
    QString text = QString::fromStdString(token->text).trimmed();
    for (const QString& mark : {QStringLiteral("/*"), QStringLiteral("*/"), QStringLiteral("//")}) text.remove(mark);
    text = text.trimmed();
    for (const int kind : {1, 3, 2, 0, 4}) {
      const std::optional<std::string> comment = doc->listing().comment_at(*token->address, kind);
      if (comment && (text.isEmpty() || QString::fromStdString(*comment).contains(text))) return std::pair{*token->address, kind};
    }
    return std::nullopt;
  }
  ListingView* view = window_.current_view();
  if (view == nullptr) return std::nullopt;
  if (const std::optional<int> kind = view->cursor_comment_kind()) return std::pair{view->cursor_address(), *kind};
  return std::nullopt;
}

void EditCommands::delete_comment() {
  const std::optional<std::pair<program::Address, int>> here = comment_here();
  if (!here) return refuse(tr("Put the cursor on a comment"));
  const std::optional<Spot> where = spot();
  if (!where) return;
  auto done = where->document->edit(tr("Delete Comment"), [&](edit::Editor& e) { return e.set_comment(here->first, static_cast<edit::CommentKind>(here->second), std::nullopt); });
  if (!done) refuse(tr("delete the comment"), done.error());
}

void EditCommands::remove_label() {
  // Del on a comment deletes it, as Ghidra's Delete Comments on that key does.
  if (comment_here()) return delete_comment();
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (where->variable != 0) {
    const std::int64_t variable = where->variable;
    auto done = where->document->edit(tr("Remove Variable"), [&](edit::Editor& e) { return e.remove_variable(variable); });
    if (!done) refuse(tr("remove the label"), done.error());
    return;
  }
  if (!where->named) return refuse(tr("Nothing here to remove"));
  const std::optional<Stored> label = where->label;
  if (!label) return refuse(tr("No label here"));
  bool removed = false;
  auto done = where->document->edit(tr("Remove Label"), [&](edit::Editor& e) -> Result<void> {
    auto r = e.remove_symbol(label->id);
    if (!r) return std::unexpected(r.error());
    removed = *r;
    return {};
  });
  if (!done) return refuse(tr("remove the label"), done.error());
  if (!removed) refuse(tr("%1 is a default name, so there's nothing to remove").arg(QString::fromStdString(label->shown)));
}

void EditCommands::set_primary() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::optional<Stored> label = where->label;
  if (!label || label->primary) return refuse(tr("Put the cursor on a label that isn't primary"));
  auto done = where->document->edit(tr("Set Primary Label"), [&](edit::Editor& e) -> Result<void> {
    auto r = e.set_primary(label->id);
    if (!r) return std::unexpected(r.error());
    return {};
  });
  if (!done) refuse(tr("make the label primary"), done.error());
}

void EditCommands::toggle_guess() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (where->high_symbol != nullptr) {
    const decomp::HighSymbol& high = *where->high_symbol;
    const bool guess = high.name.size() > 1 && high.name.ends_with('?');
    const std::string next = guess ? high.name.substr(0, high.name.size() - 1) : high.name + "?";
    const std::int64_t function = where->function->symbol->id;
    auto done = where->document->edit(guess ? tr("Confirm Guess") : tr("Mark as Guess"), [&](edit::Editor& e) {
      return e.rename_high_variable(function, *where->high, high, where->high_varnode, next, e.user_source());
    });
    if (!done) refuse(tr("mark the name"), done.error());
    return;
  }
  if (where->variable != 0) {
    const program::Symbol* symbol = where->document->listing().symbols().find(where->variable);
    if (symbol == nullptr || symbol->source == where->document->listing().symbols().default_source) return refuse(tr("Name it first, then mark it as a guess"));
    const std::string& name = symbol->stored_name;
    const bool guess = where->document->listing().symbols().provenance(*symbol) == program::Provenance::Guess;
    const std::string next = guess ? name.substr(0, name.size() - 1) : name + "?";
    const std::int64_t id = symbol->id;
    auto done = where->document->edit(guess ? tr("Confirm Guess") : tr("Mark as Guess"), [&](edit::Editor& e) { return e.rename_symbol(id, next, e.user_source()); });
    if (!done) refuse(tr("mark the name"), done.error());
    return;
  }
  if (!where->named) return refuse(tr("Nothing here to name"));
  const std::optional<Stored> label = where->label;
  if (!label || label->provenance == program::Provenance::Default) return refuse(tr("Name it first, then mark it as a guess"));
  const std::string& name = label->name;
  const bool ends_marked = name.size() > 1 && name.ends_with('?');
  // A plain name that ends in ? becomes a guess just by dropping the note that says it's plain.
  if (ends_marked && label->provenance != program::Provenance::Guess) return where->document->forget_plain_name(label->id);
  const bool guess = label->provenance == program::Provenance::Guess;
  const std::string next = guess ? name.substr(0, name.size() - 1) : name + "?";
  auto done = where->document->edit(guess ? tr("Confirm Guess") : tr("Mark as Guess"),
                                    [&](edit::Editor& e) { return e.rename_symbol(label->id, next, e.user_source()); });
  if (!done) refuse(tr("mark the name"), done.error());
}

void EditCommands::edit_comment() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  // On a function variable's row, its own comment (Ghidra's Edit Variable Comment; its code
  // unit comments aren't offered there).
  if (where->variable != 0 && where->high == nullptr) {
    const std::shared_ptr<ProgramDocument> doc = where->document;
    const std::int64_t variable = where->variable;
    const program::Symbol* symbol = doc->listing().symbols().find(variable);
    if (symbol == nullptr) return;
    const QString before = QString::fromStdString(symbol->comment.value_or(std::string()));
    EditBox* box = make_box(*where, {tr("Comment of %1"), {QString::fromStdString(symbol->stored_name)}}, tr("Comment"));
    if (box == nullptr) return;
    QPlainTextEdit* text = box->add_text(before);
    box->set_apply([=]() -> QString {
      const QString now = text->toPlainText();
      if (now == before) return {};
      return refusal_text(doc->edit(tr("Set Variable Comment"), [&](edit::Editor& e) -> Result<void> {
        return e.set_variable_comment(variable, now.isEmpty() ? std::nullopt : std::optional<std::string>(now.toStdString()));
      }));
    });
    box->open();
    return;
  }
  const program::Address a = where->address;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  // The order of Ghidra's comment dialog, which is also the Comments table's.
  const std::vector<QString> names = {tr("EOL"), tr("Pre"), tr("Post"), tr("Plate"), tr("Repeatable")};
  auto texts = std::make_shared<std::array<QString, 5>>();
  std::array<QString, 5> before;
  for (std::size_t i = 0; i < before.size(); ++i) {
    if (auto text = doc->listing().comment_at(a, static_cast<int>(i))) before[i] = QString::fromStdString(*text);
  }
  *texts = before;
  const int kind = where->comment_kind;
  EditBox* box = make_box(*where, {tr("Comment at %1"), {shown_address(a)}}, tr("Comment"));
  if (box == nullptr) return;
  QTabBar* tabs = box->add_tabs(names);
  QPlainTextEdit* text = box->add_text((*texts)[static_cast<std::size_t>(kind)]);
  // Insert Link: an annotation at the text's cursor, which the listing draws as a link.
  auto* link = new QPushButton(tr("Insert link…"));
  link->setToolTip(tr("A symbol, an address or a URL, as a {@…} annotation the listing follows"));
  connect(link, &QPushButton::clicked, text, [text = QPointer<QPlainTextEdit>(text)] {
    Prompt p;
    p.title = tr("Insert a link to what?");
    p.value = text->textCursor().selectedText();
    p.placeholder = tr("Symbol, address or URL");
    p.hint = tr("Becomes a {@symbol …}, {@address …} or {@url …} link the listing follows");
    p.accept = tr("Insert link");
    const std::optional<QString> what = ui::prompt(text, p);
    if (text == nullptr || !what || what->trimmed().isEmpty()) return;
    text->insertPlainText(link_annotation(what->trimmed()));
    text->setFocus();
  });
  box->add_widget(link);
  tabs->setCurrentIndex(kind);
  auto shown = std::make_shared<int>(kind);
  box->set_changed([texts, before, shown, text] {
    std::array<QString, 5> now = *texts;
    now[static_cast<std::size_t>(*shown)] = text->toPlainText();
    return now != before;
  });
  connect(tabs, &QTabBar::currentChanged, text, [=](int index) {
    (*texts)[static_cast<std::size_t>(*shown)] = text->toPlainText();
    *shown = index;
    text->setPlainText((*texts)[static_cast<std::size_t>(index)]);
    text->setFocus();
  });
  box->set_apply([=]() -> QString {
    (*texts)[static_cast<std::size_t>(*shown)] = text->toPlainText();
    if (*texts == before) return {};
    return refusal_text(doc->edit(tr("Set Comments"), [&](edit::Editor& e) -> Result<void> {
      for (std::size_t i = 0; i < before.size(); ++i) {
        const QString& now = (*texts)[i];
        if (now == before[i]) continue;
        // As Ghidra's SetCommentsCmd: annotations naming one symbol or a variable written as their
        // addresses, NULs dropped.
        std::optional<std::string> value;
        if (!now.isEmpty()) value = doc->listing().fixup_comment(now.toStdString(), a);
        if (value && value->empty()) value.reset();
        if (auto r = e.set_comment(a, static_cast<edit::CommentKind>(i), std::move(value)); !r) return r;
      }
      return {};
    }));
  });
  box->open();
}

void EditCommands::edit_bookmark() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const program::Address a = where->address;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  std::optional<listing::ListingModel::Mark> existing;
  for (listing::ListingModel::Mark& mark : doc->listing().marks(a, a)) {
    if (mark.type == kNote && mark.address == a) existing = std::move(mark);
  }
  EditBox* box = make_box(*where, {tr("Bookmark at %1"), {shown_address(a)}}, existing ? tr("Change") : tr("Add"));
  if (box == nullptr) return;
  QLineEdit* comment = box->add_words(tr("Comment"), existing ? QString::fromStdString(existing->comment) : QString());
  QLineEdit* category = box->add_words(tr("Category"), existing ? QString::fromStdString(existing->category) : QString());
  box->set_apply([=]() -> QString {
    const std::string wanted = category->text().trimmed().toStdString();
    const std::string words = comment->text().toStdString();
    if (existing && existing->category == wanted && existing->comment == words) return {};
    return refusal_text(doc->edit(existing ? tr("Edit Bookmark") : tr("Add Bookmark"), [&](edit::Editor& e) -> Result<void> {
      // A bookmark is known by its type and category, so a new category is a new bookmark.
      if (existing && existing->category != wanted) {
        auto gone = e.remove_bookmark(a, kNote, existing->category);
        if (!gone) return std::unexpected(gone.error());
      }
      return e.set_bookmark(a, kNote, wanted, words);
    }));
  });
  box->open();
}

void EditCommands::remove_bookmark() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  std::vector<listing::ListingModel::Mark> here = where->document->listing().marks(where->address, where->address);
  // A Note is what these commands make; the rest go only when there's nothing else to take.
  if (std::ranges::any_of(here, [](const auto& mark) { return mark.type == kNote; })) {
    std::erase_if(here, [](const auto& mark) { return mark.type != kNote; });
  }
  if (here.empty()) return refuse(tr("No bookmark here"));
  auto done = where->document->edit(tr("Remove Bookmark"), [&](edit::Editor& e) -> Result<void> {
    for (const listing::ListingModel::Mark& mark : here) {
      auto gone = e.remove_bookmark(mark.address, mark.type, mark.category);
      if (!gone) return std::unexpected(gone.error());
    }
    return {};
  });
  if (!done) refuse(tr("remove the bookmark"), done.error());
}

QString EditCommands::why_not_code(const listing::ListingModel& model, program::Address at) {
  if (const auto unit = model.defined_unit(at)) return unit->instruction ? tr("there is code here already") : tr("there is data here");
  const program::MemoryBlock* block = model.program().block_at(at);
  if (block == nullptr || !block->initialized()) return tr("there are no bytes here");
  if ((block->flags & program::MemoryBlock::Execute) == 0 && model.program().option("Disassembler", "Restrict Disassembly to Executable Memory") == "true") {
    return tr("this memory isn't executable");
  }
  return tr("the bytes here aren't an instruction");
}

void EditCommands::disassemble() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  ListingView* view = window_.current_view();
  program::AddressSet selected;
  if (view != nullptr) selected = view->selection();
  const program::Address start = selected.empty() ? where->address : selected.first();
  listing::ListingModel& model = where->document->listing();
  auto done = where->document->edit(tr("Disassemble"), [&](edit::Editor& e) -> Result<void> {
    auto set = e.disassemble(start, model, selected.empty() ? nullptr : &selected);
    if (!set) return std::unexpected(set.error());
    // Nothing made is no edit: the bookmark that marks what was in the way goes with it.
    if (set->empty()) return fail(Errc::NotFound, why_not_code(model, start).toStdString());
    return {};
  });
  if (!done) return refuse(tr("disassemble at %1").arg(shown_address(start)), done.error());
  if (auto analyzed = where->document->analyze_changes(where->document->last_changes()); !analyzed) refuse(tr("analyze what was disassembled"), analyzed.error());
}

void EditCommands::clear_code() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  ListingView* view = window_.current_view();
  program::AddressSet selected;
  if (view != nullptr) selected = view->selection();
  const bool in_selection = !selected.empty();
  if (selected.empty()) selected.add(where->address);
  listing::ListingModel& model = where->document->listing();
  // What goes: the instructions and data items there (at the cursor, the one holding it).
  int instructions = 0, data = 0;
  if (!in_selection) {
    if (const auto unit = model.defined_unit(where->address)) ++(unit->instruction ? instructions : data);
  } else {
    const auto& units = model.code_units();
    for (const auto& range : selected.ranges()) {
      for (auto it = units.lower_bound(range.first); it != units.end() && it->first.space == range.first.space && !(range.last < it->first); ++it) {
        ++(it->second.is_instruction() ? instructions : data);
      }
    }
  }
  const bool asked = store_.get(keys::editing_confirm_deletes);
  if (asked) {
    Ask a;
    a.title = in_selection ? tr("Clear the code and data in the selection?") : tr("Clear the code and data at %1?").arg(shown_address(where->address));
    a.body = tr("<b>%1</b> and <b>%2</b> become undefined bytes. Undo brings them back.")
                 .arg(tr("%n instruction(s)", nullptr, static_cast<int>(instructions)), tr("%n data item(s)", nullptr, static_cast<int>(data)));
    a.accept = tr("Clear");
    a.tick = tr("Don't ask about clearing and deleting");
    a.tick_setting = confirm_deletes_setting();
    const Answered answered = ui::ask(&window_, a);
    if (!answered.accepted()) return;
    if (answered.ticked) stop_confirming_deletes(store_);
  }
  auto done = where->document->edit(tr("Clear Code Bytes"), [&](edit::Editor& e) -> Result<void> {
    for (const auto& range : selected.ranges()) {
      if (auto r = e.clear_code_units(range.first, range.last, false, model); !r) return r;
    }
    return {};
  });
  if (!done) return refuse(tr("clear the code bytes"), done.error());
  if (!asked) {
    Note note;
    note.undo = undo_last(&window_, where->document.get());
    const int count = instructions + data;
    notify(&window_, tr("Cleared %n code unit(s)", nullptr, static_cast<int>(count)), Tone::Neutral, std::move(note));
  }
}

// ClearDialog: what's ticked stays ticked for the next time.
void EditCommands::clear_with_options() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  ListingView* view = window_.current_view();
  program::AddressSet selected;
  if (view != nullptr) selected = view->selection();
  if (selected.empty()) selected.add(where->address);
  const settings::StringList kept = store_.get(keys::editing_clear_kinds);
  const auto ticked = [&](const char* kind) { return std::ranges::find(kept, kind) != kept.end(); };
  struct Kind {
    const char* id;
    QString label;
    bool edit::ClearOptions::* field;
  };
  const std::vector<Kind> kinds = {
      {"instructions", tr("Instructions"), &edit::ClearOptions::instructions},
      {"data", tr("Data"), &edit::ClearOptions::data},
      {"symbols", tr("Labels"), &edit::ClearOptions::symbols},
      {"comments", tr("Comments"), &edit::ClearOptions::comments},
      {"properties", tr("Properties"), &edit::ClearOptions::properties},
      {"functions", tr("Functions"), &edit::ClearOptions::functions},
      {"registers", tr("Registers"), &edit::ClearOptions::registers},
      {"equates", tr("Equates"), &edit::ClearOptions::equates},
      {"user_references", tr("User references"), &edit::ClearOptions::user_references},
      {"analysis_references", tr("Analysis references"), &edit::ClearOptions::analysis_references},
      {"import_references", tr("Imported references"), &edit::ClearOptions::import_references},
      {"default_references", tr("Default references"), &edit::ClearOptions::default_references},
      {"bookmarks", tr("Bookmarks"), &edit::ClearOptions::bookmarks},
  };
  // What of: the selection, or the code unit here.
  EditBox::Title title{tr("Clear what in the selection (%1)?").arg(bytes_text(static_cast<std::int64_t>(selected.count()))), {}};
  if (view == nullptr || view->selection().empty()) {
    const auto unit = doc->listing().defined_unit(where->address);
    title = {tr("Clear what at %1?"), {shown_address(where->address)}};
    if (unit && unit->first != unit->last) title = {tr("Clear what in %1\u2013%2?"), {shown_address(unit->first), shown_address(unit->last)}};
  }
  EditBox* box = make_box(*where, title, tr("Clear"));
  if (box == nullptr) return;
  std::vector<QCheckBox*> checks;
  for (const Kind& kind : kinds) checks.push_back(box->add_check(kind.label, ticked(kind.id)));
  box->set_apply([this, doc, selected, kinds, checks]() -> QString {
    edit::ClearOptions options;
    settings::StringList chosen;
    for (std::size_t i = 0; i < kinds.size(); ++i) {
      options.*kinds[i].field = checks[i]->isChecked();
      if (checks[i]->isChecked()) chosen.emplace_back(kinds[i].id);
    }
    if (chosen.empty()) return tr("Tick what to clear");
    (void)store_.set(keys::editing_clear_kinds.name, chosen, settings::Scope::User);
    listing::ListingModel& model = doc->listing();
    return refusal_text(doc->edit(tr("Clear"), [&](edit::Editor& e) { return e.clear(selected, options, model); }));
  });
  box->open();
}

// ColorizingPlugin: over the selection, or the code unit at the cursor.
void EditCommands::set_color() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  ListingView* view = window_.current_view();
  program::AddressSet selected;
  if (view != nullptr) selected = view->selection();
  if (selected.empty()) {
    const auto unit = where->document->listing().defined_unit(where->address);
    selected.add(unit ? unit->first : where->address, unit ? unit->last : where->address);
  }
  // The swatches at the code unit, the color in use ticked; None clears it, as Clear Background
  // Color does. A step of undo either way.
  Tint tint;
  tint.title = tr("Background color");
  const program::Address first = selected.empty() ? where->address : selected.first();
  const program::Address last = selected.empty() ? where->address : selected.last();
  tint.subject = first == last ? shown_address(first) : tr("%1\u2013%2").arg(shown_address(first), shown_address(last));
  if (const auto stored = where->document->listing().background_color(where->address)) tint.current = QColor::fromRgba(static_cast<QRgb>(*stored));
  const TintChoice choice = pick_tint(where->host, where->host != nullptr ? where->host->mapToGlobal(where->at) : QCursor::pos(), tint);
  if (!choice.chosen) return;
  const std::optional<std::int32_t> rgba = choice.color ? std::optional<std::int32_t>(static_cast<std::int32_t>(choice.color->rgba())) : std::nullopt;
  auto done = where->document->edit(choice.color ? tr("Set Background Color") : tr("Clear Background Color"), [&](edit::Editor& e) { return e.set_color(selected, rgba); });
  if (!done) refuse(tr("set the color"), done.error());
}

void EditCommands::clear_color() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  ListingView* view = window_.current_view();
  program::AddressSet selected;
  if (view != nullptr) selected = view->selection();
  if (selected.empty()) {
    const auto unit = where->document->listing().defined_unit(where->address);
    selected.add(unit ? unit->first : where->address, unit ? unit->last : where->address);
  }
  const std::uint64_t before = where->document->commits();
  auto done = where->document->edit(tr("Clear Background Color"), [&](edit::Editor& e) { return e.set_color(selected, std::nullopt); });
  if (!done) return refuse(tr("clear the color"), done.error());
  if (where->document->commits() == before) refuse(tr("Nothing here has a color"));
}

// SetFlowOverrideCmd.
void EditCommands::set_flow_override() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::Address at = where->address;
  if (!doc->listing().is_instruction(at)) return refuse(tr("Put the cursor on an instruction"));
  const auto here = instruction_at(doc->listing(), at);
  const int now = here != nullptr ? here->flow_override() : 0;
  EditBox* box = make_box(*where, {tr("Instruction flow at %1"), {shown_address(at)}}, tr("Set"));
  if (box == nullptr) return;
  // FlowOverride's five, in its order.
  auto chosen = std::make_shared<int>(now);
  box->add_widget(choice_control({tr("As decoded"), tr("Branch"), tr("Call"), tr("Call, then return"), tr("Return")}, now, box, [chosen](int index) { *chosen = index; }),
                  tr("Flow"));
  box->set_changed([chosen, now] { return *chosen != now; });
  box->set_apply([=]() -> QString {
    if (*chosen == now) return {};
    listing::ListingModel& model = doc->listing();
    return refusal_text(doc->edit(tr("Modify Instruction Flow"), [&](edit::Editor& e) { return e.set_flow_override(at, *chosen, model); }));
  });
  box->open();
}

// SetFallThroughCmd, ClearFallThroughCmd.
void EditCommands::set_fall_through() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::Address at = where->address;
  if (!doc->listing().is_instruction(at)) return refuse(tr("Put the cursor on an instruction"));
  // The override in force, if there is one.
  listing::ListingModel& now = doc->listing();
  const auto here = instruction_at(now, at);
  const bool overridden = here != nullptr && here->fallthrough_overridden();
  const std::optional<program::Address> falls = now.fall_through(at);
  const QString seed = !overridden ? QString() : falls ? shown_address(*falls) : tr("none");
  EditBox* box = make_box(*where, {tr("Fallthrough from %1"), {shown_address(at)}}, tr("Set"));
  if (box == nullptr) return;
  QLineEdit* field = box->add_line(tr("To"), seed);
  box->set_note(field, overridden || !falls ? tr("Empty: where it falls by itself; “none”: nowhere, it stops there")
                                            : tr("Empty: where it falls by itself, %1; “none”: nowhere, it stops there").arg(shown_address(*falls)));
  box->set_apply([=]() -> QString {
    const QString text = field->text().trimmed();
    if (text == seed) return {};
    listing::ListingModel& model = doc->listing();
    if (text.isEmpty()) return refusal_text(doc->edit(tr("Clear Fallthrough"), [&](edit::Editor& e) { return e.clear_fall_through_override(at); }));
    std::optional<program::Address> to;
    if (text.compare(tr("none"), Qt::CaseInsensitive) != 0) {
      to = model.find(text.toStdString());
      if (!to) return no_such_place(text);
    }
    return refusal_text(doc->edit(tr("Set Fallthrough"), [&](edit::Editor& e) { return e.set_fall_through(at, to, model); }));
  });
  box->open();
}

// ModifyInstructionLength: what's left of an instruction whose tail something else jumps into.
void EditCommands::set_length_override() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::Address at = where->address;
  if (!doc->listing().is_instruction(at)) return refuse(tr("Put the cursor on an instruction"));
  const auto here = instruction_at(doc->listing(), at);
  if (here == nullptr) return refuse(tr("Put the cursor on an instruction"));
  const int full = here->proto_length, step = std::max(1, doc->listing().instruction_reader().alignment());
  const int most = longest_shorter(doc->listing(), full);
  if (most == 0) return refuse(tr("The instruction at %1 can't be shorter than its %2").arg(shown_address(at), bytes_text(full)));
  const QString lengths = most == step ? bytes_text(step) : step == 1 ? tr("1 to %1 bytes").arg(most) : tr("%1 to %2 bytes, in steps of %1").arg(step).arg(most);
  const QString takes = tr("%1, or 0 for all %2").arg(lengths).arg(full);
  EditBox* box = make_box(*where, {tr("Instruction length at %1"), {shown_address(at)}}, tr("Set"));
  if (box == nullptr) return;
  QLineEdit* field = box->add_line(tr("Bytes"), QString::number(here->length));
  box->set_note(field, takes);
  box->set_apply([=, now = here->length]() -> QString {
    bool ok = false;
    const int length = field->text().trimmed().toInt(&ok, 0);
    if (!ok || length < 0 || (length > most && length != full) || length % step != 0) return tr("It takes %1").arg(takes);
    if (length == now) return {};
    listing::ListingModel& model = doc->listing();
    return refusal_text(doc->edit(tr("Modify Instruction Length"), [&](edit::Editor& e) { return e.set_length_override(at, length, model); }));
  });
  box->open();
}

std::optional<EditCommands::MemberSpot> EditCommands::member_spot() const {
  ListingView* view = window_.current_view();
  if (view == nullptr) return std::nullopt;
  const auto at = view->data_at_cursor();
  if (!at || at->second.empty()) return std::nullopt;
  listing::ListingModel& model = view->model();
  const auto unit = model.data_unit(at->first, at->second);
  if (!unit || !unit->parent_composite) return std::nullopt;
  MemberSpot out;
  out.top = at->first;
  out.path = at->second;
  out.type = unit->type == 0 ? std::string("undefined") : model.types().name(unit->type);
  // An interior selection from the member on, inside the data: CreateDataInStructureBackgroundCmd's.
  const program::AddressSet selected = view->selection();
  if (!selected.empty()) {
    const auto ranges = selected.ranges();
    const auto top = model.data_unit(at->first, {});
    if (ranges.size() == 1 && ranges.front().first == unit->address && top &&
        ranges.front().last.offset < top->address.offset + static_cast<std::uint64_t>(std::max(1, top->length))) {
      out.length = static_cast<int>(ranges.front().last.offset - ranges.front().first.offset + 1);
    }
  }
  return out;
}

QLineEdit* EditCommands::add_type_line(EditBox& box, const std::shared_ptr<ProgramDocument>& doc, const QString& seed) const {
  QLineEdit* field = box.add_line(tr("Type"), seed);
  QStringList names;
  for (const program::DataTypeRecord* t : doc->listing().types().listed()) names << QString::fromStdString(t->name);
  for (const compat::BuiltinType& b : doc->listing().program().profile().builtins) names << QString::fromStdString(std::string(b.name));
  names.removeDuplicates();
  complete_types(field, names, &doc->listing().types());
  box.check_as_typed(field, [doc = std::weak_ptr<ProgramDocument>(doc), seed](const QString& text) -> QString {
    const std::shared_ptr<ProgramDocument> there = doc.lock();
    if (there == nullptr || text.isEmpty() || text == seed) return {};
    auto editor = there->editor();
    if (!editor) return {};
    const auto type = (*editor)->parse_type(text.toStdString());
    return type ? QString() : type_refusal(text, type.error());
  });
  return field;
}

void EditCommands::set_data_type(const Spot& where) {
  const std::shared_ptr<ProgramDocument> doc = where.document;
  listing::ListingModel& model = doc->listing();
  auto editor = doc->editor();
  if (!editor) return refuse(tr("set the data type"), editor.error());
  if (model.is_instruction(where.address)) return refuse(tr("There's code at %1: clear it first to set a type there").arg(shown_address(where.address)));
  const program::Address a = where.address;
  // A member of structure or union data: its type, and the structure changes.
  const std::optional<MemberSpot> member = where.high == nullptr ? member_spot() : std::nullopt;
  const QString seed = member ? QString::fromStdString(member->type) : QString::fromStdString(model.data_type_at(a).value_or(std::string()));
  EditBox* box = make_box(where, {tr("Data type at %1"), {shown_address(a)}}, tr("Set"));
  if (box == nullptr) return;
  QLineEdit* field = add_type_line(*box, doc, seed);
  box->set_apply([=, this, e = *editor, &model]() -> QString {
    const QString text = field->text().trimmed();
    if (text.isEmpty() || text == seed) return {};
    auto type = e->parse_type(text.toStdString());
    if (!type) return type_refusal(text, type.error());
    const QString why = member ? refusal_text(doc->edit(tr("Create Data"), [&](edit::Editor& ed) { return ed.create_data_in_structure(member->top, member->path, *type, model, member->length); }))
                               : refusal_text(doc->edit(tr("Create Data"), [&](edit::Editor& ed) { return ed.create_data(a, *type, model, true); }));
    if (why.isEmpty()) remember_type(text.toStdString());
    return why;
  });
  box->open();
}

void EditCommands::cycle_integer() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  listing::ListingModel& model = where->document->listing();
  // ByteCycleGroup, on from what's here (a member's, in structure data).
  const std::optional<MemberSpot> member = where->high == nullptr ? member_spot() : std::nullopt;
  const std::string now = member ? member->type : model.data_type_at(where->address).value_or(std::string());
  const std::string next = now == "byte" ? "word" : now == "word" ? "dword" : now == "dword" ? "qword" : "byte";
  const program::Address a = where->address;
  auto done = where->document->edit(tr("Create Data"), [&](edit::Editor& e) -> Result<void> {
    auto type = e.parse_type(next);
    if (!type) return std::unexpected(type.error());
    if (member) return e.create_data_in_structure(member->top, member->path, *type, model, member->length);
    return e.create_data(a, *type, model, true);
  });
  if (!done) return refuse(tr("set the data type"), done.error());
  remember_type(next);
}

void EditCommands::cycle_float() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  listing::ListingModel& model = where->document->listing();
  // FloatCycleGroup: float, double, longdouble, on from what's here.
  const std::optional<MemberSpot> member = where->high == nullptr ? member_spot() : std::nullopt;
  const std::string now = member ? member->type : model.data_type_at(where->address).value_or(std::string());
  const std::string next = now == "float" ? "double" : now == "double" ? "longdouble" : "float";
  if (const QString why = apply_type_text(*where, next); !why.isEmpty()) refuse(why);
}

void EditCommands::remember_type(const std::string& text) {
  if (text.empty()) return;
  last_type_ = text;
  if (retype_last_ != nullptr) retype_last_->setText(tr("Retype with the Last Type (%1)").arg(QString::fromStdString(text)));
}

QString EditCommands::apply_type_text(const Spot& where, const std::string& text) {
  const std::shared_ptr<ProgramDocument> doc = where.document;
  listing::ListingModel& model = doc->listing();
  auto editor = doc->editor();
  if (!editor) return QString::fromStdString(editor.error().message);
  auto type = (*editor)->parse_type(text);
  if (!type) return type_refusal(QString::fromStdString(text), type.error());
  QString why;
  const bool high_variable = where.high_symbol != nullptr;
  if (where.function != nullptr && (where.variable != 0 || where.on_return || high_variable)) {
    // FunctionPlugin's Recently Used: a variable's or the return's type.
    const std::int64_t function = where.function->symbol->id;
    const std::int64_t variable = where.variable;
    const std::shared_ptr<const decomp::DecodedFunction> high = where.high;
    const decomp::HighSymbol symbol = high_variable ? *where.high_symbol : decomp::HighSymbol{};
    const int varnode = where.high_varnode;
    why = refusal_text(doc->edit(tr("Set Type"), [&](edit::Editor& ed) {
      if (high_variable) return ed.retype_high_variable(function, *high, symbol, varnode, *type);
      return variable != 0 ? ed.retype_variable(variable, *type, true, ed.user_source()) : ed.set_return_type(function, *type, ed.user_source());
    }));
  } else {
    program::Address a = where.address;
    // A global the decompiler names: the data at it.
    if (where.high != nullptr && where.named && !model.is_instruction(*where.named)) a = *where.named;
    if (model.is_instruction(a)) return tr("There's code at %1: clear it first to set a type there").arg(shown_address(a));
    const std::optional<MemberSpot> member = where.high == nullptr ? member_spot() : std::nullopt;
    why = member ? refusal_text(doc->edit(tr("Create Data"), [&](edit::Editor& ed) { return ed.create_data_in_structure(member->top, member->path, *type, model, member->length); }))
                 : refusal_text(doc->edit(tr("Create Data"), [&](edit::Editor& ed) { return ed.create_data(a, *type, model, true); }));
  }
  if (why.isEmpty()) remember_type(text);
  return why;
}

void EditCommands::retype_last() {
  if (last_type_.empty()) return refuse(tr("Set a type first: this applies the type set last"));
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (const QString why = apply_type_text(*where, last_type_); !why.isEmpty()) refuse(why);
}

QString EditCommands::create_structure_at(const std::shared_ptr<ProgramDocument>& doc, program::Address at, int length, const std::string& name, const std::string& existing) {
  changeset::ChangeSet cs;
  changeset::Item item;
  item.op = "structure_create";
  item.fields = {{"address", changeset::Value::text(at.str())}};
  if (!existing.empty()) {
    item.fields.emplace_back("existing", changeset::Value::text(existing));
  } else {
    item.fields.emplace_back("length", changeset::Value::integer(length));
    if (!name.empty()) item.fields.emplace_back("name", changeset::Value::text(name));
  }
  cs.items.push_back(std::move(item));
  std::vector<changeset::Value> results;
  if (auto done = doc->apply_changeset(cs, {}, {}, &results); !done) return QString::fromStdString(done.error().message);
  if (!results.empty()) {
    if (const changeset::Value* type = results.front().find("type"); type != nullptr && type->as_text() != nullptr) remember_type(*type->as_text());
  }
  return {};
}

bool EditCommands::create_structure() {
  // CreateStructureAction: a contiguous selection of data in the listing in front.
  auto* tab = qobject_cast<ProgramTab*>(window_.editor().current_page());
  if (tab == nullptr || tab->view() == nullptr) return false;
  const program::AddressSet selected = tab->view()->selection();
  if (selected.empty()) return false;
  const std::shared_ptr<ProgramDocument> doc = tab->document();
  if (const QString why = doc->read_only_reason(); !why.isEmpty()) {
    refuse(why);
    return true;
  }
  if (selected.ranges().size() > 1) {
    refuse(tr("Couldn't create a structure: the selection has gaps"));
    return true;
  }
  const program::AddressSet::Range range = selected.ranges().front();
  if (range.last.offset - range.first.offset >= 0x7fffffff) {
    refuse(tr("Couldn't create a structure: it would be over 0x7fffffff bytes"));
    return true;
  }
  listing::ListingModel& model = doc->listing();
  const program::Address at = range.first;
  const int length = static_cast<int>(range.last.offset - range.first.offset + 1);
  if (model.program().block_at(at) == nullptr) {
    refuse(tr("Couldn't create a structure: there's no data at %1").arg(shown_address(at)));
    return true;
  }
  // The members it would have (StructureFactory), to find the program's structures of its shape.
  std::vector<std::tuple<int, std::int64_t, int>> members;  // offset, type, length
  for (int offset = 0; offset < length;) {
    const program::Address a{at.space, at.offset + static_cast<std::uint64_t>(offset)};
    const auto unit = model.defined_unit(a);
    if (unit && unit->first != a) break;
    if (unit && unit->instruction) {
      refuse(tr("Couldn't create a structure: the selection has instructions in it"));
      return true;
    }
    const program::DefinedData* d = unit ? model.defined_data_containing(a) : nullptr;
    const int size = d != nullptr ? std::max(1, d->length) : 1;
    members.emplace_back(offset, d != nullptr ? d->type : 0, size);
    offset += size;
  }
  int total = 0;
  for (const auto& [offset, type, size] : members) total = std::max(total, offset + size);
  const program::DataTypeManager& types = model.types();
  struct Match {
    std::string path;
    bool exact = false;
    int members = 0;
  };
  std::vector<Match> matches;
  for (const program::DataTypeRecord* t : types.listed()) {
    if (t->kind != program::TypeKind::Composite || t->is_union || types.length(t->id) != total) continue;
    bool exact = t->components.size() == members.size();
    for (std::size_t i = 0; exact && i < members.size(); ++i) {
      const auto& [offset, type, size] = members[i];
      const program::TypeComponent& c = t->components[i];
      exact = c.offset == offset && c.length == size && (c.type == type || (type == 0 && types.find(c.type) == nullptr));
    }
    matches.push_back({types.path(t->id), exact, static_cast<int>(t->components.size())});
  }
  std::ranges::stable_sort(matches, [](const Match& a, const Match& b) { return a.exact > b.exact; });
  const QString bytes = tr("%n byte(s)", nullptr, static_cast<int>(length));
  const QString shape = members.size() == 1 ? tr("1 member, as the data is now") : tr("%1 members, as the data is now").arg(static_cast<int>(members.size()));
  // CreateStructureDialog's choice as a quick pick, where the program has structures of its shape:
  // first a new structure named as typed ("struct" until something is), then those, the same
  // members before the same size. A name it refuses is said in that row, the pick open again.
  if (!matches.empty()) {
    Pick k;
    k.title = tr("Which structure for the %1 at %2?").arg(bytes, shown_address(at));
    k.placeholder = tr("Name a new structure, or filter these");
    k.what = tr("structure(s)");
    QString name, refused, why;
    k.offer = [&](const QString& typed) {
      name = typed.isEmpty() ? QStringLiteral("struct") : typed;
      return PickRow{tr("New structure %1").arg(name), !why.isEmpty() && name == refused ? why : shape, {}, Kind::Struct};
    };
    for (const Match& m : matches) {
      const QString path = QString::fromStdString(m.path);
      const qsizetype slash = path.lastIndexOf(QLatin1Char('/'));
      PickRow row;
      row.title = slash >= 0 ? path.mid(slash + 1) : path;
      row.quiet = m.members == 1 ? tr("%1, 1 member").arg(path) : tr("%1, %2 members").arg(path, QString::number(m.members));
      row.path = true;
      row.trail = m.exact ? tr("same members") : tr("same size");
      row.kind = Kind::Struct;
      k.rows.push_back(std::move(row));
    }
    k.current = static_cast<int>(k.rows.size());  // the new one, lit
    for (;;) {
      const std::optional<int> chosen = ui::pick(&window_, k);
      if (!chosen) return true;
      if (static_cast<std::size_t>(*chosen) < matches.size()) {
        const std::string existing = matches[static_cast<std::size_t>(*chosen)].path;
        if (const QString failed = create_structure_at(doc, at, length, {}, existing); !failed.isEmpty()) refuse(failed);
        return true;
      }
      why = create_structure_at(doc, at, length, name.toStdString());
      if (why.isEmpty()) return true;
      refused = name;
      k.text = name;
    }
  }
  // A new structure, named: a name it refuses is said under the field, the prompt open again.
  Prompt p;
  p.title = tr("Create a structure of the %1 at %2?").arg(bytes, shown_address(at));
  p.subject = shape;
  p.value = QStringLiteral("struct");
  p.placeholder = tr("Name");
  p.accept = tr("Create structure");
  p.hint = tr("Left empty, it's named struct, with a number where that's taken.");
  p.allow_empty = true;  // the default name
  (void)prompt_until_done(&window_, p, [&](const QString& name) { return create_structure_at(doc, at, length, name.trimmed().toStdString()); });
  return true;
}

std::optional<QString> EditCommands::prompt_until_done(QWidget* parent, Prompt p, const std::function<QString(const QString&)>& act) {
  QString refused, why;
  const std::function<QString(const QString&)> own = p.check;
  p.check = [&refused, &why, own](const QString& value) -> QString {
    if (!why.isEmpty() && value == refused) return why;
    return own ? own(value) : QString();
  };
  for (;;) {
    const std::optional<QString> got = ui::prompt(parent, p);
    if (!got) return std::nullopt;
    why = act(*got);
    if (why.isEmpty()) return got;
    refused = *got;
    p.value = *got;
  }
}

void EditCommands::make_array() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  listing::ListingModel& model = where->document->listing();
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::Address a = where->address;
  const std::optional<MemberSpot> member = where->high == nullptr ? member_spot() : std::nullopt;
  const std::string element = member ? member->type : model.data_type_at(a).value_or("undefined1");
  EditBox* box = make_box(*where, {tr("Array of %1"), {QString::fromStdString(element)}}, tr("Make"));
  if (box == nullptr) return;
  QLineEdit* field = box->add_line(tr("Elements"), QStringLiteral("2"));
  box->set_apply([=, &model]() -> QString {
    bool ok = false;
    const int count = field->text().trimmed().toInt(&ok, 0);
    if (!ok || count <= 0) return tr("Type how many elements it has: 1 or more");
    return refusal_text(doc->edit(tr("Create Array"), [&](edit::Editor& e) -> Result<void> {
      auto type = e.parse_type(element + "[" + std::to_string(count) + "]");
      if (!type) return std::unexpected(type.error());
      if (member) return e.create_data_in_structure(member->top, member->path, *type, model);
      return e.create_data(a, *type, model, true);
    }));
  });
  box->open();
}

void EditCommands::make_string(const char* name) {
  const std::optional<Spot> where = spot();
  if (!where) return;
  listing::ListingModel& model = where->document->listing();
  const program::Address a = where->address;
  const std::optional<MemberSpot> member = where->high == nullptr ? member_spot() : std::nullopt;
  auto done = where->document->edit(tr("Create String"), [&](edit::Editor& e) -> Result<void> {
    auto type = e.parse_type(name);
    if (!type) return std::unexpected(type.error());
    if (member) return e.create_data_in_structure(member->top, member->path, *type, model, member->length);
    return e.create_data(a, *type, model, true);
  });
  if (!done) refuse(tr("make a string there"), done.error());
}

QString EditCommands::apply_patch(const std::shared_ptr<ProgramDocument>& doc, program::Address at, const std::vector<std::byte>& bytes) {
  listing::ListingModel& model = doc->listing();
  const std::string name = edit::patch_step_name(model, at, bytes);
  bool changed = false;
  const QString problem = refusal_text(doc->edit(QString::fromStdString(name), [&](edit::Editor& e) -> Result<void> {
    auto done = e.patch(at, bytes, model);
    if (!done) return std::unexpected(done.error());
    changed = done->changed;
    return {};
  }));
  if (!problem.isEmpty() || !changed) return problem;
  if (auto analyzed = doc->analyze_changes(doc->last_changes()); !analyzed) return refusal_text(analyzed);
  return {};
}

void EditCommands::copy_as(const std::string& id) {
  const copy::Format* format = copy::format(id);
  if (format == nullptr) return;
  std::shared_ptr<ProgramDocument> doc;
  copy::What what;
  if (auto* hex = qobject_cast<HexTab*>(window_.editor().current_page()); hex != nullptr && hex->view()->document() != nullptr) {
    doc = hex->view()->document();
    const std::optional<program::Address> at = hex->view()->memory_address(hex->view()->cursor());
    const std::optional<program::AddressSet> chosen = hex->view()->memory_selection();
    if (!at || !chosen) return refuse(tr("Some of these bytes aren't in the program's memory: Copy takes them as they're shown"));
    what.cursor = *at;
    what.selection = *chosen;
    // The Hex tab's cursor is a byte: its bytes formats take that byte, not its code unit.
    if (what.selection.empty() && format->takes == copy::Takes::Bytes && format->id != "yara" && format->id != "pattern" && format->id != "pattern_commented") what.selection.add(what.cursor, what.cursor);
  } else if (auto* c = qobject_cast<DecompilerTab*>(window_.editor().current_page()); c != nullptr && c->document() != nullptr && c->view()->cursor_address()) {
    // In the C: what its line was made from.
    doc = c->document();
    what.cursor = *c->view()->cursor_address();
  } else if (ListingView* view = window_.current_view()) {
    doc = document();
    what.cursor = view->cursor_address();
    what.selection = view->selection();
  }
  if (doc == nullptr || !doc->loaded()) return refuse(tr("Open a program to copy from"));
  what.mask.clear();
  for (const std::string& m : store_.get(keys::copy_mask)) what.mask.push_back(m);
  if (const project::Project* project = window_.session().project()) {
    what.project_dir = project->locator().dir.string();
    what.project_name = project->locator().name;
    what.program_path = doc->path().toStdString();
  }
  auto text = copy::copy_as(doc->listing(), id, what);
  if (!text) return refuse(tr("copy it"), text.error());
  last_copy_ = id;
  if (QClipboard* clip = QGuiApplication::clipboard()) {
    if (format->group == "Markup") {
      // Labels and comments: Geryon's own type, so they paste into any program; the JSON as text too.
      auto* data = new QMimeData;
      data->setData(QString::fromUtf8(copy::kMarkupMime.data(), static_cast<qsizetype>(copy::kMarkupMime.size())), QByteArray::fromStdString(*text));
      data->setText(QString::fromStdString(*text));
      clip->setMimeData(data);
    } else {
      clip->setText(QString::fromStdString(*text));
    }
  }
  if (QAction* again = window_.commands().action(QStringLiteral("copy.again"))) again->setText(tr("Copy Again as %1").arg(QString::fromUtf8(format->name.data(), static_cast<qsizetype>(format->name.size()))));
  say(tr("Copied as %1").arg(QString::fromUtf8(format->name.data(), static_cast<qsizetype>(format->name.size()))));
}

void EditCommands::paste() {
  const QClipboard* clip = QGuiApplication::clipboard();
  // Labels and comments copied from any program: at their offsets from the cursor
  // (CodeUnitInfoPasteCmd).
  if (const QMimeData* data = clip != nullptr ? clip->mimeData() : nullptr; data != nullptr) {
    const QString mime = QString::fromUtf8(copy::kMarkupMime.data(), static_cast<qsizetype>(copy::kMarkupMime.size()));
    const std::string json = data->hasFormat(mime) ? data->data(mime).toStdString() : data->text().toStdString();
    if (auto markup = copy::parse_markup(json); markup && !qobject_cast<HexTab*>(window_.editor().current_page())) return paste_markup(json, markup->labels, markup->comments);
  }
  const std::optional<std::vector<std::byte>> bytes = clip != nullptr ? copy::parse_bytes(clip->text().toStdString()) : std::nullopt;
  if (!bytes) return refuse(tr("The clipboard holds no bytes to paste"));
  if (auto* hex = qobject_cast<HexTab*>(window_.editor().current_page()); hex != nullptr && hex->view()->document() != nullptr) {
    return refuse(hex->view()->paste(*bytes));
  }
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  listing::ListingModel& model = doc->listing();
  const program::Address at = where->address;
  std::vector<std::byte> now(bytes->size());
  if (!model.program().read(at, now)) return refuse(tr("The %n byte(s) run past initialized memory at %1", nullptr, static_cast<int>(bytes->size())).arg(shown_address(at)));
  // What they cover: undefined bytes take them straight away; code and data ask first.
  int instructions = 0, data = 0;
  const program::Address last{at.space, at.offset + bytes->size() - 1};
  std::set<program::Address> seen;
  for (std::uint64_t o = at.offset; o <= last.offset; ++o) {
    const auto unit = model.defined_unit(program::Address{at.space, o});
    if (!unit || !seen.insert(unit->first).second) continue;
    (unit->instruction ? instructions : data) += 1;
  }
  if (instructions == 0 && data == 0) {
    if (const QString problem = apply_patch(doc, at, *bytes); !problem.isEmpty()) refuse(problem);
    return;
  }
  QStringList over;
  if (instructions > 0) over << tr("%n instruction(s)", nullptr, instructions);
  if (data > 0) over << tr("%n data item(s)", nullptr, data);
  // The address stays a mark, for the title to draw.
  const QString words = tr("Paste %n byte(s) at %1 over %2", nullptr, static_cast<int>(bytes->size())).arg(QStringLiteral("%1"), over.join(tr(" and ")));
  EditBox* box = make_box(*where, {words, {shown_address(at)}}, tr("Paste"));
  if (box == nullptr) return;
  QString hex_text;
  for (const std::byte b : *bytes) hex_text += QStringLiteral("%1 ").arg(static_cast<unsigned>(b), 2, 16, QLatin1Char('0'));
  QLineEdit* field = box->add_line(tr("Hex"), hex_text.trimmed());
  box->set_apply([=, this]() -> QString {
    const std::optional<std::vector<std::byte>> typed = copy::parse_bytes(field->text().toStdString());
    if (!typed) return tr("Type bytes as pairs of hex digits, as 0F 1E");
    return apply_patch(doc, at, *typed);
  });
  box->open();
}

void EditCommands::paste_markup(const std::string& json, bool labels, bool comments) {
  const std::optional<Spot> where = spot();
  if (!where) return;
  changeset::ChangeSet cs;
  cs.label = labels && comments ? "Paste Labels/Comments" : labels ? "Paste Labels" : "Paste Comments";
  cs.origin = "clipboard";
  changeset::Item item;
  item.op = "markup_paste";
  item.fields = {{"address", changeset::Value::text(where->address.str())},
                 {"infos", changeset::Value::text(json)},
                 {"labels", changeset::Value::boolean(labels)},
                 {"comments", changeset::Value::boolean(comments)}};
  cs.items.push_back(std::move(item));
  std::vector<changeset::Value> results;
  if (auto done = where->document->apply_changeset(cs, {}, {}, &results); !done) return refuse(tr("paste the labels and comments"), done.error());
  // CodeUnitInfoPasteCmd's status message: what it couldn't paste (what it could stays).
  if (!results.empty()) {
    const changeset::Value* pasted = results.front().find("pasted");
    const changeset::Value* message = results.front().find("message");
    if (pasted != nullptr && pasted->as_bool() != nullptr && !*pasted->as_bool() && message != nullptr && message->as_text() != nullptr) {
      return refuse(QString::fromStdString(*message->as_text()).trimmed());
    }
  }
  say(labels && comments ? tr("Pasted labels and comments at %1").arg(shown_address(where->address))
      : labels           ? tr("Pasted labels at %1").arg(shown_address(where->address))
                         : tr("Pasted comments at %1").arg(shown_address(where->address)));
}

void EditCommands::export_program() {
  const std::shared_ptr<ProgramDocument> doc = document();
  if (doc == nullptr || !doc->loaded()) return refuse(tr("Open a program to export"));
  program::AddressSet selection;
  if (ListingView* view = window_.current_view()) selection = view->selection();
  ExportDialog dialog(store_, doc, selection, &window_);
  if (!selection.empty()) dialog.set_selection_only(true);
  // Export starts it and closes the dialog: its row in the task list and its toast say how it went.
  dialog.exec();
}

void EditCommands::offset_table() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  ListingView* view = window_.current_view();
  if (view == nullptr || view->selection().empty()) return refuse(tr("Select the table first"));
  OffsetTableDialog dialog(where->document, view->selection(), &window_);
  dialog.exec();
}

void EditCommands::select_bytes() {
  ListingView* view = window_.current_view();
  const std::shared_ptr<ProgramDocument> doc = document();
  if (view == nullptr || doc == nullptr || !doc->loaded()) return refuse(tr("Open a program to select in"));
  Spot where;
  where.document = doc;
  where.host = view->viewport();
  where.at = view->cursor_point();
  where.address = view->cursor_address();
  EditBox* box = make_box(where, view->selection().empty() ? EditBox::Title{tr("Select bytes from %1"), {shown_address(where.address)}} : EditBox::Title{tr("Select bytes from the selection"), {}},
                          tr("Select"));
  if (box == nullptr) return;
  QLineEdit* field = box->add_line(tr("Length or end"), QString());
  box->set_note(field, tr("As 0x40, 64 or -16; or an end, as 00401200 or main+0x20"));
  const QPointer<ListingView> held(view);
  box->set_apply([this, held, field]() -> QString {
    if (held == nullptr) return tr("The listing is gone");
    const listing::ListingModel& model = held->model();
    const program::Program& p = model.program();
    QString text = field->text().trimmed();
    if (text.isEmpty()) return tr("Enter a length or where to end");
    const bool backwards = text.startsWith(QLatin1Char('-'));
    if (backwards) text = text.mid(1).trimmed();
    // A length: hex with 0x, or decimal.
    std::optional<std::uint64_t> length;
    bool ok = false;
    const std::uint64_t n = text.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? text.mid(2).toULongLong(&ok, 16) : text.toULongLong(&ok, 10);
    if (ok) length = n;
    // Else an end: an address or a name, and an offset from it.
    std::optional<program::Address> end;
    if (!length) {
      if (backwards) return tr("Backwards takes a length");
      QString base = text;
      std::int64_t delta = 0;
      if (const qsizetype op = std::max(text.lastIndexOf(QLatin1Char('+')), text.lastIndexOf(QLatin1Char('-'))); op > 0) {
        bool good = false;
        const QString number = text.mid(op + 1).trimmed();
        const std::uint64_t d = number.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? number.mid(2).toULongLong(&good, 16) : number.toULongLong(&good, 10);
        if (good) {
          base = text.left(op).trimmed();
          delta = text.at(op) == QLatin1Char('+') ? static_cast<std::int64_t>(d) : -static_cast<std::int64_t>(d);
        }
      }
      const std::optional<program::Address> named = model.find(base.toStdString());
      if (!named) return tr("“%1” isn't a length, an address or a name").arg(text);
      end = program::Address{named->space, named->offset + static_cast<std::uint64_t>(delta)};
    }
    if (length && *length == 0) return tr("Select at least one byte");
    // Each range of the selection, or the cursor.
    std::vector<std::pair<program::Address, program::Address>> from;
    for (const auto& r : held->selection().ranges()) from.emplace_back(r.first, r.last);
    if (from.empty()) from.emplace_back(held->cursor_address(), held->cursor_address());
    program::AddressSet chosen;
    const auto clip = [&](program::Address first, program::Address last) {
      // Only what memory holds of it.
      for (const program::MemoryBlock& b : p.blocks()) {
        if (b.start.space != first.space || b.end() < first || last < b.start) continue;
        chosen.add(std::max(first, b.start), std::min(last, b.end()));
      }
    };
    for (const auto& [first, last] : from) {
      if (end) {
        if (*end < first) clip(*end, first);
        else clip(first, *end);
      } else if (backwards) {
        const std::uint64_t back = std::min<std::uint64_t>(*length - 1, last.offset);
        clip(program::Address{last.space, last.offset - back}, last);
      } else {
        const std::uint64_t to = first.offset + *length - 1 < first.offset ? ~std::uint64_t{0} : first.offset + *length - 1;
        clip(first, program::Address{first.space, to});
      }
    }
    if (chosen.empty()) return tr("Nothing there is in memory");
    held->set_selection(chosen);
    say(tr("%n byte(s) selected", nullptr, static_cast<int>(std::min<std::uint64_t>(chosen.count(), 1u << 30))));
    return {};
  });
  box->open();
}

std::optional<EditCommands::Chosen> EditCommands::chosen_bytes() {
  ListingView* view = window_.current_view();
  const std::shared_ptr<ProgramDocument> doc = document();
  if (view == nullptr || doc == nullptr || !doc->loaded()) {
    refuse(tr("Open a program to take bytes from"));
    return std::nullopt;
  }
  const listing::ListingModel& model = view->model();
  const program::Program& p = model.program();
  Chosen c;
  c.document = doc;
  const program::Address cursor = view->cursor_address();
  if (!view->selection().empty()) {
    for (const auto& r : view->selection().ranges()) c.ranges.emplace_back(r.first, r.last);
  } else if (const auto unit = model.defined_unit(cursor); unit && !unit->instruction) {
    c.ranges.emplace_back(unit->first, unit->last);
  } else if (const program::MemoryBlock* b = p.block_at(cursor)) {
    c.ranges.emplace_back(b->start, b->end());
  }
  if (c.ranges.empty()) {
    refuse(tr("Select bytes, or put the cursor on data or in a block"));
    return std::nullopt;
  }
  // ImporterPlugin's name for extracted bytes: "<program> <block>[<first>,<last>]".
  const program::MemoryBlock* b = p.block_at(c.ranges.front().first);
  c.name = QStringLiteral("%1 %2[%3,%4]")
               .arg(QString::fromStdString(p.name()), b != nullptr ? QString::fromStdString(b->name) : QString(),
                    QString::fromStdString(program::ghidra_address_string(c.ranges.front().first)), QString::fromStdString(program::ghidra_address_string(c.ranges.back().second)));
  return c;
}

void EditCommands::save_image_as(QString path) {
  // ResourceActionsPlugin's Save Image As New Format: the image of the data at the cursor.
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::optional<DataImage> image = data_image(where->document->listing(), where->address);
  if (!image) return refuse(tr("No image here: PNG, GIF, Bitmap and Icon data hold one"));
  if (path.isEmpty()) {
    const QString suggested = image->kind == QLatin1String("GIF") ? QStringLiteral("image.gif") : QStringLiteral("image.png");
    path = QFileDialog::getSaveFileName(&window_, tr("Save Image As"), suggested, tr("Images (*.png *.jpg *.jpeg *.bmp *.gif)"));
    if (path.isEmpty()) return;
  }
  if (auto saved = save_image(*image, path.toStdString()); !saved) return failed(tr("Couldn't save %1").arg(path), saved.error());
  say(tr("Saved %1").arg(path));
}

void EditCommands::save_bytes(bool original, QString path) {
  const std::optional<Chosen> c = chosen_bytes();
  if (!c) return;
  const program::Program& p = c->document->program();
  std::uint64_t total = 0;
  for (const auto& [first, last] : c->ranges) total += last.offset - first.offset + 1;
  if (total > (std::uint64_t{1} << 31)) return refuse(tr("That's more than 2 GB"));
  QString name = c->name;
  name.replace(QLatin1Char('/'), QLatin1Char('_'));
  if (path.isEmpty()) path = QFileDialog::getSaveFileName(&window_, original ? tr("Save Original Bytes As") : tr("Save Bytes As"), name + QStringLiteral(".bin"));
  if (path.isEmpty()) return;
  QFile out(path);
  if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) return notify_failure(&window_, tr("Couldn't write %1").arg(path), write_cause(out.errorString(), path), out.errorString());
  std::vector<std::byte> chunk;
  for (const auto& [first, last] : c->ranges) {
    for (std::uint64_t at = first.offset; at <= last.offset;) {
      const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(1 << 20, last.offset - at + 1));
      chunk.resize(n);
      const program::Address a{first.space, at};
      const auto read = original ? p.read_original(a, chunk) : p.read(a, chunk);
      if (!read) return failed(tr("Couldn't read the bytes at %1").arg(QString::fromStdString(program::ghidra_address_string(a))), read.error());
      out.write(reinterpret_cast<const char*>(chunk.data()), static_cast<qint64>(n));
      if (at + n < at) break;
      at += n;
      if (at == 0) break;
    }
  }
  say(tr("%n byte(s) saved to %1", nullptr, static_cast<int>(std::min<std::uint64_t>(total, 1u << 30))).arg(QFileInfo(path).fileName()));
}

std::filesystem::path EditCommands::extract_and_import(bool import) {
  const std::optional<Chosen> c = chosen_bytes();
  if (!c) return {};
  if (c->ranges.size() != 1) {
    refuse(tr("Extract and Import takes one range"));
    return {};
  }
  const auto [first, last] = c->ranges.front();
  const std::uint64_t n = last.offset - first.offset + 1;
  if (n >= (std::uint64_t{1} << 31)) {
    refuse(tr("Extract and Import takes less than 2 GB"));
    return {};
  }
  project::Project* project = window_.session().writable_project();
  if (project == nullptr) {
    refuse(tr("The project can't be changed"));
    return {};
  }
  if (const QString& held = window_.session().files_held(); !held.isEmpty()) {
    notify(&window_, tr("%1: extract and import when it's done").arg(held), Tone::Warning);
    return {};
  }
  std::vector<std::byte> bytes(static_cast<std::size_t>(n));
  if (auto r = c->document->program().read(first, bytes); !r) {
    failed(tr("Couldn't import the selection"), r.error());
    return {};
  }
  // On disk beside the project, not in /tmp: headless Ghidra may read it later.
  const std::filesystem::path dir = project->locator().sidecar() / "extracted";
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  QString name = c->name;
  name.replace(QLatin1Char('/'), QLatin1Char('_'));
  const std::filesystem::path file = dir / name.toStdString();
  QFile out(QString::fromStdString(file.string()));
  if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
    notify_failure(&window_, tr("Couldn't write %1").arg(out.fileName()), write_cause(out.errorString(), out.fileName()), out.errorString());
    return {};
  }
  out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<qint64>(bytes.size()));
  out.close();
  if (import) window_.import_files(QString(), {QString::fromStdString(file.string())});
  return file;
}

void EditCommands::patch_bytes() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  listing::ListingModel& model = doc->listing();
  const program::Address a = where->address;
  const auto unit = model.defined_unit(a);
  const program::Address first = unit ? unit->first : a;
  const int length = unit ? static_cast<int>(unit->last.offset - unit->first.offset + 1) : 1;
  std::vector<std::byte> now(static_cast<std::size_t>(length));
  QString seed;
  if (model.program().read(first, now)) {
    for (const std::byte b : now) seed += QStringLiteral("%1 ").arg(static_cast<unsigned>(b), 2, 16, QLatin1Char('0'));
  }
  EditBox* box = make_box(*where, {tr("Patch bytes at %1"), {shown_address(first)}}, tr("Patch"));
  if (box == nullptr) return;
  QLineEdit* field = box->add_line(tr("Hex"), seed.trimmed());
  box->set_apply([=, this, &model]() -> QString {
    QString text = field->text();
    text.remove(QLatin1Char(' '));
    if (text.isEmpty() || text.size() % 2 != 0) return tr("Type bytes as pairs of hex digits, as 0F 1E");
    std::vector<std::byte> bytes;
    for (qsizetype i = 0; i < text.size(); i += 2) {
      bool ok = false;
      const uint value = text.mid(i, 2).toUInt(&ok, 16);
      if (!ok) return tr("Type bytes as pairs of hex digits, as 0F 1E");
      bytes.push_back(static_cast<std::byte>(value));
    }
    // One step: the code under the bytes is taken off and read again with them, and the
    // patch is recorded.
    (void)model;
    return apply_patch(doc, first, bytes);
  });
  box->open();
}

namespace {

/// Up and Down in a line move another list's choice (Patch Instruction's encodings).
class ArrowsToList final : public QObject {
 public:
  ArrowsToList(QObject* parent, QListWidget* list) : QObject(parent), list_(list) {}

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() == QEvent::KeyPress) {
      const int key = static_cast<QKeyEvent*>(event)->key();
      if ((key == Qt::Key_Down || key == Qt::Key_Up) && list_->count() > 0) {
        const int row = std::clamp(list_->currentRow() + (key == Qt::Key_Down ? 1 : -1), 0, list_->count() - 1);
        list_->setCurrentRow(row);
        return true;
      }
    }
    return QObject::eventFilter(watched, event);
  }

 private:
  QListWidget* list_;
};

/// Why the assembler doesn't read `typed`, in a line; what it says itself (each reading's error, and
/// all it would have taken there) as the details.
EditBox::Refusal why_not_read(const QString& typed, const assembler::Failure& failure) {
  EditBox::Refusal out;
  QStringList errors;
  for (const std::string& e : failure.errors) errors << QString::fromStdString(e);
  out.details = errors.isEmpty() ? QString::fromStdString(failure.message) : errors.join(QLatin1Char('\n'));
  // "Syntax Error: Expected […]. Got …": what it couldn't go on with, of the reading that came furthest.
  std::optional<QString> rest;
  for (const QString& e : errors) {
    const qsizetype got = e.lastIndexOf(QLatin1String(". Got "));
    if (got < 0) continue;
    const QString left = e.mid(got + 6).trimmed();
    if (!rest || left.size() < rest->size()) rest = left;
  }
  const QString mnemonic = typed.section(QLatin1Char(' '), 0, 0);
  if (!rest) out.why = EditCommands::tr("Nothing reads “%1” as an instruction").arg(typed);
  else if (rest->isEmpty()) out.why = EditCommands::tr("%1 takes more than that").arg(mnemonic);
  // Stopped before the first word's end: "ADDD" is read as ADD, then a D it can't go on with.
  else if (rest->size() > typed.size() - mnemonic.size()) out.why = EditCommands::tr("“%1” isn't an instruction here").arg(mnemonic);
  else out.why = EditCommands::tr("“%1” isn't an operand %2 takes").arg(*rest, mnemonic);
  return out;
}

QString hex_bytes(const std::vector<std::uint8_t>& bytes) {
  QString s;
  for (const std::uint8_t b : bytes) s += QStringLiteral("%1 ").arg(b, 2, 16, QLatin1Char('0'));
  return s.trimmed().toUpper();
}

}  // namespace

void EditCommands::patch_instruction() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  listing::ListingModel& model = doc->listing();
  const auto unit = model.defined_unit(where->address);
  const program::Address first = unit ? unit->first : where->address;
  // As the assembler writes it: the listing's names for what it refers to aren't all it reads.
  const auto here = instruction_at(model, first);
  const QString seed = here != nullptr ? QString::fromStdString(here->text()) : QString();
  const std::vector<std::uint8_t> there = unit ? model.bytes(first, static_cast<int>(unit->last.offset - first.offset + 1)) : std::vector<std::uint8_t>();
  EditBox* box = make_box(*where, {tr("Patch instruction at %1"), {shown_address(first)}}, tr("Patch"));
  if (box == nullptr) return;
  box->set_width(EditBox::kText);
  QLineEdit* field = box->add_line(tr("Instruction"), seed);
  auto* choices = new QListWidget;
  choices->setFont(field->font());
  choices->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
  choices->hide();
  box->add_widget(choices, tr("Bytes"));
  // As tall as its encodings, up to six; hidden with none.
  const auto fit = [choices, box] {
    const int rows = std::min(choices->count(), 6);
    choices->setVisible(rows > 0);
    if (rows > 0) choices->setFixedHeight(rows * choices->sizeHintForRow(0) + 2 * choices->frameWidth());
    box->set_note(choices, choices->count() > 1 ? tr("↑ ↓ choose an encoding") : QString());
    box->fit();
  };
  field->installEventFilter(new ArrowsToList(field, choices));
  // What the line could go on with, by the assembler's own grammar.
  auto* lines = new Completions(field, {}, Completions::Takes::Anything);
  lines->set_code(true);

  // What the assembler needs of the program: its labels and equates, and its context here.
  struct State {
    std::shared_ptr<const assembler::Assembler> assembler;
    std::optional<assembler::NumericSymbols> symbols;
    std::optional<assembler::PatternBlock> context;
    std::vector<std::vector<std::uint8_t>> encodings;
    QString listed;  // the line they're of
  };
  auto state = std::make_shared<State>();
  const lang::LanguageDescription language = model.program().language();
  // The encodings of what's typed, listed, or why it has none.
  const auto check = [=, &model](const QString& typed) -> EditBox::Refusal {
    if (!state->assembler) {
      const auto built = assembler::Assembler::try_for_language(language);
      if (!built) {
        box->set_note(field, tr("Preparing the assembler for %1…").arg(QString::fromStdString(language.id)));
        QTimer::singleShot(200, box, [box, field] { box->check_now(field); });
        return {};
      }
      box->set_note(field, {});
      if (!*built) return refusal_text(built->error());
      state->assembler = **built;
      assembler::ProgramSetting setting = assembler::program_setting(*state->assembler, model.program(), model.symbols(), model.register_context(), first.offset, first.space);
      state->symbols = std::move(setting.symbols);
      state->context = setting.context;
    }
    if (!state->context) return tr("The language's default context is ambiguous here");
    const std::string text = typed.toStdString();
    QStringList next;
    if (typed != seed) {
      for (const std::string& l : state->assembler->suggestions(text, *state->symbols)) next << QString::fromStdString(l);
    }
    lines->offer(next);
    choices->clear();
    state->encodings.clear();
    state->listed = typed;
    if (text.empty()) {
      fit();
      return {};
    }
    auto results = state->assembler->resolve(first.offset, text, *state->context, *state->symbols);
    if (results) {
      for (const assembler::Res& r : assembler::Assembler::choices(*results)) {
        const assembler::PatternBlock ins = r->ins.fill_mask();
        if (!ins.is_full_mask() || !r->ctx.combine(*state->context)) continue;
        std::vector<std::uint8_t> bytes;
        for (const std::int8_t b : ins.vals()) bytes.push_back(static_cast<std::uint8_t>(b));
        if (std::ranges::find(state->encodings, bytes) != state->encodings.end()) continue;
        const QString label = bytes.size() == 1 ? tr("%1   (1 byte)").arg(hex_bytes(bytes)) : tr("%1   (%2 bytes)").arg(hex_bytes(bytes), QString::number(bytes.size()));
        auto* item = new QListWidgetItem(label, choices);
        item->setToolTip(QString::fromStdString(r->line()));
        state->encodings.push_back(std::move(bytes));
      }
    }
    // Lit: the one that begins most like what's there (all of it, for the line as it is), else the
    // shortest, which may be a form with a prefix nobody writes.
    int lit = 0;
    std::ptrdiff_t alike = 0;
    for (std::size_t i = 0; i < state->encodings.size(); ++i) {
      const std::vector<std::uint8_t>& bytes = state->encodings[i];
      const std::ptrdiff_t same = std::ranges::mismatch(bytes, there).in1 - bytes.begin();
      if (same > std::exchange(alike, std::max(alike, same))) lit = static_cast<int>(i);
    }
    if (!state->encodings.empty()) choices->setCurrentRow(lit);
    fit();
    // As the listing has it, it's nothing typed: not refused, whatever the assembler makes of it.
    if (!state->encodings.empty() || typed == seed) return {};
    if (!results) return why_not_read(typed, results.error());
    QStringList why;
    for (const assembler::Res& r : *results) {
      if (const QString error = QString::fromStdString(r->error); r->is_error() && !why.contains(error)) why << error;
    }
    return {tr("Nothing encodes this here"), field, why.join(QLatin1Char('\n'))};
  };
  box->check_as_typed(field, check, 120);
  box->set_apply([=, this, &model]() -> EditBox::Refusal {
    const QString typed = field->text().trimmed();
    const int row = state->listed == typed ? choices->currentRow() : -1;  // chosen for this line
    if (typed == seed && (row < 0 || state->encodings[static_cast<std::size_t>(row)] == there)) return {};
    if (!state->assembler) return tr("The assembler isn't ready yet");
    if (EditBox::Refusal why = check(typed); !why.why.isEmpty()) return why;
    if (typed.isEmpty()) return tr("Type an instruction");
    if (row >= 0 && row < choices->count()) choices->setCurrentRow(row);
    if (state->encodings.empty()) return tr("Nothing encodes this here");
    const std::vector<std::uint8_t>& chosen = state->encodings[static_cast<std::size_t>(std::max(0, choices->currentRow()))];
    std::vector<std::byte> bytes;
    for (const std::uint8_t b : chosen) bytes.push_back(static_cast<std::byte>(b));
    // One step, as Ghidra's patchProgram: what the bytes overlap cleared, the bytes written,
    // disassembled within them; recorded as a patch with the line.
    edit::PatchOptions options;
    options.code = edit::PatchOptions::Code::Assembler;
    options.note = "Assembled: " + field->text().toStdString();
    const std::string name = edit::patch_step_name(model, first, bytes);
    bool changed = false;
    const QString problem = refusal_text(doc->edit(QString::fromStdString(name), [&](edit::Editor& e) -> Result<void> {
      auto done = e.patch(first, bytes, model, options);
      if (!done) return std::unexpected(done.error());
      changed = done->changed;
      return {};
    }));
    if (!problem.isEmpty() || !changed) return problem;
    if (auto analyzed = doc->analyze_changes(doc->last_changes()); !analyzed) return refusal_text(analyzed);
    return {};
  });
  box->open();
  box->check_now(field);
}

std::vector<EditCommands::StringAt> EditCommands::strings_here(const Spot& where) {
  std::vector<StringAt> out;
  ListingView* view = window_.current_view();
  listing::ListingModel& model = where.document->listing();
  const auto take = [&](const listing::ListingModel::DataUnit& unit) {
    const program::DefinedData d = listing::ListingModel::defined_data_of(unit);
    const program::StringData sd = program::string_data(model.program(), model.types(), model.data_settings(), d);
    if (!sd.has_string_value) return;
    StringAt s;
    s.unit = unit;
    if (sd.value) {
      for (const char32_t cp : *sd.value) {
        QString one = QString::fromUcs4(&cp, 1);
        s.text += one.toStdString();
      }
    }
    if (const std::string* t = model.data_settings().translation(unit.address)) s.translation = *t;
    s.shown = sd.show_translated;
    out.push_back(std::move(s));
  };
  const program::AddressSet selection = view != nullptr ? view->selection() : program::AddressSet{};
  if (!selection.empty()) {
    for (const program::AddressSet::Range& r : selection.ranges()) {
      const auto& all = model.defined_data();
      for (auto it = all.lower_bound(r.first); it != all.end() && it->first <= r.last; ++it) {
        if (auto unit = model.data_unit(it->first, {})) take(*unit);
      }
    }
    return out;
  }
  if (const auto at = view != nullptr ? view->data_at_cursor() : std::nullopt) {
    if (auto unit = model.data_unit(at->first, at->second)) take(*unit);
  }
  return out;
}

void EditCommands::translate() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  ListingView* view = window_.current_view();
  const auto at = view != nullptr ? view->data_at_cursor() : std::nullopt;
  listing::ListingModel& model = where->document->listing();
  const auto unit = at ? model.data_unit(at->first, at->second) : std::nullopt;
  std::vector<StringAt> found;
  if (unit) {
    const program::DefinedData d = listing::ListingModel::defined_data_of(*unit);
    if (program::string_data(model.program(), model.types(), model.data_settings(), d).has_string_value) found = strings_here(*where);
  }
  // The cursor's string alone, not a selection's.
  const auto mine = std::ranges::find_if(found, [&](const StringAt& s) { return unit && s.unit.address == unit->address; });
  if (mine == found.end()) return refuse(tr("Put the cursor on a string in the listing"));
  const StringAt s = *mine;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  EditBox* box = make_box(*where, {tr("Translate the string at %1"), {shown_address(s.unit.address)}}, tr("Translate"));
  if (box == nullptr) return;
  auto* original = new QLabel(QString::fromStdString(s.text.size() > 200 ? s.text.substr(0, 199) + "…" : s.text));
  original->setWordWrap(true);
  original->setTextInteractionFlags(Qt::TextSelectableByMouse);
  box->add_widget(original, tr("String"));
  QLineEdit* field = box->add_words(tr("Translation"), s.translation ? QString::fromStdString(*s.translation) : QString());
  box->set_apply([=]() -> QString {
    // ManualStringTranslationService.setTranslatedValue: blank, or the string again, takes it off.
    const std::string text = field->text().toStdString();
    std::optional<std::string> value;
    if (!field->text().trimmed().isEmpty() && text != s.text) value = text;
    return refusal_text(doc->edit(value ? tr("Translate String") : tr("Clear Translation"),
                             [&](edit::Editor& e) { return e.set_translation(s.unit.address, s.unit.settings_address, value); }));
  });
  box->open();
}

void EditCommands::translate_with_ai() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  ListingView* view = window_.current_view();
  program::AddressSet set = view != nullptr ? view->selection() : program::AddressSet{};
  if (set.empty()) {
    const std::vector<StringAt> here = strings_here(*where);
    if (here.empty()) return refuse(tr("Put the cursor on a string, or select strings, in the listing"));
    set.add(here.front().unit.address);
  }
  const auto go = [this, document = where->document, set](const QString& profile) {
    auto started = window_.workspace().ai().work().run_translate(document, set, profile);
    if (!started) return refuse(tr("ask for translations"), started.error());
    window_.reveal_ai_answer(*started);
    say(tr("Asking the AI for translations…"));
  };
  const std::string role = window_.workspace().store().get(ai::keys::actions_profile, where->document->settings_context());
  if (!window_.ai_commands().ask_first(role, where->document->name(), go)) go({});
}

void EditCommands::translation(Translation what) {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::vector<StringAt> strings = strings_here(*where);
  if (strings.empty()) return refuse(tr("Put the cursor on a string, or select strings, in the listing"));
  const QString name = what == Translation::Clear ? tr("Clear Translation") : tr("Show Translated or Original Value");
  const QString problem = refusal_text(where->document->edit(name, [&](edit::Editor& e) -> Result<void> {
    for (const StringAt& s : strings) {
      if (what == Translation::Clear) {
        if (!s.translation) continue;
        if (auto r = e.set_translation(s.unit.address, s.unit.settings_address, std::nullopt); !r) return r;
      } else if (auto r = e.show_translation(s.unit.settings_address, !s.shown); !r) {
        return r;  // ToggleShowTranslationAction: each the other way
      }
    }
    return {};
  }));
  if (!problem.isEmpty()) refuse(problem);
}

void EditCommands::edit_value() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  ListingView* view = window_.current_view();
  const auto at = view != nullptr ? view->data_at_cursor() : std::nullopt;
  if (!at) return refuse(tr("Put the cursor on a value in the listing"));
  const std::shared_ptr<ProgramDocument> doc = where->document;
  listing::ListingModel& model = doc->listing();
  const auto unit = model.data_unit(at->first, at->second);
  if (!unit) return refuse(tr("Put the cursor on a value in the listing"));
  if (!program::value_encodable(model.types(), unit->type)) {
    return refuse(tr("A value of %1 can't be edited: an integer, float, char or string can").arg(QString::fromStdString(unit->type == 0 ? std::string("undefined") : model.types().name(unit->type))));
  }
  const program::DefinedData data = listing::ListingModel::defined_data_of(*unit);
  const bool in_composite = !at->second.empty();
  const auto seed = program::value_representation(model.program(), model.types(), model.data_settings(), model.guids(), data);
  EditBox* box = make_box(*where, {tr("Value at %1"), {shown_address(unit->address)}}, tr("Set"));
  if (box == nullptr) return;
  QLineEdit* field = box->add_line(tr("Value"), seed ? QString::fromStdString(*seed) : QString());
  auto* bytes_line = new QLabel;
  bytes_line->setFont(field->font());
  bytes_line->setWordWrap(true);
  bytes_line->setTextInteractionFlags(Qt::TextSelectableByMouse);
  box->add_widget(bytes_line, tr("Bytes"));
  const auto encode = [=, &model]() { return program::encode_value(model.program(), model.types(), model.data_settings(), data, field->text().toStdString()); };
  // The bytes as they're typed, or why there are none.
  const auto check = [=](const QString&) -> QString {
    const auto r = encode();
    if (!r) return refusal_text(r.error());
    QStringList hex;
    for (std::size_t i = 0; i < r->size() && i < 24; ++i) hex << QStringLiteral("%1").arg((*r)[i], 2, 16, QLatin1Char('0')).toUpper();
    if (r->size() > 24) hex << QStringLiteral("…");
    bytes_line->setText(hex.join(QLatin1Char(' ')));
    const int n = static_cast<int>(r->size());
    box->set_note(bytes_line, n == unit->length ? bytes_text(n)
                              : in_composite    ? tr("%1, but a value inside a structure or array keeps its %2").arg(bytes_text(n), number_text(unit->length))
                                                : tr("%1: the data becomes that long (it was %2)").arg(bytes_text(n), bytes_text(unit->length)));
    box->fit();
    return {};
  };
  box->check_as_typed(field, check, 0);
  const QPointer<ListingView> listing_view(view);
  box->set_apply([=, this, &model]() -> QString {
    auto r = encode();
    if (!r) return refusal_text(r.error());
    std::vector<std::byte> bytes;
    for (const std::uint8_t b : *r) bytes.push_back(static_cast<std::byte>(b));
    // One step, as Ghidra's Patch Data: written over, or cleared and made again at its new
    // length; recorded as a patch with the text.
    edit::PatchOptions options;
    options.note = "Value: " + field->text().toStdString();
    const auto cut = [](std::string s) { return s.size() > 40 ? s.substr(0, 39) + "…" : s; };
    const std::string name = "Patch " + program::ghidra_address_string(unit->address) + ": " + cut(seed.value_or("")) + " → " + cut(field->text().toStdString());
    bool changed = false;
    const QString problem = refusal_text(doc->edit(QString::fromStdString(name), [&](edit::Editor& e) -> Result<void> {
      auto done = e.edit_value(unit->address, unit->length, unit->type, in_composite, bytes, model, options);
      if (!done) return std::unexpected(done.error());
      changed = done->changed;
      return {};
    }));
    if (!problem.isEmpty()) return problem;
    if (changed) {
      if (auto analyzed = doc->analyze_changes(doc->last_changes()); !analyzed) return refusal_text(analyzed);
    }
    // On past the value, so the next one can be edited straight away (doGoToNext).
    const program::Address next{unit->address.space, unit->address.offset + r->size()};
    if (next.offset > unit->address.offset) {
      QTimer::singleShot(0, listing_view, [listing_view, next] {
        if (listing_view) listing_view->go_to(next);
      });
    }
    return {};
  });
  (void)check({});
  box->open();
}

void EditCommands::add_block() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  EditBox* box = make_box(*where, {tr("Add a memory block"), {}}, tr("Add"));
  if (box == nullptr) return;
  QLineEdit* name = box->add_line(tr("Name"), {});
  QLineEdit* start = box->add_line(tr("Start"), shown_address(where->address));
  QLineEdit* length = box->add_line(tr("Length"), QStringLiteral("0x1000"));
  QLineEdit* fill = box->add_line(tr("Fill byte"), {});
  fill->setPlaceholderText(tr("none: uninitialized"));
  QLineEdit* mapped = box->add_line(tr("Mapped to"), {});
  mapped->setPlaceholderText(tr("none: bytes of its own"));
  box->set_check_columns(1);
  QCheckBox* bits = box->add_check(tr("Each byte is a bit of it"), false);
  bits->setToolTip(tr("Each byte stands for one bit of what the block is mapped to"));
  QCheckBox* overlay = box->add_check(tr("In an overlay"), false);
  const auto space = where->address.space;
  box->set_apply([=]() -> EditBox::Refusal {
    bool ok = false;
    const std::string block = name->text().trimmed().toStdString();
    if (block.empty()) return {tr("Name the block"), name};
    const std::uint64_t at = start->text().section(QLatin1Char(':'), -1).toULongLong(&ok, 16);
    if (!ok) return {tr("That isn't an address"), start};
    const std::uint64_t size = length->text().trimmed().toULongLong(&ok, 0);
    if (!ok || size == 0) return {tr("Type how many bytes long it is, as 4096 or 0x1000"), length};
    if (const QString from = mapped->text().trimmed(); !from.isEmpty()) {
      const std::optional<program::Address> source = doc->listing().find(from.toStdString());
      if (!source) return {no_such_place(from), mapped};
      return refusal_text(doc->edit(tr("Add Memory Block"), [&](edit::Editor& e) { return e.create_mapped_block(block, program::Address{space, at}, size, *source, bits->isChecked(), overlay->isChecked()); }));
    }
    std::optional<std::uint8_t> byte;
    if (!fill->text().trimmed().isEmpty()) {
      const uint value = fill->text().trimmed().toUInt(&ok, 0);
      if (!ok || value > 0xff) return {tr("Type a byte, 0 to 255 or 0x00 to 0xff"), fill};
      byte = static_cast<std::uint8_t>(value);
    }
    return refusal_text(doc->edit(tr("Add Memory Block"), [&](edit::Editor& e) { return e.create_block(block, program::Address{space, at}, size, byte, overlay->isChecked()); }));
  });
  box->open();
}

// MoveBlockModel: the block, and everything in it, starts somewhere else.
void EditCommands::move_block() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::MemoryBlock* block = doc->listing().program().block_at(where->address);
  if (block == nullptr) return refuse(tr("No memory block here"));
  const std::string name = block->name;
  EditBox* box = make_box(*where, {tr("Move %1"), {QString::fromStdString(name)}}, tr("Move"));
  if (box == nullptr) return;
  QLineEdit* start = box->add_line(tr("New start"), shown_address(block->start));
  const auto space = block->start.space;
  box->set_apply([=]() -> QString {
    bool ok = false;
    const std::uint64_t at = start->text().section(QLatin1Char(':'), -1).toULongLong(&ok, 16);
    if (!ok) return tr("That isn't an address");
    listing::ListingModel& model = doc->listing();
    return refusal_text(doc->edit(tr("Move Memory Block"), [&](edit::Editor& e) { return e.move_block(name, program::Address{space, at}, model); }));
  });
  box->open();
}

// SetBaseCommand. Every address changes with it, so the program is saved and opened again.
void EditCommands::set_image_base() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::Address now = doc->listing().program().image_base();
  EditBox* box = make_box(*where, {tr("Image base"), {}}, tr("Set"));
  if (box == nullptr) return;
  QLineEdit* field = box->add_line(tr("Base"), shown_address(now));
  box->set_note(field, tr("The program is saved and opened again, without its undo history"));
  const auto space = now.space;
  box->set_apply([this, doc, field, space, now]() -> QString {
    bool ok = false;
    const std::uint64_t at = field->text().section(QLatin1Char(':'), -1).toULongLong(&ok, 16);
    if (!ok) return tr("That isn't an address");
    listing::ListingModel& model = doc->listing();
    const QString problem = refusal_text(doc->edit(tr("Set Image Base"), [&](edit::Editor& e) { return e.set_image_base(program::Address{space, at}, model); }));
    if (!problem.isEmpty()) return problem;
    if (auto saved = doc->save(); !saved) return QString::fromStdString(saved.error().message);
    const QString path = doc->path();
    const program::Address before = now;
    const program::Address after{space, at};
    QTimer::singleShot(0, &window_, [this, doc, path, before, after] {
      if (ProgramTab* tab = window_.editor().current_tab(); tab != nullptr && tab->document() == doc) window_.close_tab(tab);
      window_.open_program(path);
      ProgramTab* opened = window_.editor().current_tab();
      if (opened == nullptr) return;
      const std::shared_ptr<ProgramDocument> fresh = opened->document();
      // RelocationFixupPlugin: what's relocated moves with the base.
      const auto fix = [this, fresh, before, after] {
        std::vector<edit::Editor::StashedInstruction> stashed;
        listing::ListingModel& rebased = fresh->listing();
        auto fixed = fresh->edit(tr("Relocation Fixup"), [&](edit::Editor& e) -> Result<void> {
          auto done = e.fix_relocations(before, after, rebased);
          if (!done) return std::unexpected(done.error());
          stashed = std::move(*done);
          return {};
        });
        if (!fixed) return refuse(tr("keep the relocations in step"), fixed.error());
        if (stashed.empty()) return;
        auto restored = fresh->edit(tr("Relocation Fixup"), [&](edit::Editor& e) { return e.restore_instructions(stashed, rebased); });
        if (!restored) refuse(tr("keep the relocations in step"), restored.error());
      };
      if (fresh->loaded()) {
        fix();
      } else {
        connect(fresh.get(), &ProgramDocument::ready, this, fix, Qt::SingleShotConnection);
      }
    });
    return {};
  });
  box->open();
}

void EditCommands::rename_block() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::MemoryBlock* block = doc->listing().program().block_at(where->address);
  if (block == nullptr) return refuse(tr("No memory block here"));
  const std::string was = block->name;
  EditBox* box = make_box(*where, {tr("Memory block %1"), {QString::fromStdString(was)}}, tr("Change"));
  if (box == nullptr) return;
  QLineEdit* name = box->add_line(tr("Name"), QString::fromStdString(was));
  QLineEdit* comment = box->add_words(tr("Comment"), QString::fromStdString(block->comment.value_or(std::string())));
  box->set_apply([=]() -> QString {
    return refusal_text(doc->edit(tr("Change Memory Block"), [&](edit::Editor& e) { return e.set_block(was, name->text().trimmed().toStdString(), comment->text().toStdString(), std::nullopt); }));
  });
  box->open();
}

void EditCommands::split_block() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const program::MemoryBlock* block = where->document->listing().program().block_at(where->address);
  if (block == nullptr) return refuse(tr("No memory block here"));
  const std::string name = block->name;
  const program::Address at = where->address;
  auto done = where->document->edit(tr("Split Memory Block"), [&](edit::Editor& e) { return e.split_block(name, at); });
  if (!done) refuse(tr("split the block"), done.error());
}

void EditCommands::join_block() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const program::Program& program = where->document->listing().program();
  const program::MemoryBlock* block = program.block_at(where->address);
  if (block == nullptr) return refuse(tr("No memory block here"));
  const program::MemoryBlock* next = program.block_at(program::Address{block->start.space, block->end().offset + 1});
  if (next == nullptr) return refuse(tr("No block follows this one"));
  const std::string one = block->name, two = next->name;
  auto done = where->document->edit(tr("Join Memory Blocks"), [&](edit::Editor& e) { return e.join_blocks(one, two); });
  if (!done) refuse(tr("join the blocks"), done.error());
}

void EditCommands::remove_block() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  listing::ListingModel& model = where->document->listing();
  const program::MemoryBlock* block = model.program().block_at(where->address);
  if (block == nullptr) return refuse(tr("No memory block here"));
  const std::string name = block->name;
  // The one edit that always asks: it takes everything in the block with it, most of it off screen,
  // so what goes is counted first.
  const program::Address first = block->start, last = block->end();
  const auto inside = [&](program::Address a) { return a.space == first.space && !(a < first) && !(last < a); };
  int functions = 0, labels = 0, comments = 0, references = 0;
  for (const program::Function& f : model.functions().all()) functions += inside(f.entry) ? 1 : 0;
  const auto& by_address = model.symbols_by_address();
  for (auto it = by_address.lower_bound(first); it != by_address.end() && inside(it->first); ++it) {
    for (const program::Symbol* symbol : it->second) labels += symbol->type != model.symbols().function_type ? 1 : 0;
  }
  for (std::optional<program::Address> c = model.next_comment(first); c && inside(*c); c = c->offset < last.offset ? model.next_comment({c->space, c->offset + 1}) : std::nullopt) {
    ++comments;
  }
  const auto& from = model.references().from();
  for (auto it = from.lower_bound(first); it != from.end() && inside(it->first); ++it) references += static_cast<int>(it->second.size());
  const auto counted = [](int n, const QString& one, const QString& many) { return QStringLiteral("<b>%1</b>").arg(n == 1 ? one : many.arg(n)); };
  Ask a;
  a.kind = AskKind::Destructive;
  a.title = tr("Delete the block %1?").arg(QString::fromStdString(name));
  a.body = tr("Its %1 go, with the %2, %3, %4 and %5 in them. Undo brings it all back.")
               .arg(QStringLiteral("<b>%1</b>").arg(bytes_text(static_cast<std::int64_t>(block->length))),
                    counted(functions, tr("1 function"), tr("%1 functions")), counted(labels, tr("1 label"), tr("%1 labels")),
                    counted(comments, tr("1 comment"), tr("%1 comments")), counted(references, tr("1 reference"), tr("%1 references")));
  a.accept = tr("Delete block");
  if (!ui::ask(&window_, a).accepted()) return;
  auto done = where->document->edit(tr("Delete Memory Block"), [&](edit::Editor& e) { return e.remove_block(name, model); });
  if (!done) refuse(tr("delete the block"), done.error());
}

void EditCommands::block_permissions() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::MemoryBlock* block = doc->listing().program().block_at(where->address);
  if (block == nullptr) return refuse(tr("No memory block here"));
  const std::string name = block->name;
  QString seed;
  if ((block->flags & program::MemoryBlock::Read) != 0) seed += QLatin1Char('r');
  if ((block->flags & program::MemoryBlock::Write) != 0) seed += QLatin1Char('w');
  if ((block->flags & program::MemoryBlock::Execute) != 0) seed += QLatin1Char('x');
  if ((block->flags & program::MemoryBlock::Volatile) != 0) seed += QLatin1Char('v');
  if ((block->flags & program::MemoryBlock::Artificial) != 0) seed += QLatin1Char('a');
  EditBox* box = make_box(*where, {tr("Permissions of %1"), {QString::fromStdString(name)}}, tr("Set"));
  if (box == nullptr) return;
  QLineEdit* field = box->add_line(tr("Letters"), seed);
  box->set_note(field, tr("r read, w write, x execute, v volatile, a artificial"));
  box->set_apply([=]() -> QString {
    std::uint8_t flags = 0;
    for (const QChar c : field->text().toLower()) {
      switch (c.unicode()) {
        case 'r': flags |= program::MemoryBlock::Read; break;
        case 'w': flags |= program::MemoryBlock::Write; break;
        case 'x': flags |= program::MemoryBlock::Execute; break;
        case 'v': flags |= program::MemoryBlock::Volatile; break;
        case 'a': flags |= program::MemoryBlock::Artificial; break;
        default: return tr("“%1” isn't one of r, w, x, v and a").arg(c);
      }
    }
    return refusal_text(doc->edit(tr("Change Memory Block"), [&](edit::Editor& e) { return e.set_block(name, std::nullopt, std::nullopt, flags); }));
  });
  box->open();
}

namespace {

QString no_such_reference_type(const QString& text) {
  return text.isEmpty() ? EditCommands::tr("Type what kind it is, as DATA or READ") : EditCommands::tr("“%1” isn't a type of reference").arg(text);
}

}  // namespace

void EditCommands::add_reference() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::Address from = where->address;
  const int op = where->constant_op;
  EditBox* box = make_box(*where, {tr("Add a reference from %1"), {shown_address(from)}}, tr("Add"));
  if (box == nullptr) return;
  QLineEdit* to = box->add_line(tr("To"), {});
  QLineEdit* type = box->add_line(tr("Type"), QStringLiteral("DATA"));
  QStringList types;
  for (const compat::IdEntry& e : doc->listing().program().profile().ref_types) types << QString::fromStdString(std::string(e.name));
  new Completions(type, types);
  box->set_apply([=]() -> EditBox::Refusal {
    const QString place = to->text().trimmed(), wanted = type->text().trimmed().toUpper();
    const std::optional<program::Address> target = doc->listing().find(place.toStdString());
    if (!target) return {no_such_place(place), to};
    if (!types.contains(wanted)) return {no_such_reference_type(type->text().trimmed()), type};
    return refusal_text(doc->edit(tr("Add Reference"), [&](edit::Editor& e) {
      return e.add_memory_reference(from, *target, e.ref_type(wanted.toStdString()), e.user_source(), op);
    }));
  });
  box->open();
}

// EditMemoryReferencePanel: the primary reference from here, or the first.
void EditCommands::edit_reference() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  listing::ListingModel& model = doc->listing();
  const program::Address from = where->address;
  const auto refs = model.references().from().find(from);
  if (refs == model.references().from().end() || refs->second.empty()) return refuse(tr("No references from here"));
  const auto primary = std::ranges::find_if(refs->second, &program::Reference::primary);
  const program::Reference chosen = primary != refs->second.end() ? *primary : refs->second.front();
  const QString type_name = QString::fromStdString(model.ref_type_name(chosen.type));
  EditBox* box = make_box(*where, {tr("Reference from %1"), {shown_address(from)}}, tr("Change"));
  if (box == nullptr) return;
  QLineEdit* to = box->add_line(tr("To"), shown_address(chosen.to));
  QLineEdit* type = box->add_line(tr("Type"), type_name);
  QStringList types;
  for (const compat::IdEntry& e : model.program().profile().ref_types) types << QString::fromStdString(std::string(e.name));
  new Completions(type, types);
  QCheckBox* primary_box = box->add_check(tr("Primary"), chosen.primary);
  box->set_apply([=]() -> EditBox::Refusal {
    const QString place = to->text().trimmed();
    const std::optional<program::Address> target = doc->listing().find(place.toStdString());
    if (!target) return {no_such_place(place), to};
    const std::string wanted = type->text().trimmed().toUpper().toStdString();
    if (!types.contains(QString::fromStdString(wanted))) return {no_such_reference_type(type->text().trimmed()), type};
    return refusal_text(doc->edit(tr("Edit Reference"), [&](edit::Editor& e) -> Result<void> {
      if (*target != chosen.to) {
        if (auto r = e.remove_reference(from, chosen.to, chosen.op); !r) return r;
        if (auto r = e.add_memory_reference(from, *target, e.ref_type(wanted), e.user_source(), chosen.op); !r) return r;
      } else if (wanted != type_name.toStdString()) {
        if (auto r = e.set_reference_type(from, chosen.to, chosen.op, e.ref_type(wanted)); !r) return r;
      }
      return e.set_reference_primary(from, *target, chosen.op, primary_box->isChecked());
    }));
  });
  box->open();
}

void EditCommands::remove_reference() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const program::Address from = where->address;
  const std::uint64_t before = where->document->commits();
  auto done = where->document->edit(tr("Remove References"), [&](edit::Editor& e) { return e.remove_references_from(from); });
  if (!done) return refuse(tr("remove the references"), done.error());
  if (where->document->commits() == before) refuse(tr("No reference starts here"));
}

void EditCommands::set_register_value() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  ListingView* view = window_.current_view();
  program::AddressSet selected;
  if (view != nullptr) selected = view->selection();
  if (selected.empty()) selected.add(where->address);
  const bool many = view != nullptr && !view->selection().empty();
  EditBox* box = make_box(*where, many ? EditBox::Title{tr("Set a register's value in the selection"), {}}
                                       : EditBox::Title{tr("Set a register's value at %1"), {shown_address(where->address)}}, tr("Set"));
  if (box == nullptr) return;
  const program::RegisterModel& registers = doc->listing().program().registers();
  // The register under the cursor, to start with.
  const QString token = view != nullptr && where->high == nullptr ? view->token_at_cursor() : QString();
  const QString seed = !token.isEmpty() && registers.find(token.toStdString()) != nullptr ? token : QString();
  QLineEdit* name = box->add_line(tr("Register"), seed);
  QLineEdit* value = box->add_line(tr("Value"), {});
  // Its value here now, until another's typed.
  const auto show_now = [=, at = selected.first()] {
    const listing::ListingModel& model = doc->listing();
    const program::Register* reg = model.program().registers().find(name->text().trimmed().toStdString());
    if (value->isModified()) return;
    const auto now = reg != nullptr ? model.register_context().value(*reg, at) : std::nullopt;
    const bool known = now && now->has_value();
    value->setText(known ? QStringLiteral("0x%1").arg(QString::fromStdString(now->unsigned_hex())) : QString());
    box->set_note(value, known ? tr("What it is here now; empty takes it away") : tr("Empty takes the value away"));
  };
  connect(name, &QLineEdit::textChanged, box, show_now);
  show_now();
  box->set_apply([=, this]() -> EditBox::Refusal {
    const QString text = value->text().trimmed();
    const std::string reg = name->text().trimmed().toStdString();
    if (reg.empty()) return {tr("Type a register's name"), name};
    if (doc->listing().program().registers().find(reg) == nullptr) return {tr("There's no register %1").arg(QString::fromStdString(reg)), name};
    bool ok = true;
    const std::optional<std::uint64_t> number = text.isEmpty() ? std::nullopt : std::optional<std::uint64_t>(text.toULongLong(&ok, 0));
    if (!ok) return {tr("That isn't a number"), value};
    auto done = doc->edit(tr("Set Register Value"), [&](edit::Editor& e) -> Result<void> {
      for (const auto& range : selected.ranges()) {
        if (auto r = e.set_register_value(reg, range.first, range.last, number); !r) return r;
      }
      return {};
    });
    // A context register over instructions (Ghidra refuses it, and so does this): the instructions
    // in the way cleared and disassembled again with it, as one step, if the user says.
    if (!done && done.error().code == Errc::Locked) return set_context_over_code(doc, reg, selected, number);
    return refusal_text(done);
  });
  box->open();
}

QString EditCommands::set_context_over_code(const std::shared_ptr<ProgramDocument>& doc, const std::string& reg, const program::AddressSet& where,
                                            std::optional<std::uint64_t> value, bool quiet) {
  listing::ListingModel& model = doc->listing();
  // The instructions in the way, whole.
  program::AddressSet code;
  std::vector<program::Address> starts;
  for (const auto& range : where.ranges()) {
    for (std::optional<program::Address> at = model.containing(range.first); at && !(range.last < *at); at = model.after(*at)) {
      if (!model.is_instruction(*at)) continue;
      starts.push_back(*at);
      code.add(*at, model.unit_end(*at));
    }
  }
  if (starts.empty()) return tr("Context register change conflicts with one or more instructions");
  // One step, so it isn't asked: it's done and said, with Undo.
  if (confirm_context_ && !confirm_context_(static_cast<int>(starts.size()))) return tr("Nothing was changed");
  program::AddressSet all = where;
  all.add(code);
  // As a ChangeSet, whose applier keeps the listing up to date between items: the context check
  // sees the code gone (one step all the same).
  changeset::ChangeSet cs;
  cs.label = tr("Set Register Value").toStdString();
  const auto item = [](std::string op, changeset::Value::Object fields) {
    changeset::Item i;
    i.op = std::move(op);
    i.fields = std::move(fields);
    return i;
  };
  for (const auto& range : code.ranges()) {
    cs.items.push_back(item("clear", {{"address", changeset::Value::text(range.first.str())}, {"end", changeset::Value::text(range.last.str())}}));
  }
  for (const auto& range : where.ranges()) {
    changeset::Value::Object f{{"address", changeset::Value::text(range.first.str())}, {"end", changeset::Value::text(range.last.str())}, {"register", changeset::Value::text(reg)}};
    if (value) f.emplace_back("value", changeset::Value::integer(static_cast<std::int64_t>(*value)));
    cs.items.push_back(item("register_value", std::move(f)));
  }
  // Disassembled again where they were, flowing on only inside what was cleared.
  changeset::Value::List within;
  for (const auto& range : all.ranges()) {
    within.push_back(changeset::Value::object({{"address", changeset::Value::text(range.first.str())}, {"end", changeset::Value::text(range.last.str())}}));
  }
  for (const program::Address& at : starts) {
    cs.items.push_back(item("disassemble", {{"address", changeset::Value::text(at.str())}, {"within", changeset::Value::list(within)}}));
  }
  auto done = doc->apply_changeset(cs);
  if (!done) return refusal_text(done);
  if (!quiet) {
    const int count = static_cast<int>(starts.size());
    const QString name = QString::fromStdString(reg);
    const QString with = value ? tr("%1 = %2").arg(name, *value < 10 ? QString::number(*value) : QStringLiteral("0x%1").arg(*value, 0, 16)) : tr("%1 cleared").arg(name);
    Note note;
    note.undo = undo_last(&window_, doc.get());
    notify(&window_, tr("Disassembled %n instruction(s) again with %1", nullptr, static_cast<int>(count)).arg(with), Tone::Success,
           std::move(note));
  }
  return {};
}

void EditCommands::set_thumb_for_function() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  listing::ListingModel& model = where->document->listing();
  const program::Function* f = model.function_containing(where->address);
  if (f == nullptr) return refuse(tr("Put the cursor in a function"));
  const program::Register* tmode = model.program().registers().find("TMode");
  if (tmode == nullptr) return refuse(tr("This language has no TMode register"));
  // The other mode from the entry's.
  std::uint64_t now = 0;
  if (const auto v = model.register_context().value(*tmode, f->entry)) now = v->unsigned_value();
  program::AddressSet body;
  for (const auto& [first, last] : f->body) body.add(first, last);
  const QString function = QString::fromStdString(model.symbols().name(*f->symbol));
  const QString said = set_context_over_code(where->document, "TMode", body, now == 0 ? 1 : 0, true);
  if (!said.isEmpty()) return say(said);
  Note note;
  note.undo = undo_last(&window_, where->document.get());
  notify(&window_, now == 0 ? tr("%1 is Thumb now").arg(function) : tr("%1 is ARM now").arg(function), Tone::Success, std::move(note));
}

namespace {

// convertToString, for each of the Convert actions. Java's scalars hold the value at its width.
std::string converted_text(Convert to, std::int64_t value, int bits) {
  const int width = bits > 0 && bits <= 64 ? bits : 64;
  const std::uint64_t mask = width == 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << width) - 1;
  const std::uint64_t raw = static_cast<std::uint64_t>(value) & mask;
  const bool negative = (raw >> (width - 1)) != 0;
  const std::int64_t as_signed = negative && width < 64 ? static_cast<std::int64_t>(raw | ~mask) : static_cast<std::int64_t>(raw);
  const QString upper = QString::number(static_cast<qulonglong>(raw), 16).toUpper();
  switch (to) {
    case Convert::Hex: return ("0x" + upper).toStdString();
    case Convert::SignedHex: {
      if (as_signed >= 0) return ("0x" + upper).toStdString();
      return ("-0x" + QString::number(static_cast<qulonglong>(0 - static_cast<std::uint64_t>(as_signed)), 16).toUpper()).toStdString();
    }
    case Convert::Decimal: return std::to_string(raw);
    case Convert::SignedDecimal: return std::to_string(as_signed);
    case Convert::Octal: return QString::number(static_cast<qulonglong>(raw), 8).toStdString() + "o";
    case Convert::Binary: return QString::number(static_cast<qulonglong>(raw), 2).rightJustified(width, QLatin1Char('0')).toStdString() + "b";
    case Convert::Float:
    case Convert::Double: return {};
    case Convert::Char: {
      // StringDataInstance.getCharRepresentation: quoted, escapes for what can't be shown.
      std::string text;
      for (int shift = width - 8; shift >= 0; shift -= 8) {
        const unsigned c = (raw >> shift) & 0xff;
        if (c >= 0x20 && c < 0x7f && c != '\\' && c != '\'') {
          text += static_cast<char>(c);
        } else {
          text += "\\x" + QString::number(c, 16).rightJustified(2, QLatin1Char('0')).toStdString();
        }
      }
      return width > 8 ? "\"" + text + "\"" : "'" + text + "'";
    }
  }
  return {};
}

// FormatSettingsDefinition's choices.
int format_choice(Convert to) {
  switch (to) {
    case Convert::Hex:
    case Convert::SignedHex: return 0;
    case Convert::Decimal:
    case Convert::SignedDecimal: return 1;
    case Convert::Binary: return 2;
    case Convert::Octal: return 3;
    case Convert::Char: return 4;
    case Convert::Float:
    case Convert::Double: return 0;
  }
  return 0;
}

// AbstractIntegerDataType.getOppositeSignednessDataType.
std::string opposite_signedness(const std::string& name) {
  static const std::map<std::string, std::string> kOpposites = {
      {"byte", "sbyte"}, {"word", "sword"}, {"dword", "sdword"}, {"qword", "sqword"}, {"uint", "int"}, {"ushort", "short"}, {"ulong", "long"}, {"ulonglong", "longlong"}};
  for (const auto& [unsigned_name, signed_name] : kOpposites) {
    if (name == unsigned_name) return signed_name;
    if (name == signed_name) return unsigned_name;
  }
  return {};
}

}  // namespace

void EditCommands::edit_equate() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (!where->constant) return refuse(tr("Set Equate names a constant: there's none under the cursor"));
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const std::int64_t value = *where->constant;
  const program::Address at = where->constant_at;
  const int op = where->constant_op;
  const std::uint64_t hash = where->constant_hash;
  // The one it has here, and those the value has anywhere.
  QString now;
  QStringList names;
  if (auto all = doc->listing().program().equates()) {
    for (const program::Equate& e : *all) {
      if (e.value != value) continue;
      names << QString::fromStdString(e.name);
      if (std::ranges::any_of(e.refs, [&](const program::EquateRef& r) { return r.address == at && (op >= 0 ? r.operand == op : r.hash == hash); })) now = names.back();
    }
  }
  // The number as it's written there, and its other reading.
  const int bits = where->constant_bits;
  const QString hex = QString::fromStdString(converted_text(value < 0 ? Convert::SignedHex : Convert::Hex, value, bits)).toLower();
  const QString decimal = QString::fromStdString(converted_text(value < 0 ? Convert::SignedDecimal : Convert::Decimal, value, bits));
  const bool in_decimal = where->constant_text == decimal && decimal != hex;
  const EditBox::Title title = now.isEmpty() ? EditBox::Title{tr("Set equate for %1"), {in_decimal ? decimal : hex}} : EditBox::Title{tr("Rename the equate %1 (%2)"), {now, in_decimal ? decimal : hex}};
  EditBox* box = make_box(*where, title, now.isEmpty() ? tr("Set") : tr("Rename"));
  if (box == nullptr) return;
  QLineEdit* field = box->add_line(tr("Name"), now);
  box->set_note(field, tr("%1 is %2").arg(in_decimal ? decimal : hex, in_decimal ? hex : decimal));
  new Completions(field, names, Completions::Takes::Anything);
  box->set_apply([=]() -> QString {
    const QString name = field->text().trimmed();
    if (name.isEmpty()) return now.isEmpty() ? tr("Type a name") : tr("Type a name; Remove Equate takes it away");
    if (name == now) return {};
    return refusal_text(doc->edit(tr("Set Equate"), [&](edit::Editor& e) { return e.set_equate(at, op, value, name.toStdString(), hash); }));
  });
  box->open();
}

// ThunkReferenceAddressDialog: what this function only goes on to.
void EditCommands::set_thunk() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (where->function == nullptr) return refuse(tr("Put the cursor in a function"));
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const std::int64_t id = where->function->symbol->id;
  const program::SymbolTable& symbols = doc->listing().symbols();
  // The one it goes on to now.
  QString seed;
  if (where->function->thunked) {
    if (const program::Symbol* target = symbols.find(*where->function->thunked)) seed = QString::fromStdString(symbols.path(*target));
  }
  EditBox* box = make_box(*where, {tr("Thunked function of %1"), {QString::fromStdString(symbols.name(*where->function->symbol))}}, tr("Set"));
  if (box == nullptr) return;
  QLineEdit* field = box->add_line(tr("Function"), seed);
  box->set_apply([=]() -> QString {
    const QString place = field->text().trimmed();
    if (place == seed && !seed.isEmpty()) return {};
    const std::optional<program::Address> to = doc->listing().find(place.toStdString());
    if (!to) return no_such_place(place);
    const program::Function* target = doc->listing().function_at(*to);
    if (target == nullptr) return tr("There's no function at %1").arg(shown_address(*to));
    const std::int64_t other = target->symbol->id;
    return refusal_text(doc->edit(tr("Set Thunked Function"), [&](edit::Editor& e) { return e.set_thunked_function(id, other); }));
  });
  box->open();
}

void EditCommands::revert_thunk() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (where->function == nullptr) return refuse(tr("Put the cursor in a function"));
  const std::int64_t id = where->function->symbol->id;
  const std::uint64_t before = where->document->commits();
  auto done = where->document->edit(tr("Revert Thunk Function"), [&](edit::Editor& e) { return e.set_thunked_function(id, std::nullopt); });
  if (!done) return refuse(tr("revert the thunk"), done.error());
  if (where->document->commits() == before) refuse(tr("The function isn't a thunk"));
}

void EditCommands::close_tabs_of(const std::shared_ptr<ProgramDocument>& document, bool ask) {
  const std::vector<MainWindow*> windows = window_.workspace().windows();
  for (MainWindow* window : windows) {
    std::vector<EditorTab*> closing;
    for (ProgramTab* tab : window->editor().tabs()) {
      if (tab->document() == document) closing.push_back(tab);
    }
    for (EditorTab* tab : closing) {
      if (ask) {
        window->close_tab(tab);
      } else {
        window->close_tab_unasked(tab);
      }
    }
  }
}

// LanguageProviderPlugin's Set Language, from the program's own tab, with a preview.
void EditCommands::set_language() {
  const std::shared_ptr<ProgramDocument> doc = window_.current_document();
  if (doc == nullptr || !doc->loaded()) return refuse(tr("Open a program first"));
  if (!window_.session().writable() || !doc->read_only_reason().isEmpty()) {
    return refuse_change(*doc);
  }
  auto services = import_services(doc->install_root(), &doc->program().profile());
  if (!services) return failed(tr("Couldn't change the language of %1").arg(doc->name()), services.error());
  const std::shared_ptr<const ImportServices> keep = *services;
  const auto chosen = choose_language(&window_, doc->program(), keep->languages);
  if (!chosen) return;
  if (const QString why = apply_language(doc, chosen->first, chosen->second); !why.isEmpty()) {
    notify_error(&window_, tr("Couldn't set the language of %1").arg(doc->name()), why);
  }
}

QString EditCommands::apply_language(const std::shared_ptr<ProgramDocument>& document, const std::string& language, const std::string& compiler) {
  ProjectSession& session = window_.session();
  if (!session.writable() || session.project() == nullptr) return tr("The project is read-only");
  if (!document->read_only_reason().isEmpty()) return refusal_text(tr("change %1").arg(document->name()), document->read_only_reason());
  const program::Program& p = document->program();
  if (language == p.language_id() && compiler == p.compiler_spec_id()) return {};
  // Saved first: the version from before is what Revert to Saved Version brings back.
  if (document->unsaved()) {
    if (auto saved = document->save(); !saved) return QString::fromStdString(saved.error().message);
  }
  const QString path = document->path();
  if (language == p.language_id()) {
    // Another compiler spec: Geryon's own, then saved and opened again under it.
    std::vector<std::string> notes;
    auto changed = document->edit(tr("Set Compiler Spec"), [&](edit::Editor& e) { return e.set_compiler_spec(compiler, document->listing(), &notes); });
    if (!changed) return refusal_text(changed);
    if (auto saved = document->save(); !saved) return QString::fromStdString(saved.error().message);
    close_tabs_of(document);
    const QString said = notes.empty() ? tr("%1 now has the %2 compiler spec").arg(path, QString::fromStdString(compiler))
                                       : tr("%1 now has the %2 compiler spec (%3)").arg(path, QString::fromStdString(compiler), QString::fromStdString(notes.front()));
    // Opened again once what held it has let go, read afresh.
    QTimer::singleShot(0, &window_, [this, path, said] {
      window_.workspace().forget_document(path);
      window_.open_program(path);
      say(said);
    });
    return {};
  }
  // Another language: ProgramDB.setLanguage natively, on the program closed, as
  // Ghidra's project tree does it. Its save replaces the version before, so that's kept first.
  if (auto kept = document->back_up(); !kept) return tr("Couldn't keep the version from before: %1").arg(QString::fromStdString(kept.error().message));
  auto services = import_services(document->install_root(), &p.profile());
  if (!services) return QString::fromStdString(services.error().message);
  const auto entry = session.project()->real_file(path.toStdString());
  if (!entry) return tr("%1 isn't in the project").arg(path);
  importer::SetLanguageRequest request;
  request.item_dir = entry->item.data_dir;
  request.name = entry->name;
  request.language = language;
  request.compiler = compiler;
  request.store = db::store_options(store_);
  request.unpack = db::unpack_options(store_);
  request.save = db::SaveOptions{.backup_dir = session.project()->backup_dir(*entry), .backups_kept = static_cast<int>(store_.get(db::keys::backups_kept))};
  const QString name = document->name();
  close_tabs_of(document);
  // Once what held it has let go: changed, then opened again, read afresh.
  QTimer::singleShot(0, &window_, [this, path, name, request, keep = *services] {
    window_.workspace().forget_document(path);
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const auto done = importer::set_language(keep->languages, *keep->profile, request);
    QApplication::restoreOverrideCursor();
    window_.open_program(path);
    if (!done) {
      notify_error(&window_, tr("Couldn't set the language of %1").arg(name),
                   tr("%1 is open again, and the version from before is kept.\n\n%2: %3").arg(name, path, QString::fromStdString(done.error().message)));
      return;
    }
    say(tr("%1 now has the language %2, %n instruction(s) disassembled again", nullptr, static_cast<int>(done->instructions)).arg(path, QString::fromStdString(done->language)));
  });
  return {};
}

bool EditCommands::run_ghidra_script(const fallback::GhidraScript& given, bool ask) {
  // Its own copy: the Scripts panel's list it may be from is read again as the project is handed
  // over.
  const fallback::GhidraScript script = given;
  const std::shared_ptr<ProgramDocument> doc = window_.current_document();
  if (doc == nullptr || !doc->loaded()) {
    refuse(tr("Open a program first: a Ghidra script runs on the program in front"));
    return false;
  }
  ProjectSession& session = window_.session();
  if (!session.writable() || session.project() == nullptr) {
    refuse(tr("The project is read-only: a Ghidra script can't run in it"));
    return false;
  }
  if (!doc->read_only_reason().isEmpty()) {
    refuse(refusal_text(tr("run a script on %1").arg(doc->name()), doc->read_only_reason()));
    return false;
  }
  const QString path = doc->path();
  GhidraScriptAnswers answers;
  if (ghidra_answers_) {
    answers = *ghidra_answers_;
  } else if (ask) {
    GhidraScriptDialog dialog(script, path, &window_);
    if (dialog.exec() != QDialog::Accepted) return false;
    answers = {dialog.args(), dialog.properties(), dialog.keep_changes()};
  }
  // Saved first, and the version from before kept: Ghidra's save deletes it.
  if (doc->unsaved()) {
    if (auto saved = doc->save(); !saved) {
      failed(tr("Couldn't save %1").arg(doc->name()), saved.error());
      return false;
    }
  }
  if (auto kept = doc->back_up(); !kept) {
    failed(tr("Couldn't keep the version of %1 from before").arg(doc->name()), kept.error());
    return false;
  }
  int before = -1;
  if (const auto entry = session.project()->real_file(path.toStdString())) {
    if (const std::vector<int> versions = session.project()->backups(*entry); !versions.empty()) before = versions.back();
  }
  fallback::ScriptRun run;
  run.project = session.project()->locator();
  run.program = path.toStdString();
  run.script = script.file;
  run.args = answers.args;
  run.properties = answers.properties;
  run.read_only = !answers.keep;
  // What the window had, for the script's currentAddress, currentSelection and currentHighlight.
  if (ListingView* view = window_.current_view(); view != nullptr && view->cursor_address().valid()) {
    run.address = program::ghidra_address_string(view->cursor_address());
    for (const program::AddressSet::Range& r : view->selection().ranges()) {
      run.selection.emplace_back(program::ghidra_address_string(r.first), program::ghidra_address_string(r.last));
    }
    if (const ProgramOverlays* overlays = view->overlays()) {
      for (const program::AddressSet::Range& r : overlays->highlight().ranges()) {
        run.highlight.emplace_back(program::ghidra_address_string(r.first), program::ghidra_address_string(r.last));
      }
    }
  }
  close_tabs_of(doc);
  FallbackJobs& jobs = window_.jobs();
  const QString title = QString::fromStdString(script.file.filename().string()) + tr(" (Ghidra)");
  const int id = jobs.run_script(run, tr("%1 on %2").arg(title, path));
  ScriptHost& host = window_.workspace().scripts();
  const int output = host.add_external_run(title, QString::fromStdString(script.file.string()), path, [&jobs, id] { jobs.cancel(id); });
  auto* watch = new QObject(this);
  const std::string name = script.file.stem().string();
  connect(&jobs, &FallbackJobs::log_appended, watch, [&host, id, output, name](int job, const QString& line) {
    if (job != id) return;
    // What the script printed, and what went wrong.
    const std::string text = line.toStdString();
    if (text.find(name + ".java> ") != std::string::npos || text.find(name + ".py> ") != std::string::npos) {
      host.external_output(output, QString::fromStdString(fallback::script_log_line(text, name)) + QLatin1Char('\n'), false);
    } else if (line.contains(QLatin1String("SCRIPT ERROR")) || line.contains(QLatin1String("Exception")) || line.contains(QLatin1String(" ERROR "))) {
      host.external_output(output, line + QLatin1Char('\n'), true);
    }
  });
  connect(&jobs, &FallbackJobs::job_finished, watch, [this, watch, id, output, &host, path, before, keep = answers.keep](int finished) {
    if (finished != id) return;
    watch->deleteLater();
    const FallbackJobs::Job* job = window_.jobs().job(id);
    const bool ok = job != nullptr && job->state == FallbackJobs::Job::State::Succeeded;
    const bool canceled = job != nullptr && job->state == FallbackJobs::Job::State::Canceled;
    host.end_external_run(output, ok ? ScriptRun::State::Succeeded : canceled ? ScriptRun::State::Canceled : ScriptRun::State::Failed,
                          job != nullptr ? job->status : QString());
    if (ok && keep && before >= 0) ghidra_runs_[path] = before;
    if (job != nullptr && window_.session().holds(job->request.project)) {
      window_.workspace().forget_document(path);
      window_.open_program(path);
    }
    say(ok ? (keep ? tr("The Ghidra script ran on %1: Revert Ghidra Script Run brings back the version from before").arg(path)
                   : tr("The Ghidra script ran on %1, read-only").arg(path))
           : tr("The Ghidra script didn't finish on %1: see Script Output").arg(path));
  });
  say(tr("Ghidra is running %1 on %2…").arg(title, path));
  return true;
}

void EditCommands::revert_ghidra_script() {
  const std::shared_ptr<ProgramDocument> doc = window_.current_document();
  if (doc == nullptr || !doc->loaded()) return refuse(tr("Open a program first"));
  const auto it = ghidra_runs_.find(doc->path());
  if (it == ghidra_runs_.end()) return refuse(tr("No Ghidra script has run on %1 here").arg(doc->path()));
  const int version = it->second;
  if (doc->unsaved()) {
    Ask a;
    a.kind = AskKind::Destructive;
    a.title = tr("Revert %1 to before the script?").arg(doc->name());
    a.body = tr("<b>%1</b> has changes that aren't saved. They're lost for good.").arg(doc->name().toHtmlEscaped());
    a.accept = tr("Revert and lose changes");
    if (!ui::ask(&window_, a).accepted()) return;
  }
  if (const QString why = revert_to_saved(doc, version); !why.isEmpty()) {
    return notify_error(&window_, tr("Couldn't bring back %1 from before the script").arg(doc->name()), why);
  }
  ghidra_runs_.erase(doc->path());
}

void EditCommands::ghidra_script_changes() {
  const std::shared_ptr<ProgramDocument> doc = window_.current_document();
  if (doc == nullptr || !doc->loaded()) return refuse(tr("Open a program first"));
  const auto it = ghidra_runs_.find(doc->path());
  if (it == ghidra_runs_.end()) return refuse(tr("No Ghidra script has run on %1 here").arg(doc->path()));
  window_.diff_against_backup(doc, it->second);
}

// The version a Save replaced, brought back as the program's next.
void EditCommands::revert_saved() {
  const std::shared_ptr<ProgramDocument> doc = window_.current_document();
  if (doc == nullptr || !doc->loaded()) return refuse(tr("Open a program first"));
  ProjectSession& session = window_.session();
  if (!session.writable() || session.project() == nullptr) return refuse(tr("The project is read-only"));
  const auto entry = session.project()->real_file(doc->path().toStdString());
  if (!entry) return refuse(tr("%1 isn't a file of the project").arg(doc->path()));
  const std::vector<int> versions = session.project()->backups(*entry);
  if (versions.empty()) return refuse(tr("No saved version of %1 is kept").arg(doc->path()));
  // A picker, newest first; with unsaved changes it's red, as they go for good. The version saved
  // now is kept, so another revert can come back to it.
  Picker k;
  k.kind = doc->unsaved() ? AskKind::Destructive : AskKind::Warning;
  k.title = tr("Revert %1 to which saved version?").arg(doc->name());
  k.body = doc->unsaved() ? tr("<b>%1</b> has unsaved changes: they're lost.").arg(doc->name().toHtmlEscaped()) : QString();
  k.icon = "rotate-ccw";
  k.columns = {{tr("Version")}, {tr("Saved")}};
  k.accept = doc->unsaved() ? tr("Revert and lose changes") : tr("Revert");
  k.note = tr("The version saved now is kept, so you can come back to it.");
  std::vector<int> newest_first(versions.rbegin(), versions.rend());
  for (const int v : newest_first) {
    const std::filesystem::path file = session.project()->backup_dir(*entry) / ("db." + std::to_string(v) + ".gbf");
    std::error_code ec;
    const auto when = std::filesystem::last_write_time(file, ec);
    const QDateTime stamp = ec ? QDateTime() : QDateTime::fromSecsSinceEpoch(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::clock_cast<std::chrono::system_clock>(when).time_since_epoch()).count());
    PickerRow row;
    row.cells = {tr("Version %1").arg(v), date_text(stamp)};
    k.rows.push_back(std::move(row));
  }
  const std::optional<PickedRow> picked = pick_in_dialog(&window_, k);
  if (!picked) return;
  const int version = newest_first[static_cast<std::size_t>(picked->row)];
  if (const QString why = revert_to_saved(doc, version); !why.isEmpty()) notify_error(&window_, tr("Couldn't revert %1 to version %2").arg(doc->name()).arg(version), why);
}

QString EditCommands::revert_to_saved(const std::shared_ptr<ProgramDocument>& document, int version) {
  ProjectSession& session = window_.session();
  if (!session.writable() || session.writable_project() == nullptr) return tr("The project is read-only");
  if (!session.files_held().isEmpty()) return plain_cause(session.files_held());  // the archive reads its files
  const QString path = document->path();
  const auto entry = session.project()->real_file(path.toStdString());
  if (!entry) return tr("%1 isn't a file of the project").arg(path);
  // Nothing's closed unless that version is kept to bring back.
  if (const std::vector<int> kept = session.project()->backups(*entry); std::ranges::find(kept, version) == kept.end()) {
    return tr("No version %1 of %2 is kept").arg(version).arg(path);
  }
  // The callers have said what's unsaved is lost: closed without asking again.
  document->discard_recovery();
  close_tabs_of(document, false);
  const Result<void> restored = session.writable_project()->restore_backup(*entry, version);
  if (restored) session.touched();
  // Opened again either way: as it was at that version, or as it was saved.
  QTimer::singleShot(0, &window_, [this, path, version, done = restored.has_value()] {
    window_.workspace().forget_document(path);
    window_.open_program(path);
    if (done) notify(&window_, tr("%1 is back as it was at version %2").arg(QFileInfo(path).fileName()).arg(version), Tone::Success);
  });
  if (!restored) return QString::fromStdString(restored.error().message);
  return {};
}

// An older program reads as it is, and the first edit offers to bring it up to date. Ghidra does
// that by opening it, with the project handed over meanwhile.
void EditCommands::upgrade(const std::shared_ptr<ProgramDocument>& document) {
  ProjectSession& session = window_.session();
  if (!session.writable()) return refuse_change(*document);
  Ask a;
  a.title = tr("Upgrade %1 so it can be changed?").arg(document->name());
  a.body = tr("It was saved by an older version (%1). A backup of it is kept. The edit you started isn't made: do it again once it reopens.")
               .arg(document->read_only_reason().toHtmlEscaped());
  a.accept = tr("Upgrade");
  if (!ui::ask(&window_, a).accepted()) return;
  if (auto kept = document->back_up(); !kept) return failed(tr("Couldn't keep a backup of %1").arg(document->name()), kept.error());
  const QString path = document->path();
  if (session.project() == nullptr) return;
  // Only its language's version is older: disassembled again under the installed
  // version natively, as Set Language does it.
  const program::Program& p = document->program();
  if (db::write_gate(p.db(), p.profile()).verdict == db::WriteGate::Verdict::Writable) {
    auto services = import_services(document->install_root(), &p.profile());
    if (!services) return failed(tr("Couldn't upgrade %1").arg(document->name()), services.error());
    const auto entry = session.project()->real_file(path.toStdString());
    if (!entry) return refuse(tr("%1 isn't in the project").arg(path));
    importer::SetLanguageRequest request;
    request.item_dir = entry->item.data_dir;
    request.name = entry->name;
    request.language = p.language_id();
    request.compiler = p.compiler_spec_id();
    request.store = db::store_options(store_);
    request.unpack = db::unpack_options(store_);
    request.save = db::SaveOptions{.backup_dir = session.project()->backup_dir(*entry), .backups_kept = static_cast<int>(store_.get(db::keys::backups_kept))};
    close_tabs_of(document);
    QTimer::singleShot(0, &window_, [this, path, request, keep = *services] {
      window_.workspace().forget_document(path);
      QApplication::setOverrideCursor(Qt::WaitCursor);
      const auto done = importer::set_language(keep->languages, *keep->profile, request);
      QApplication::restoreOverrideCursor();
      window_.open_program(path);
      if (!done) return failed(tr("Couldn't upgrade %1").arg(path), done.error());
      say(tr("%1 is upgraded to its language's installed version").arg(path));
    });
    return;
  }
  // Its database is older too: Ghidra's upgrade, which does both. What's open has to go first:
  // Ghidra is about to replace it.
  if (ProgramTab* tab = window_.editor().current_tab(); tab != nullptr && tab->document() == document) window_.close_tab(tab);
  FallbackJobs& jobs = window_.jobs();
  const int id = jobs.upgrade_program(path.toStdString(), session.project()->locator());
  auto* watch = new QObject(this);
  connect(&jobs, &FallbackJobs::job_finished, watch, [this, watch, id, path](int finished) {
    if (finished != id) return;
    watch->deleteLater();
    const FallbackJobs::Job* job = window_.jobs().job(id);
    if (job != nullptr && job->state == FallbackJobs::Job::State::Succeeded) {
      // Its project may have closed meanwhile.
      if (window_.session().holds(job->request.project)) window_.open_program(path);
    } else {
      notify_failure(&window_, tr("Couldn't upgrade %1").arg(path), tr("The Tasks panel has what Ghidra said."), {}, {}, false);
    }
  });
}

// OverridePrototypeAction: what this call is taken to be calling, whatever it does call.
void EditCommands::override_signature() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  listing::ListingModel& model = doc->listing();
  const program::Address at = where->address;
  const program::Function* function = where->function != nullptr ? where->function : model.function_containing(at);
  const std::optional<std::string> flow = model.flow_type_at(at);
  if (function == nullptr || !flow || !program::flow_type_info(*flow).call) return refuse(tr("Put the cursor on a call in a function"));
  auto editor = doc->editor();
  if (!editor) return refuse(tr("override the signature"), editor.error());
  QString seed = QStringLiteral("void called(void)");
  if (const auto refs = model.references().from().find(at); refs != model.references().from().end()) {
    for (const program::Reference& ref : refs->second) {
      const program::Function* callee = model.function_at(ref.to);
      if (callee == nullptr || !program::flow_type_info(model.ref_type_name(ref.type)).call) continue;
      if (auto known = (*editor)->function_edit(callee->symbol->id)) seed = QString::fromStdString((*editor)->signature_text(*known));
      break;
    }
  }
  const std::int64_t id = function->symbol->id;
  // The override in force, under the callee's name: the definition a label in the function's
  // "override" namespace names (DataTypeSymbol.readSymbol).
  const program::SymbolTable& symbols = model.symbols();
  for (const Stored& label : model.symbols_at(at)) {
    const program::Symbol* s = symbols.find(label.id);
    const program::Symbol* space = s != nullptr ? symbols.find(symbols.parent_namespace(*s)) : nullptr;
    if (space == nullptr || symbols.name(*space) != "override" || symbols.parent_namespace(*space) != id || !label.name.starts_with("prt")) continue;
    const std::string type = "dt_" + label.name.substr(label.name.rfind('_') + 1);
    const auto all = model.types().all();
    const auto held = std::ranges::find_if(all, [&](const program::DataTypeRecord& t) { return t.name == type && model.types().category_path(t.category) == "/auto_proto"; });
    if (held == all.end()) continue;
    auto definition = (*editor)->definition_edit((*held).id);
    if (!definition) continue;
    definition->name = seed.section(QLatin1Char('('), 0, 0).section(QLatin1Char(' '), -1).toStdString();
    seed = QString::fromStdString((*editor)->signature_text(*definition));
  }
  EditBox* box = make_box(*where, {tr("Override signature at %1"), {shown_address(at)}}, tr("Override"));
  if (box == nullptr) return;
  box->set_width(EditBox::kWide);
  QLineEdit* field = box->add_line({}, seed);
  box->set_apply([=, e = *editor]() -> QString {
    edit::FunctionEdit signature;
    if (auto parsed = e->parse_signature(signature, field->text().trimmed().toStdString()); !parsed) return refusal_text(parsed);
    return refusal_text(doc->edit(tr("Override Signature"), [&](edit::Editor& ed) { return ed.write_call_override(id, at, signature); }));
  });
  box->open();
}

void EditCommands::remove_override() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::Function* function = where->function != nullptr ? where->function : doc->listing().function_containing(where->address);
  if (function == nullptr) return refuse(tr("Put the cursor on a call in a function"));
  const std::int64_t id = function->symbol->id;
  const program::Address at = where->address;
  const std::uint64_t before = doc->commits();
  auto done = doc->edit(tr("Remove Signature Override"), [&](edit::Editor& e) -> Result<void> {
    auto gone = e.remove_call_override(id, at);
    if (!gone) return std::unexpected(gone.error());
    return {};
  });
  if (!done) return refuse(tr("remove the signature override"), done.error());
  if (doc->commits() == before) refuse(tr("No signature is overridden here"));
}

namespace {

/// A settings dialog's edits as ChangeSet items: `make` gives each its op and target fields.
QJsonArray setting_items(const std::vector<SettingsDialog::Edit>& edits, const std::function<QJsonObject()>& make) {
  QJsonArray items;
  for (const SettingsDialog::Edit& e : edits) {
    QJsonObject item = make();
    item.insert(QStringLiteral("name"), QString::fromStdString(e.key));
    if (e.value) {
      if (const auto* n = std::get_if<std::int64_t>(&*e.value)) {
        item.insert(QStringLiteral("value"), static_cast<qint64>(*n));
      } else {
        item.insert(QStringLiteral("value"), QString::fromStdString(std::get<std::string>(*e.value)));
      }
    }
    items.append(item);
  }
  return items;
}

QString address_text(program::Address a) { return QString::fromStdString(program::ghidra_address_string(a)); }

}  // namespace

void EditCommands::data_settings() {
  ListingView* view = window_.current_view();
  if (view == nullptr) return;
  const std::shared_ptr<ProgramDocument> doc = window_.current_document();
  if (doc == nullptr) return;
  if (!doc->read_only_reason().isEmpty()) return refuse_change(*doc);
  listing::ListingModel& model = doc->listing();
  const program::DataTypeManager& types = model.types();
  const program::DataSettings& settings = model.data_settings();
  using Level = program::DataSettings::Level;
  const auto apply = [&](const QString& label, const QJsonArray& items) {
    if (items.isEmpty()) return;
    const QJsonObject set{{QStringLiteral("changeset"), 1}, {QStringLiteral("label"), label}, {QStringLiteral("items"), items}};
    auto changes = changeset::from_json(QJsonDocument(set).toJson(QJsonDocument::Compact).toStdString());
    if (!changes) return refuse(tr("change the data settings"), changes.error());
    if (auto done = doc->apply_changeset(*changes); !done) refuse(tr("change the data settings"), done.error());
  };
  // A selection that isn't one data item's bytes: what the selected data have in common.
  const program::AddressSet selected = view->selection();
  const auto at_cursor = view->data_at_cursor();
  bool one = false;
  if (at_cursor && !selected.empty()) {
    const auto unit = model.data_unit(at_cursor->first, at_cursor->second);
    one = unit && selected.ranges().size() == 1 && selected.ranges().front().first == unit->address &&
          selected.ranges().front().last.offset == unit->address.offset + static_cast<std::uint64_t>(std::max(unit->length, 1)) - 1;
  }
  if (!selected.empty() && !one) {
    std::vector<listing::ListingModel::DataUnit> items;
    for (const auto& [first, last] : selected.ranges()) {
      for (const listing::ListingModel::DefinedUnit& u : model.defined_units(first, last)) {
        if (u.instruction) continue;
        if (auto unit = model.data_unit(u.first, {})) items.push_back(*unit);
      }
    }
    if (items.empty()) return refuse(tr("There's no data in the selection"));
    // removeMissingDefinitions: the first item's settings that every other has too.
    std::vector<program::SettingDefinition> common = program::instance_settings_definitions(types, items.front().type);
    for (std::size_t i = 1; i < items.size() && !common.empty(); ++i) {
      const auto theirs = program::instance_settings_definitions(types, items[i].type);
      std::erase_if(common, [&](const program::SettingDefinition& d) {
        return std::ranges::none_of(theirs, [&](const program::SettingDefinition& t) { return t.key == d.key; });
      });
    }
    if (common.empty()) return refuse(tr("The data selected has no setting in common"));
    std::vector<SettingsDialog::Row> rows = SettingsDialog::rows_for(types, settings, common, Level::Instance, items.front().settings_address,
                                                                     items.front().component_key, items.front().type);
    for (std::size_t r = 0; r < rows.size(); ++r) {
      for (std::size_t i = 1; i < items.size(); ++i) {
        const auto other = SettingsDialog::rows_for(types, settings, {rows[r].definition}, Level::Instance, items[i].settings_address, items[i].component_key,
                                                    items[i].type);
        const SettingsDialog::Row& o = other.front();
        rows[r].here = rows[r].here || o.here;
        const program::SettingDefinition& d = rows[r].definition;
        const bool same = d.kind == program::SettingDefinition::Kind::Text || d.kind == program::SettingDefinition::Kind::Charset
                              ? o.text.value_or(d.default_text) == rows[r].text.value_or(d.default_text)
                              : d.read(o.number) == d.read(rows[r].number);
        if (!same) rows[r].mixed = true;
      }
    }
    SettingsDialog dialog(tr("Settings of the selected data"), std::move(rows), view);
    {
      const auto bytes = charset_preview_bytes(model, items.front().address, items.front().length > 0 ? std::optional<int>(items.front().length) : std::nullopt,
                                               store_.get(keys::strings_charset_picker_bytes));
      dialog.set_charset_preview(bytes, model.program().big_endian(), tr("The first item's %n byte(s) at %1", nullptr, static_cast<int>(bytes.size()))
                                                                                    .arg(QString::fromStdString(program::ghidra_address_string(items.front().address))));
    }
    if (dialog.exec() != QDialog::Accepted) return;
    QJsonArray all;
    for (const listing::ListingModel::DataUnit& u : items) {
      for (const QJsonValue v : setting_items(dialog.edits(), [&] {
             return QJsonObject{{QStringLiteral("op"), QStringLiteral("data_setting")}, {QStringLiteral("address"), address_text(u.address)}};
           })) {
        all.append(v);
      }
    }
    return apply(tr("Common Settings for Selected Data"), all);
  }
  if (!at_cursor) return refuse(tr("Put the cursor on data"));
  const auto unit = model.data_unit(at_cursor->first, at_cursor->second);
  if (!unit) return refuse(tr("Put the cursor on data"));
  const std::vector<program::SettingDefinition> defs = program::instance_settings_definitions(types, unit->type);
  if (defs.empty()) return refuse(tr("That data has no settings"));
  std::vector<SettingsDialog::Row> rows = SettingsDialog::rows_for(types, settings, defs, Level::Instance, unit->settings_address, unit->component_key, unit->type);
  // "Settings of the <base name> at <address>": an array's element's name.
  std::int64_t base = unit->type;
  for (int depth = 0; depth < 64; ++depth) {
    const program::DataTypeRecord* r = types.find(types.typedef_base(base));
    if (r == nullptr || r->kind != program::TypeKind::Array) break;
    base = r->target;
  }
  SettingsDialog dialog(tr("Settings of the %1 at %2").arg(QString::fromStdString(types.name(base)), address_text(unit->address)), std::move(rows), view);
  {
    const auto bytes =
        charset_preview_bytes(model, unit->address, unit->length > 0 ? std::optional<int>(unit->length) : std::nullopt, store_.get(keys::strings_charset_picker_bytes));
    dialog.set_charset_preview(bytes, model.program().big_endian(), charset_preview_what(bytes.size(), unit->address));
  }
  if (dialog.exec() != QDialog::Accepted) return;
  QJsonArray path;
  for (const int i : at_cursor->second) path.append(i);
  apply(tr("%1 Settings at %2").arg(QString::fromStdString(types.name(base)), address_text(unit->address)), setting_items(dialog.edits(), [&] {
          QJsonObject o{{QStringLiteral("op"), QStringLiteral("data_setting")}, {QStringLiteral("address"), address_text(at_cursor->first)}};
          if (!path.isEmpty()) o.insert(QStringLiteral("path"), path);
          return o;
        }));
}

void EditCommands::choose_charset() {
  ListingView* view = window_.current_view();
  if (view == nullptr) return;
  const std::shared_ptr<ProgramDocument> doc = window_.current_document();
  if (doc == nullptr) return;
  if (!doc->read_only_reason().isEmpty()) return refuse_change(*doc);
  listing::ListingModel& model = doc->listing();
  const auto at = view->data_at_cursor();
  const auto unit = at ? model.data_unit(at->first, at->second) : std::nullopt;
  if (!unit) return refuse(tr("Put the cursor on a string"));
  const std::vector<program::SettingDefinition> defs = program::instance_settings_definitions(model.types(), unit->type);
  const auto def = std::ranges::find(defs, program::SettingDefinition::Kind::Charset, &program::SettingDefinition::kind);
  if (def == defs.end()) return refuse(tr("%1 has no Charset setting").arg(QString::fromStdString(model.types().name(unit->type))));
  const std::vector<SettingsDialog::Row> rows = SettingsDialog::rows_for(model.types(), model.data_settings(), {*def}, program::DataSettings::Level::Instance,
                                                                         unit->settings_address, unit->component_key, unit->type);
  const std::string now = rows.front().text.value_or(def->default_text);
  const auto bytes =
      charset_preview_bytes(model, unit->address, unit->length > 0 ? std::optional<int>(unit->length) : std::nullopt, store_.get(keys::strings_charset_picker_bytes));
  if (bytes.empty()) return refuse(tr("There are no bytes there to read"));
  const std::optional<std::string> picked =
      pick_charset(view, bytes, model.program().big_endian(), tr("Read the string at %1 as which charset?").arg(address_text(unit->address)), now);
  if (!picked || *picked == now) return;
  const std::vector<std::string> got{*picked};
  QJsonObject item{{QStringLiteral("op"), QStringLiteral("data_setting")},
                   {QStringLiteral("address"), address_text(at->first)},
                   {QStringLiteral("name"), QString::fromStdString(def->key)},
                   {QStringLiteral("value"), QString::fromStdString(got.front())}};
  QJsonArray path;
  for (const int i : at->second) path.append(i);
  if (!path.isEmpty()) item.insert(QStringLiteral("path"), path);
  const QString label = tr("Charset: %1").arg(QString::fromStdString(got.front()));
  const QJsonObject set{{QStringLiteral("changeset"), 1}, {QStringLiteral("label"), label}, {QStringLiteral("items"), QJsonArray{item}}};
  auto changes = changeset::from_json(QJsonDocument(set).toJson(QJsonDocument::Compact).toStdString());
  if (!changes) return refuse(tr("change the character set"), changes.error());
  if (auto done = doc->apply_changeset(*changes); !done) return refuse(tr("change the character set"), done.error());
  say(tr("The data at %1 is read as %2").arg(address_text(unit->address), QString::fromStdString(got.front())));
}

void EditCommands::data_default_settings() {
  ListingView* view = window_.current_view();
  if (view == nullptr) return;
  const std::shared_ptr<ProgramDocument> doc = window_.current_document();
  if (doc == nullptr) return;
  if (!doc->read_only_reason().isEmpty()) return refuse_change(*doc);
  listing::ListingModel& model = doc->listing();
  const program::DataTypeManager& types = model.types();
  const auto at_cursor = view->data_at_cursor();
  if (!at_cursor) return refuse(tr("Put the cursor on data"));
  const auto unit = model.data_unit(at_cursor->first, at_cursor->second);
  if (!unit) return refuse(tr("Put the cursor on data"));
  using Level = program::DataSettings::Level;
  QString title, asked;  // the step's name, and the dialog's title
  std::vector<SettingsDialog::Row> rows;
  std::function<QJsonObject()> target;
  if (unit->parent_composite) {
    // DataTypeSettingsDialog(dtc): the component's defaults, its type's settings less the
    // TypeDef ones.
    const auto defs = program::instance_settings_definitions(types, unit->type);
    if (defs.empty()) return refuse(tr("That field has no settings"));
    const program::DataTypeRecord* parent = types.find(*unit->parent_composite);
    std::string field;
    if (parent != nullptr) {
      for (const program::TypeComponent& c : parent->components) {
        if (c.ordinal == unit->ordinal && c.name) field = *c.name;
      }
    }
    if (field.empty()) field = "field" + std::to_string(unit->ordinal);
    title = tr("Default %1 Settings (%2.%3)")
                .arg(QString::fromStdString(types.name(unit->type)), QString::fromStdString(types.display_name(*unit->parent_composite)), QString::fromStdString(field));
    asked = tr("Default settings of %1.%2").arg(QString::fromStdString(types.display_name(*unit->parent_composite)), QString::fromStdString(field));
    rows = SettingsDialog::rows_for(types, model.data_settings(), defs, Level::Component, {}, unit->component_key, unit->type);
    const std::string owner = types.path(*unit->parent_composite);
    const int ordinal = unit->ordinal;
    target = [owner, ordinal] {
      return QJsonObject{{QStringLiteral("op"), QStringLiteral("type_setting")}, {QStringLiteral("type"), QString::fromStdString(owner)}, {QStringLiteral("ordinal"), ordinal}};
    };
  } else {
    // DataTypeSettingsDialog(dt, dt.getSettingsDefinitions()): all its settings.
    const auto defs = program::settings_definitions(types, unit->type);
    const program::DataTypeRecord* t = types.find(types.typedef_base(unit->type));
    if (defs.empty() || (t != nullptr && (t->kind == program::TypeKind::Composite || t->kind == program::TypeKind::FunctionDef))) {
      return refuse(tr("That data's type has no settings"));
    }
    title = tr("Default %1 Settings").arg(QString::fromStdString(types.name(unit->type)));
    asked = tr("Default settings of %1").arg(QString::fromStdString(types.name(unit->type)));
    rows = SettingsDialog::rows_for(types, model.data_settings(), defs, Level::Type, {}, 0, unit->type);
    const std::string path = unit->type == 0 ? std::string("undefined") : types.path(unit->type);
    target = [path] { return QJsonObject{{QStringLiteral("op"), QStringLiteral("type_setting")}, {QStringLiteral("type"), QString::fromStdString(path)}}; };
  }
  SettingsDialog dialog(asked, std::move(rows), view);
  if (dialog.exec() != QDialog::Accepted) return;
  const QJsonArray items = setting_items(dialog.edits(), target);
  if (items.isEmpty()) return;
  const QJsonObject set{{QStringLiteral("changeset"), 1}, {QStringLiteral("label"), title}, {QStringLiteral("items"), items}};
  auto changes = changeset::from_json(QJsonDocument(set).toJson(QJsonDocument::Compact).toStdString());
  if (!changes) return refuse(tr("change the default settings"), changes.error());
  if (auto done = doc->apply_changeset(*changes); !done) refuse(tr("change the default settings"), done.error());
}

// ConvertCommand: an operand takes an equate named for the number, data a format setting.
void EditCommands::convert(Convert to) {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  listing::ListingModel& model = doc->listing();
  const program::Address a = where->address;
  if (const std::optional<std::string> type = model.data_type_at(a); type && !model.is_instruction(a)) {
    if (to == Convert::SignedHex) return refuse(tr("Data can't be shown as signed hex"));
    // ConvertToFloatAction and ConvertToDoubleAction: operands only.
    if (to == Convert::Float || to == Convert::Double) return refuse(tr("Data can't be converted to a float; set its data type instead"));
    const int choice = format_choice(to);
    const bool wants_signed = to == Convert::SignedDecimal, wants_unsigned = to == Convert::Decimal;
    const std::string opposite = opposite_signedness(*type);
    if (opposite.empty()) return refuse(tr("That data isn't a number"));
    const bool is_signed = type->starts_with("s") || type->rfind("int", 0) == 0 || *type == "long" || *type == "longlong";
    const auto done = doc->edit(tr("Convert"), [&](edit::Editor& e) -> Result<void> {
      if ((wants_signed && !is_signed) || (wants_unsigned && is_signed)) {
        auto spec = e.parse_type(opposite);
        if (!spec) return std::unexpected(spec.error());
        if (auto r = e.create_data(a, *spec, model, true); !r) return r;
      }
      // FormatSettingsDefinition.DEF: hex is what numbers are by default.
      return e.set_data_setting(a, "format", choice == 0 ? std::nullopt : std::optional<std::int64_t>(choice));
    });
    if (!done) refuse(tr("convert the number"), done.error());
    return;
  }
  if (!where->constant) return refuse(tr("Put the cursor on a number"));
  const std::int64_t value = *where->constant;
  const program::Address at = where->constant_at;
  const int op = where->constant_op;
  const std::uint64_t hash = where->constant_hash;
  std::string name;
  if (to == Convert::Float || to == Convert::Double) {
    // FloatFormat.round(decodeBigFloat(scalar)): the data organization's float or double size.
    const compat::DataOrganization& org = model.types().organization();
    const int bytes = to == Convert::Float ? org.float_size : org.double_size;
    const auto text = program::float_round_text(static_cast<std::uint64_t>(value), bytes);
    if (!text) return refuse(to == Convert::Float ? tr("That number isn't a finite float") : tr("That number isn't a finite double"));
    name = *text;
  } else {
    name = converted_text(to, value, where->constant_bits);
  }
  const bool hex = to == Convert::Hex || to == Convert::SignedHex;
  const bool signed_choice = to == Convert::SignedHex || to == Convert::SignedDecimal;
  const bool plain = hex && (value >= 0 || signed_choice == where->constant_signed);
  auto done = doc->edit(tr("Convert"), [&](edit::Editor& e) -> Result<void> {
    auto all = model.program().equates();
    if (!all) return std::unexpected(all.error());
    for (const program::Equate& known : *all) {
      if (known.name == name && known.value != value) {
        return fail(Errc::InvalidArgument, "Couldn't convert to " + name + ". Equate named " + name + " already exists with value of " + std::to_string(known.value) + ".");
      }
    }
    // What's there for this number goes first, and hex is what numbers are by default.
    if (op >= 0 || hash != 0) {
      const std::optional<std::uint64_t> by_hash = op < 0 ? std::optional(hash) : std::nullopt;
      if (auto r = e.remove_equate_reference(at, op, by_hash); !r) return std::unexpected(r.error());
    }
    if (plain) return {};
    return e.set_equate(at, op, value, name, hash);
  });
  if (!done) refuse(tr("convert the number"), done.error());
}

void EditCommands::remove_equate() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (!where->constant) return refuse(tr("Put the cursor on a number"));
  const program::Address at = where->constant_at;
  const int op = where->constant_op;
  const std::optional<std::uint64_t> hash = op < 0 ? std::optional(where->constant_hash) : std::nullopt;
  bool removed = false;
  auto done = where->document->edit(tr("Remove Equate"), [&](edit::Editor& e) -> Result<void> {
    auto gone = e.remove_equate_reference(at, op, hash);
    if (!gone) return std::unexpected(gone.error());
    removed = *gone;
    return {};
  });
  if (!done) return refuse(tr("remove the equate"), done.error());
  if (!removed) refuse(tr("No equate here"));
}

void EditCommands::isolate_variable() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (where->high_symbol == nullptr || where->high_varnode < 0) return refuse(tr("Put the cursor on a use of a variable in the decompiler"));
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const std::int64_t function = where->function->symbol->id;
  const std::shared_ptr<const decomp::DecodedFunction> high = where->high;
  const decomp::HighSymbol symbol = *where->high_symbol;
  const int varnode = where->high_varnode;
  EditBox* box = make_box(*where, {tr("Split %1 out as a new variable"), {QString::fromStdString(symbol.name)}}, tr("Split out"));
  if (box == nullptr) return;
  QLineEdit* field = box->add_line(tr("Name"), QString::fromStdString(symbol.name));
  box->set_apply([=]() -> QString {
    const std::string name = field->text().trimmed().toStdString();
    return refusal_text(doc->edit(tr("Name New Variable"), [&](edit::Editor& e) { return e.isolate_high_variable(function, *high, symbol, varnode, name, e.user_source()); }));
  });
  box->open();
}

void EditCommands::commit_parameters() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (where->function == nullptr || where->high == nullptr) return refuse(tr("This comes from the decompiler: open it on a function first"));
  const std::int64_t function = where->function->symbol->id;
  const std::shared_ptr<const decomp::DecodedFunction> high = where->high;
  auto done = where->document->edit(tr("Commit Params/Return"), [&](edit::Editor& e) { return e.commit_high_parameters(function, *high); });
  if (!done) refuse(tr("commit the parameters and return"), done.error());
}

void EditCommands::commit_locals() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (where->function == nullptr || where->high == nullptr) return refuse(tr("This comes from the decompiler: open it on a function first"));
  const std::int64_t function = where->function->symbol->id;
  const std::shared_ptr<const decomp::DecodedFunction> high = where->high;
  auto done = where->document->edit(tr("Commit Local Names"), [&](edit::Editor& e) { return e.commit_high_locals(function, *high, e.user_source()); });
  if (!done) refuse(tr("commit the local names"), done.error());
}

void EditCommands::create_function() {
  if (const auto brought = make_function()) {
    if (const auto doc = document()) {
      if (auto analyzed = doc->analyze_changes(*brought); !analyzed) refuse(tr("analyze the new function"), analyzed.error());
    }
  }
}

std::optional<db::Changes> EditCommands::make_function() {
  const std::optional<Spot> where = spot();
  if (!where) return std::nullopt;
  const program::Address entry = where->address;
  if (where->document->listing().function_at(entry) != nullptr) {
    refuse(tr("There's a function here already"));
    return std::nullopt;
  }
  listing::ListingModel& model = where->document->listing();
  auto done = where->document->edit(tr("Create Function"), [&](edit::Editor& e) -> Result<void> {
    auto made = analysis::create_function_in_step(e, model, entry);
    if (!made) return std::unexpected(made.error());
    return {};
  });
  if (!done) {
    refuse(tr("create the function"), done.error());
    return std::nullopt;
  }
  return where->document->last_changes();
}

void EditCommands::edit_signature() {
  std::optional<Spot> where = spot();
  if (!where) return;
  // F on code with no function makes one, as Ghidra's does, and carries on to its signature.
  std::optional<db::Changes> brought;
  if (where->function == nullptr) {
    if (EditBox::bring_back(&window_)) return;  // before anything's made
    brought = make_function();
    where = spot();
    if (!where || where->function == nullptr) return;
  }
  const std::shared_ptr<ProgramDocument> doc = where->document;
  auto editor = doc->editor();
  if (!editor) return refuse(tr("edit the function"), editor.error());
  const std::int64_t id = where->function->symbol->id;
  auto read = (*editor)->function_edit(id);
  if (!read) return refuse(tr("edit the function"), read.error());
  const auto start = std::make_shared<edit::FunctionEdit>(std::move(*read));
  const QString seed = QString::fromStdString((*editor)->signature_text(*start));
  const bool shorthand = store_.get(keys::editing_guess_shorthand);
  EditBox* box = make_box(*where, {tr("Signature of %1"), {QString::fromStdString(start->name)}}, tr("Set"));
  if (box == nullptr) return;
  box->set_width(EditBox::kWide);
  QLineEdit* field = box->add_line({}, seed);
  const auto apply = [=, e = *editor](bool guess) -> QString {
    const QString text = field->text().trimmed();
    if (text == seed && !guess) return {};
    edit::FunctionEdit edit = *start;
    if (auto parsed = e->parse_signature(edit, text.toStdString()); !parsed) return refusal_text(parsed);
    if (guess && !edit.name.ends_with('?')) edit.name += "?";
    const QString problem = refusal_text(doc->edit(tr("Edit Function"), [&](edit::Editor& ed) { return ed.apply_function_edit(id, edit); }));
    if (!problem.isEmpty() || shorthand) return problem;
    // Without the shorthand a typed ? stays a plain part of the name.
    if (!guess && edit.name.ends_with('?')) doc->note_plain_name(id, edit.name);
    for (const edit::EditedVariable& p : edit.params) {
      if (!p.name.ends_with('?')) continue;
      if (auto found = e->find_variable(id, p.name); found && found->has_value()) doc->note_plain_name(**found, p.name);
    }
    return {};
  };
  box->set_apply([apply] { return apply(false); });
  box->set_apply_guess([apply] { return apply(true); });
  // What F made is analyzed once the signature's done with: nothing may change under the box.
  if (brought) {
    connect(box, &QObject::destroyed, this, [this, doc, changes = std::make_shared<db::Changes>(std::move(*brought))] {
      if (auto analyzed = doc->analyze_changes(*changes); !analyzed) refuse(tr("analyze the change"), analyzed.error());
    });
  }
  Spot place = *where;
  box->set_more(tr("open the full dialog"), [this, place, field] { open_function_dialog(place, field->text()); });
  box->open();
}

void EditCommands::open_function_dialog() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (where->function == nullptr) return refuse(tr("No function here"));
  open_function_dialog(*where, {});
}

void EditCommands::open_stack_frame() {
  // EditStackAction: the function holding the cursor, not an external one.
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (where->function == nullptr) return refuse(tr("No function here"));
  open_function_dialog(*where, {}, static_cast<int>(FunctionDialog::Page::Stack));
}

void EditCommands::open_function_dialog(const Spot& where, const QString& signature, int page) {
  auto editor = where.document->editor();
  if (!editor) return refuse(tr("edit the function"), editor.error());
  auto* dialog = new FunctionDialog(where.document, **editor, *where.function, &window_);
  // The stack editor's keys, as the keymaps bind its commands.
  dialog->set_command_keys([this](const QString& id) {
    QAction* a = window_.commands().action(id);
    return a != nullptr ? a->shortcuts() : QList<QKeySequence>{};
  });
  if (!signature.isEmpty()) dialog->set_signature(signature);
  if (page != 0) dialog->show_page(static_cast<FunctionDialog::Page>(page));
  // Edit Component on the stack tab: the type's own editor.
  std::weak_ptr<ProgramDocument> document = where.document;
  connect(dialog, &FunctionDialog::edit_type_requested, &window_, [this, document](const QString& path) {
    const std::shared_ptr<ProgramDocument> doc = document.lock();
    if (doc == nullptr) return;
    const program::DataTypeRecord* t = doc->listing().types().listed_named(path.toStdString());
    if (t != nullptr) window_.open_type_editor(doc.get(), nullptr, t->id);
  });
  dialog->show();
}

void EditCommands::rename_field(const Spot& where) {
  // RenameStructFieldTask and RenameUnionFieldTask: the structure or union itself.
  const std::shared_ptr<ProgramDocument> doc = where.document;
  const program::DataTypeManager& types = doc->listing().types();
  const program::DataTypeRecord* holder = types.find(*where.field_holder);
  if (holder == nullptr) return refuse(tr("There's no structure at the cursor"));
  const bool is_union = holder->is_union;
  // RenameStructBitFieldTask: a bit-field by its ordinal (ClangBitFieldToken.getComponent).
  const program::TypeComponent* c = nullptr;
  if (where.field_by_ordinal) {
    const auto it = std::ranges::find(holder->components, where.field_offset, &program::TypeComponent::ordinal);
    if (it == holder->components.end()) return refuse(tr("The cursor isn't on a field of %1").arg(QString::fromStdString(holder->name)));
    c = &*it;
  } else {
    c = field_component(*holder, where.field_offset);
  }
  if (is_union && c == nullptr) return refuse(tr("The cursor isn't on a field of %1").arg(QString::fromStdString(holder->name)));
  const std::string path = types.path(holder->id);
  const std::string seed = c != nullptr ? field_name_of(*holder, *c) : std::string();
  const int ordinal = c != nullptr ? c->ordinal : -1;
  const bool placeholder = !is_union && !where.field_by_ordinal && (c == nullptr || c->type == 0);
  const int offset = where.field_offset;
  // For its copies: where it is and its stored name.
  const TypeEditorTab::FieldRename was{c != nullptr ? c->offset : offset, ordinal, QString::fromStdString(c != nullptr ? c->name.value_or(std::string()) : std::string()), {}};
  EditBox* box = make_box(where, seed.empty() ? EditBox::Title{tr("Name the field at %1"), {shown_number(offset)}} : EditBox::Title{tr("Rename %1"), {QString::fromStdString(seed)}},
                          seed.empty() ? tr("Name") : tr("Rename"));
  if (box == nullptr) return;
  QLineEdit* line = box->add_line(tr("Name"), QString::fromStdString(seed));
  box->set_apply([=, this]() -> QString {
    const std::string name = line->text().trimmed().toStdString();
    if (name.empty() || name == seed) return {};
    // isValid: a name another defined field has is refused.
    const program::DataTypeRecord* now = doc->listing().types().find(*where.field_holder);
    if (now == nullptr) return tr("There's no structure at the cursor");
    if (std::ranges::any_of(now->components, [&](const program::TypeComponent& m) { return m.name == std::optional(name); })) {
      return tr("%1 has a field “%2” already").arg(QString::fromStdString(now->name), QString::fromStdString(name));
    }
    changeset::ChangeSet cs;
    cs.label = is_union ? "Rename Union Field" : "Rename Structure Field";
    cs.origin = "rename field";
    if (placeholder) {
      // An undefined byte isn't a field: undefined1 made there, named.
      cs.items.push_back(field_item("type_member_replace", {{"type", changeset::Value::text(path)}, {"offset", changeset::Value::integer(offset)},
                                                            {"member", changeset::Value::text("undefined1")}, {"length", changeset::Value::integer(1)},
                                                            {"name", changeset::Value::text(name)},
                                                            {"comment", changeset::Value::text("Created by Rename Structure Field action")}}));
    } else {
      cs.items.push_back(field_item("type_member_edit", {{"type", changeset::Value::text(path)}, {"ordinal", changeset::Value::integer(ordinal)},
                                                         {"name", changeset::Value::text(name)}}));
    }
    const QString failed = refusal_text(doc->apply_changeset(cs));
    if (failed.isEmpty() && !placeholder) {
      TypeEditorTab::FieldRename rename = was;
      rename.to = QString::fromStdString(name);
      window_.offer_rename_in_copies(TypeEditorTab::Target{doc, nullptr}, *where.field_holder, {rename});
    }
    return failed;
  });
  box->open();
}

void EditCommands::retype_field(const Spot& where) {
  // RetypeStructFieldTask and RetypeUnionFieldTask.
  const std::shared_ptr<ProgramDocument> doc = where.document;
  auto editor = doc->editor();
  if (!editor) return refuse(tr("retype the field"), editor.error());
  const program::DataTypeManager& types = doc->listing().types();
  const program::DataTypeRecord* holder = types.find(*where.field_holder);
  if (holder == nullptr) return refuse(tr("There's no structure at the cursor"));
  const bool is_union = holder->is_union;
  const int offset = where.field_offset;
  const program::TypeComponent* c = nullptr;
  if (is_union) {
    c = field_component(*holder, offset);
    if (c == nullptr) return refuse(tr("The cursor isn't on a field of %1").arg(QString::fromStdString(holder->name)));
  } else {
    if (offset < 0 || offset >= std::max(holder->length, 0)) return refuse(tr("Couldn't retype the field: %1 has no offset %2").arg(QString::fromStdString(holder->name)).arg(offset));
    for (const program::TypeComponent& m : holder->components) {
      if (offset >= m.offset && offset < m.offset + std::max(m.length, 1)) c = &m;
    }
    if (c != nullptr && c->offset != offset) return refuse(tr("Couldn't retype the field: it starts before the offset"));
  }
  if (c != nullptr && types.bitfield(c->type)) return refuse(tr("Couldn't retype the field: it's a bit-field, which the structure's editor changes"));
  const std::string path = types.path(holder->id);
  const std::int64_t holder_id = holder->id;
  const QString seed = c != nullptr ? QString::fromStdString(types.display_name(c->type)) : QStringLiteral("undefined");
  EditBox* box = make_box(where, c != nullptr && c->name ? EditBox::Title{tr("Type of %1"), {QString::fromStdString(*c->name)}} : EditBox::Title{tr("Type of the field at %1"), {shown_number(offset)}},
                          tr("Set"));
  if (box == nullptr) return;
  QLineEdit* line = add_type_line(*box, doc, seed);
  // Ctrl+Enter: the structure in its editor at the field, where a type that doesn't fit here can.
  if (!is_union) {
    box->set_more(tr("open the structure editor"), [this, doc, holder_id, offset] {
      window_.open_type_editor(doc.get(), nullptr, holder_id);
      for (EditorTab* t : window_.editor().all_tabs()) {
        auto* tab = qobject_cast<TypeEditorTab*>(t);
        if (tab != nullptr && tab->target().program == doc && tab->original() == std::optional<std::int64_t>(holder_id)) tab->show_offset(offset);
      }
    });
  }
  box->set_apply([=, this, e = *editor]() -> QString {
    const QString text = line->text().trimmed();
    if (text.isEmpty() || text == seed) return {};
    auto type = e->parse_type(text.toStdString());
    if (!type) return type_refusal(text, type.error());
    const program::DataTypeManager& now_types = doc->listing().types();
    const program::DataTypeRecord* h = now_types.find(holder_id);
    if (h == nullptr) return tr("There's no structure at the cursor");
    const program::TypeComponent* old = nullptr;
    for (const program::TypeComponent& m : h->components) {
      if (is_union ? m.ordinal == offset : m.offset == offset) old = &m;
    }
    // What the toasts name: the holder, and the field as it's shown.
    const QString holder_name = QString::fromStdString(h->name);
    const QString field = old != nullptr ? QString::fromStdString(field_name_of(*h, *old))
                                         : (is_union ? QStringLiteral("field%1").arg(offset) : QStringLiteral("field_0x%1").arg(offset, 0, 16));
    const int length = e->type_length(*type);
    const QString type_name = QString::fromStdString(e->type_text(*type));
    // isValidAfter: the new type's own checks.
    if (length <= 0) return tr("Cannot retype field in '%1': Field of type '%2' - is not allowed.").arg(QString::fromStdString(h->name), type_name);
    const int old_length = old != nullptr ? (old->type == 0 ? 1 : now_types.length(old->type)) : 1;
    const bool old_default = old == nullptr || old->type == 0;
    changeset::ChangeSet cs;
    cs.origin = "retype field";
    const changeset::Value where_type = changeset::Value::text(path);
    const std::string member = e->type_text(*type);
    const auto keep = [&](changeset::Value::Object f) {
      if (old != nullptr && old->name) f.emplace_back("name", changeset::Value::text(*old->name));
      if (old != nullptr && old->comment) f.emplace_back("comment", changeset::Value::text(*old->comment));
      return f;
    };
    if (is_union) {
      // hasSizeChange: the union's size changes with it.
      bool grows = length != h->length;
      if (grows && length < h->length) {
        grows = !std::ranges::any_of(h->components, [&](const program::TypeComponent& m) { return m.offset + m.length > length; });
      }
      // The union's new size is one step with the retype: done, and said with Undo.
      cs.label = "Retype Union Field";
      cs.items.push_back(field_item("type_member_delete", {{"type", where_type}, {"ordinals", changeset::Value::list({changeset::Value::integer(offset)})}}));
      cs.items.push_back(field_item("type_member_insert", keep({{"type", where_type}, {"ordinal", changeset::Value::integer(offset)}, {"member", changeset::Value::text(member)}})));
      const QString why = refusal_text(doc->apply_changeset(cs));
      if (why.isEmpty() && grows) {
        Note note;
        note.undo = undo_last(&window_, doc.get());
        notify(&window_, tr("%1 is %2 now, for %3's %4").arg(holder_name, bytes_text(doc->listing().types().length(holder_id)), field, type_name), Tone::Neutral,
               std::move(note));
      }
      return why;
    }
    cs.label = "Retype Structure Field";
    if (!old_default && length == old_length) {
      // A one-for-one replacement, packed or not.
      cs.items.push_back(field_item("type_member_replace", keep({{"type", where_type}, {"ordinal", changeset::Value::integer(old->ordinal)}, {"member", changeset::Value::text(member)}})));
      return refusal_text(doc->apply_changeset(cs));
    }
    // The room: the field and the undefined bytes after it (where it doesn't fit: refused, offering
    // the editor).
    const int next = old != nullptr ? old->offset + std::max(old->length, 1) : offset + 1;
    int available = next - offset;
    if (length > available) {
      int end = h->packing >= 0 ? next : h->length;
      for (const program::TypeComponent& m : h->components) {
        if (m.offset >= next && m.type != 0) end = std::min(end, m.offset);
      }
      if (h->packing < 0) available += end - next;
      // Refused in the box, which stays open for another type; Ctrl+Enter takes it to the editor.
      if (length > available) {
        const QString room = available == 1 ? tr("1 byte is free here") : tr("%1 bytes are free here").arg(available);
        return tr("A %1 (%2) doesn't fit: %3").arg(type_name, bytes_text(length), room);
      }
    }
    // verifyPacking: a packed structure whose field's alignment changes stops packing.
    bool unpack = false;
    if (h->packing >= 0) {
      const int new_align = alignment_of(now_types, *e, *type);
      const int old_align = old != nullptr ? now_types.alignment(old->type) : 1;
      const bool kept = old != nullptr && new_align == old_align && old_align > 0 && offset % old_align == 0;
      // Packing off is one step with the retype: done, and said with Undo.
      unpack = !kept;
    }
    if (unpack) {
      // The structure's alignment kept as its minimum.
      cs.items.push_back(field_item("type_packing", {{"type", where_type}, {"packing", changeset::Value::text("disabled")}}));
      cs.items.push_back(field_item("type_alignment", {{"type", where_type}, {"alignment", changeset::Value::integer(now_types.alignment(h->id))}}));
    }
    cs.items.push_back(field_item("type_member_replace", keep({{"type", where_type}, {"offset", changeset::Value::integer(offset)}, {"member", changeset::Value::text(member)}})));
    const QString why = refusal_text(doc->apply_changeset(cs));
    if (why.isEmpty() && unpack) {
      Note note;
      note.undo = undo_last(&window_, doc.get());
      notify(&window_, tr("%1 isn't packed any more, so %2 could be a %3").arg(holder_name, field, type_name), Tone::Neutral, std::move(note));
    }
    return why;
  });
  box->open();
}

void EditCommands::refresh_auto_structure_title() {
  if (auto_structure_ == nullptr) return;
  QString title = tr("Auto Create Structure");
  if (const std::optional<Spot> where = spot(); where && where->document != nullptr) {
    if (auto editor = where->document->editor()) {
      if (where->high_symbol != nullptr) {
        title = QString::fromStdString(edit::auto_structure_title(**editor, (*editor)->type_from_high(where->high_symbol->type), where->high_symbol->is_this));
      } else if (where->variable != 0 && where->function != nullptr) {
        for (const program::Variable& v : where->function->params) {
          if (v.symbol == where->variable && v.type.kind == program::VarType::Kind::Stored) {
            title = QString::fromStdString(edit::auto_structure_title(**editor, edit::TypeSpec::stored(v.type.id), false));
          }
        }
      }
    }
  }
  auto_structure_->setText(title);
}

void EditCommands::auto_create_structure() {
  // { with a listing selection is Create Structure (Ghidra's { in the listing), elsewhere Auto
  // Create Structure.
  if (create_structure()) return;
  // CreateStructureVariableAction: FillOutStructureCmd on the variable at the cursor.
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  if (!doc->read_only_reason().isEmpty()) return refuse_change(*doc);
  if (where->function == nullptr) return refuse(tr("There's no function at %1").arg(shown_address(where->address)));
  const auto decompile = doc->synchronous_decompiler();
  std::shared_ptr<const decomp::DecodedFunction> root = where->high;
  edit::TracedVariable var;
  int varnode = -1;
  QApplication::setOverrideCursor(Qt::WaitCursor);
  struct Restore {
    ~Restore() { QApplication::restoreOverrideCursor(); }
  } restore;
  if (where->high_symbol != nullptr && root != nullptr && root->tree) {
    // A decompiler token: its variable, split out at the use (splitOutMergeGroup).
    varnode = where->high_varnode;
    if (varnode >= 0) {
      auto v = edit::variable_at_varnode(*root->tree, varnode);
      if (!v) return refuse(tr("fill out the structure"), v.error());
      var = *v;
    } else {
      const int h = decomp::symbol_variable(*root->tree, where->high_symbol->id);
      if (h < 0) return refuse(tr("Put the cursor on a variable"));
      const decomp::HighVariable& hv = root->tree->variables[static_cast<std::size_t>(h)];
      var = {h, hv.representative, hv.instances};
    }
  } else if (where->variable != 0) {
    // A variable of the listing: its storage, the function decompiled (computeHighVariable).
    std::optional<program::Address> storage;
    for (const auto& list : {where->function->params, where->function->locals}) {
      for (const program::Variable& v : list) {
        if (v.symbol == where->variable && !v.storage.varnodes.empty()) storage = v.storage.varnodes.front().address;
      }
    }
    if (!storage) return refuse(tr("Couldn't fill out the structure: the variable has no storage"));
    auto decoded = decompile(*where->function);
    if (!decoded) return refuse(tr("fill out the structure"), decoded.error());
    root = std::make_shared<const decomp::DecodedFunction>(std::move(*decoded));
    auto v = edit::variable_at_storage(*root, *storage, where->function->entry);
    if (!v) return refuse(tr("Couldn't fill out the structure: the decompiler doesn't show the variable"));
    var = *v;
  } else {
    return refuse(tr("Put the cursor on a variable"));
  }
  run_auto_structure(doc, *where->function, root, var, varnode);
}

void EditCommands::run_auto_structure(const std::shared_ptr<ProgramDocument>& doc, const program::Function& function,
                                      const std::shared_ptr<const decomp::DecodedFunction>& root, const edit::TracedVariable& var, int varnode) {
  auto editor = doc->editor();
  if (!editor) return refuse(tr("fill out the structure"), editor.error());
  listing::ListingModel& model = doc->listing();
  edit::AutoStructureOptions options;
  options.call_depth = static_cast<int>(store_.get(keys::auto_structure_call_depth));
  options.cut_off = store_.get(keys::auto_structure_cut_off);
  options.category = store_.get(keys::auto_structure_category);
  options.name = store_.get(keys::auto_structure_name);
  options.class_for_this = store_.get(keys::auto_structure_class_for_this);
  if (options.name.empty()) options.name = "astruct";
  const auto decompile = doc->synchronous_decompiler();
  // isEnabledForContext: a type no longer than a pointer.
  if (const auto& type = root->tree->variables[static_cast<std::size_t>(var.high)].type; type != nullptr) {
    if ((*editor)->type_length((*editor)->type_from_high(*type)) > model.types().organization().pointer_size) {
      return refuse(tr("Auto Create Structure takes a variable no longer than a pointer"));
    }
  }
  auto plan = edit::plan_structure(**editor, model.functions(), function, *root, var, decompile, options);
  if (!plan) return refuse(tr("fill out the structure"), plan.error());
  if (!*plan) return refuse(tr("Couldn't fill out the structure: nothing is read or written through the variable"));
  const std::string function_name = model.symbols().name(*function.symbol);
  edit::AppliedStructure applied;
  auto done = doc->edit(tr("Fill Out Structure"), [&](edit::Editor& ed) -> Result<void> {
    auto a = edit::apply_structure(ed, function, function_name, *root, var, varnode, **plan, options);
    if (!a) return std::unexpected(a.error());
    applied = *a;
    return {};
  });
  if (!done) return refuse(tr("fill out the structure"), done.error());
  if (!applied.commit_error.empty()) refuse(refusal_text(tr("retype the variable"), QString::fromStdString(applied.commit_error)));
  // The structure opens in its editor, its evidence showing why each field was made: what Auto
  // Create traced, beside the evidence view's own search.
  window_.open_type_editor(doc.get(), nullptr, applied.structure);
  if (TypeEditorTab* tab = window_.type_editor_for(doc.get(), nullptr, applied.structure)) {
    tab->show_auto_create_evidence((*plan)->accesses);
  }
}

void EditCommands::make_field() {
  // A field made from an access the structure doesn't define, at once, as Retype Field is.
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  if (!doc->read_only_reason().isEmpty()) return refuse_change(*doc);
  DecompilerTab* decompiler = window_.current_decompiler();
  const decomp::CToken* token = decompiler != nullptr && decompiler->view() != nullptr ? decompiler->view()->cursor_token() : nullptr;
  if (where->high == nullptr || !where->high->tree || token == nullptr || where->function == nullptr) {
    return refuse(tr("Make Field works in the decompiler: put the cursor on a member the structure doesn't define, or on a load or store through a pointer"));
  }
  auto editor = doc->editor();
  if (!editor) return refuse(tr("make the field"), editor.error());
  listing::ListingModel& model = doc->listing();
  const auto found = edit::access_at_token(**editor, *where->high, *token);
  if (!found) return refuse(tr("Put the cursor on a member the structure doesn't define, or on a load or store through a pointer"));
  const decomp::HighTree& tree = *where->high->tree;
  std::int64_t holder = 0;
  if (found->holder) {
    holder = *found->holder;
  } else {
    // `*(T *)(p + n)`: p's structure, or Auto Create Structure offered on p.
    const decomp::HighVarnode& base = tree.varnodes[static_cast<std::size_t>(found->base)];
    const auto& type = tree.variables[static_cast<std::size_t>(base.high)].type;
    if (type != nullptr) holder = edit::structure_for_extending(**editor, (*editor)->type_from_high(*type));
    if (holder == 0) {
      const decomp::HighVariable& v = tree.variables[static_cast<std::size_t>(base.high)];
      const decomp::HighSymbol* symbol = where->high->locals.find(v.symbol);
      // Another, bigger command than the one asked for: asked first.
      Ask a;
      if (symbol != nullptr) {
        const QString name = QString::fromStdString(symbol->name);
        a.title = tr("Make a structure for %1?").arg(name);
        a.body = tr("<b>%1</b> isn't a pointer to a structure, so there's nowhere to put the field. Auto Create Structure makes one from how %1 is used.")
                     .arg(name.toHtmlEscaped());
      } else {
        a.title = tr("Make a structure for the pointer?");
        a.body = tr("The pointer isn't to a structure, so there's nowhere to put the field. Auto Create Structure makes one from how it is used.");
      }
      a.accept = tr("Create structure");
      if (!ui::ask(&window_, a).accepted()) return;
      auto var = edit::variable_at_varnode(tree, found->base);
      if (!var) return refuse(tr("make the field"), var.error());
      return run_auto_structure(doc, *where->function, where->high, *var, found->base);
    }
  }
  const program::DataTypeManager& types = model.types();
  const program::DataTypeRecord* h = types.find(holder);
  if (h == nullptr) return refuse(tr("The structure isn't there"));
  const QString holder_name = QString::fromStdString(types.name(holder));
  if (h->is_union) return refuse(tr("%1 is a union: its members are made in its editor").arg(holder_name));
  if (h->packing >= 0) return refuse(tr("%1 is packed: its members lay themselves out, so a field isn't made at an offset. Edit it in its editor.").arg(holder_name));
  if (found->access.kind == edit::TypeAccess::Kind::Reference || found->access.size <= 0) {
    return refuse(tr("Nothing is read or written there: Retype Field gives a member a type"));
  }
  edit::TypeSpec type;
  if (found->access.type) {
    type = *found->access.type;
  } else {
    auto undefined = (*editor)->parse_type("undefined" + std::to_string(found->access.size));
    if (!undefined) return refuse(tr("make the field"), undefined.error());
    type = *undefined;
  }
  const int length = std::max(1, (*editor)->type_length(type));
  const std::int64_t offset = found->access.offset;
  if (offset < 0) return refuse(tr("That's before the start of %1").arg(holder_name));
  for (const program::TypeComponent& c : h->components) {
    if (c.offset < offset + length && offset < c.offset + std::max(1, c.length)) {
      return refuse(tr("%1 has %2 over offset %3 already: Retype Field changes a member")
                     .arg(holder_name, QString::fromStdString(c.name.value_or("a member")), shown_number(c.offset)));
    }
  }
  const int size = types.length(holder);
  // Past the end, the structure grows with the field, one step: done, and said with Undo.
  const bool grow = offset + length > size;
  auto done = doc->edit(tr("Make Field"), [&](edit::Editor& ed) -> Result<void> {
    if (grow) {
      if (auto r = ed.set_struct_length(holder, static_cast<int>(offset + length)); !r) return r;
    }
    return ed.replace_struct_component(holder, static_cast<int>(offset), type, length, std::nullopt, std::nullopt);
  });
  if (!done) return refuse(tr("make the field"), done.error());
  const QString made = tr("Made a %1 at %2 in %3").arg(QString::fromStdString((*editor)->type_text(type)), shown_number(offset), holder_name);
  if (!grow) return say(made);
  Note note;
  note.undo = undo_last(&window_, doc.get());
  notify(&window_, tr("%1, now %2 long").arg(made, bytes_text(offset + length)), Tone::Neutral, std::move(note));
}

void EditCommands::retype() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const std::int64_t variable = where->variable;
  const bool high_variable = where->high_symbol != nullptr;
  if (where->field_holder && (where->on_field_name || !high_variable)) return retype_field(*where);
  if (variable == 0 && !where->on_return && !high_variable) {
    // A global the decompiler names (Retype Global): the data at it, not the cursor's instruction.
    if (where->high != nullptr && where->named && !where->document->listing().is_instruction(*where->named)) {
      Spot global = *where;
      global.address = *where->named;
      return set_data_type(global);
    }
    // On the title row, off the words that stand for the parameters and the return: the function's
    // whole signature.
    if (auto* listing = where->host != nullptr ? qobject_cast<ListingView*>(where->host->parentWidget()) : nullptr; listing != nullptr && listing->cursor_on_title()) return edit_signature();
    return set_data_type(*where);
  }
  auto editor = doc->editor();
  if (!editor) return refuse(tr("set the type"), editor.error());
  QString seed;
  const std::int64_t function = where->function->symbol->id;
  const program::DataTypeManager& types = doc->listing().types();
  const std::shared_ptr<const decomp::DecodedFunction> high = where->high;
  const decomp::HighSymbol symbol = high_variable ? *where->high_symbol : decomp::HighSymbol{};
  const int varnode = where->high_varnode;
  if (high_variable) {
    seed = QString::fromStdString((*editor)->high_type_text(symbol));
  } else if (const auto v = variable_at(*where)) {
    seed = QString::fromStdString(program::var_type_name(types, v->type));
  } else {
    seed = QString::fromStdString(types.name(where->function->return_type));
  }
  // Retype Return in the decompiler (RetypeReturnAction): the parameters committed first where
  // they must be, in the same step, said afterwards with Undo.
  const bool decompiler_return = where->high != nullptr && where->on_return && !high_variable && variable == 0;
  const QString function_name = where->function->symbol != nullptr ? QString::fromStdString(doc->listing().symbols().name(*where->function->symbol)) : QString();
  // What it's the type of.
  QString what = high_variable ? QString::fromStdString(symbol.name) : QString();
  if (const auto v = high_variable ? std::nullopt : variable_at(*where)) what = QString::fromStdString(v->name);
  EditBox* box = make_box(*where, !what.isEmpty() ? EditBox::Title{tr("Type of %1"), {what}} : EditBox::Title{tr("What %1 returns"), {function_name}}, tr("Set"));
  if (box == nullptr) return;
  QLineEdit* field = add_type_line(*box, doc, seed);
  box->set_apply([=, this, e = *editor]() -> QString {
    const QString text = field->text().trimmed();
    if (text == seed) return {};
    auto type = e->parse_type(text.toStdString());
    if (!type) return type_refusal(text, type.error());
    const bool commits = decompiler_return && e->high_return_needs_commit(function, *high);
    const QString why = refusal_text(doc->edit(decompiler_return ? tr("Retype Return") : tr("Set Type"), [&](edit::Editor& ed) {
      if (high_variable) return ed.retype_high_variable(function, *high, symbol, varnode, *type);
      if (decompiler_return) return ed.retype_high_return(function, *high, *type);
      return variable != 0 ? ed.retype_variable(variable, *type, true, ed.user_source()) : ed.set_return_type(function, *type, ed.user_source());
    }));
    if (why.isEmpty()) remember_type(text.toStdString());
    if (why.isEmpty() && commits) {
      Note note;
      note.undo = undo_last(&window_, doc.get());
      notify(&window_, tr("Retyped the return of %1 as %2; its parameters are committed too").arg(function_name, QString::fromStdString(e->type_text(*type))), Tone::Neutral,
             std::move(note));
    }
    return why;
  });
  box->open();
}

void EditCommands::drop_type(const QString& key) {
  const std::optional<Spot> where = spot();
  if (!where) return;
  DataTypesModel& types = *window_.program_panels().data_types()->tree_model();
  const DataTypesModel::Item it = types.item(types.from_key(key));
  if (it.kind != DataTypesModel::NodeKind::Type) return refuse(tr("Only a data type can be dropped here"));
  const std::shared_ptr<ProgramDocument> doc = where->document;
  listing::ListingModel& model = doc->listing();
  const compat::Profile* profile = types.profile();
  const bool builtin = it.source == DataTypesModel::SourceKind::BuiltIn;
  if (builtin && (profile == nullptr || it.id < 0 || it.id >= static_cast<std::int64_t>(profile->builtins.size()))) return;
  if (!builtin && it.types == nullptr) return;
  const bool own = !builtin && it.types == &model.types();
  // Where it comes from, as a type op names it: the archive or program of the panel.
  const std::string from = it.archive != nullptr ? "archive:" + it.archive->location().toStdString()
                           : it.program != nullptr ? "program:" + it.program->path().toStdString()
                                                   : std::string();
  const std::string text = builtin ? std::string(profile->builtins[static_cast<std::size_t>(it.id)].name) : it.path;
  // The type in the program: its own, a built-in, or another's cloned in and resolved, as
  // DataPlugin.createData takes it (dt.clone(program dtm)).
  const program::DataTypeManager* source = it.types;
  const std::int64_t id = it.id;
  const auto type_in = [&](edit::Editor& ed) -> Result<edit::TypeSpec> {
    if (builtin) return edit::TypeSpec::of(profile->builtins[static_cast<std::size_t>(id)]);
    if (own) return edit::TypeSpec::stored(id);
    std::map<std::int64_t, edit::DataTypePtr> made;
    auto t = edit::archive_type(*source, id, made);
    Result<std::int64_t> resolved = t ? ed.resolve(edit::cloned_type(*t), edit::ConflictHandler::Default) : Result<std::int64_t>(std::unexpected(t.error()));
    edit::release_archive_types(made);
    if (!resolved) return std::unexpected(resolved.error());
    return edit::TypeSpec::stored(*resolved);
  };
  // A variable, a decompiler symbol or the return: Retype's, without asking.
  if (where->high_symbol != nullptr || where->variable != 0 || where->on_return) {
    if (where->function == nullptr) return;
    const std::int64_t function = where->function->symbol->id;
    auto done = doc->edit(tr("Set Type"), [&](edit::Editor& ed) -> Result<void> {
      auto type = type_in(ed);
      if (!type) return std::unexpected(type.error());
      if (where->high_symbol != nullptr) return ed.retype_high_variable(function, *where->high, *where->high_symbol, where->high_varnode, *type);
      if (where->variable != 0) return ed.retype_variable(where->variable, *type, true, ed.user_source());
      return ed.set_return_type(function, *type, ed.user_source());
    });
    if (!done) refuse(tr("set the type"), done.error()); else remember_type(text);
    return;
  }
  // A member of structure or union data: the structure changes (CreateDataInStructureCmd).
  if (where->high == nullptr) {
    if (const auto member = member_spot()) {
      auto done = doc->edit(tr("Create Data"), [&](edit::Editor& ed) -> Result<void> {
        auto type = type_in(ed);
        if (!type) return std::unexpected(type.error());
        return ed.create_data_in_structure(member->top, member->path, *type, model, member->length);
      });
      if (!done) refuse(tr("set the type"), done.error()); else remember_type(text);
      return;
    }
  }
  // Data: over the listing's selection (CreateDataBackgroundCmd), else where it was dropped.
  program::AddressSet selected;
  if (where->high == nullptr) {
    if (ListingView* view = window_.current_view(); view != nullptr) selected = view->selection();
  }
  if (!selected.empty()) {
    QJsonArray ranges;
    for (const auto& [first, last] : selected.ranges()) {
      ranges.append(QJsonObject{{QStringLiteral("address"), QString::fromStdString(program::ghidra_address_string(first))},
                                {QStringLiteral("end"), QString::fromStdString(program::ghidra_address_string(last))}});
    }
    QJsonObject op{{QStringLiteral("op"), QStringLiteral("create_data_over")}, {QStringLiteral("ranges"), ranges}, {QStringLiteral("type"), QString::fromStdString(text)}};
    if (!builtin && !own) op.insert(QStringLiteral("from"), QString::fromStdString(from));
    const QJsonObject set{{QStringLiteral("changeset"), 1}, {QStringLiteral("label"), tr("Create Data")}, {QStringLiteral("items"), QJsonArray{op}}};
    auto changes = changeset::from_json(QJsonDocument(set).toJson(QJsonDocument::Compact).toStdString());
    if (!changes) return refuse(tr("set the type"), changes.error());
    const DataTypesPanel* panel = window_.program_panels().data_types();
    auto done = doc->apply_changeset(*changes, [panel](const std::string& name) { return panel->source_types(name); });
    if (!done) refuse(tr("set the type"), done.error()); else remember_type(text);
    return;
  }
  if (model.is_instruction(where->address)) return refuse(tr("Clear the instruction first"));
  const program::Address a = where->address;
  auto done = doc->edit(tr("Create Data"), [&](edit::Editor& ed) -> Result<void> {
    auto type = type_in(ed);
    if (!type) return std::unexpected(type.error());
    return ed.create_data(a, *type, model, true);
  });
  if (!done) refuse(tr("set the type"), done.error()); else remember_type(text);
}

void EditCommands::delete_function() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (where->function == nullptr) return refuse(tr("No function here"));
  const program::Address entry = where->function->entry;
  const QString name = where->function->symbol != nullptr ? QString::fromStdString(where->document->listing().symbols().name(*where->function->symbol)) : shown_address(entry);
  const bool asked = store_.get(keys::editing_confirm_deletes);
  if (asked) {
    Ask a;
    a.title = tr("Delete the function %1?").arg(name);
    a.body = tr("Its signature and variables go; the code stays. Undo brings it back.");
    a.accept = tr("Delete function");
    a.tick = tr("Don't ask about clearing and deleting");
    a.tick_setting = confirm_deletes_setting();
    const Answered answered = ui::ask(&window_, a);
    if (!answered.accepted()) return;
    if (answered.ticked) stop_confirming_deletes(store_);
  }
  auto done = where->document->edit(tr("Delete Function"), [&](edit::Editor& e) -> Result<void> {
    auto removed = e.remove_function(entry);
    if (!removed) return std::unexpected(removed.error());
    return {};
  });
  if (!done) return refuse(tr("delete the function"), done.error());
  if (!asked) {
    Note note;
    note.undo = undo_last(&window_, where->document.get());
    notify(&window_, tr("Deleted the function %1").arg(name), Tone::Neutral, std::move(note));
  }
}

}  // namespace geryon::ui

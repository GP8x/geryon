#include "checksums_panel.hh"

#include <QHBoxLayout>
#include <QLocale>
#include <QMenu>
#include <QMetaObject>
#include <QPointer>
#include <QSignalBlocker>
#include <QToolButton>

#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

using program::Address;

QString name_of(std::string_view id) {
  for (const copy::ChecksumAlgorithm& a : copy::checksum_algorithms()) {
    if (a.id == id) return QString::fromUtf8(a.name.data(), static_cast<qsizetype>(a.name.size()));
  }
  return QString::fromUtf8(id.data(), static_cast<qsizetype>(id.size()));
}

bool is_sum(std::string_view id) {
  for (const copy::ChecksumAlgorithm& a : copy::checksum_algorithms()) {
    if (a.id == id) return a.sum;
  }
  return false;
}

}  // namespace

ChecksumsPanel::ChecksumsPanel(settings::Store& store, TablePanel& panel, QObject* parent) : QObject(parent), store_(store), panel_(panel) {
  source_ = new ChoiceChip(tr("What's summed"), &panel_);
  for (const auto& [label, id] : std::vector<std::pair<QString, QString>>{{tr("Selection"), QStringLiteral("selection")},
                                                                         {tr("Function"), QStringLiteral("function")},
                                                                         {tr("Memory block"), QStringLiteral("block")},
                                                                         {tr("All memory"), QStringLiteral("memory")},
                                                                         {tr("Imported file"), QStringLiteral("file")},
                                                                         {tr("File with patches"), QStringLiteral("patched_file")}}) {
    source_->add(label, id);
  }
  const auto show_source = [this] { source_->set_current(std::max(0, source_->find(QString::fromStdString(store_.get(keys::checksums_source))))); };
  show_source();
  connect(source_, &ChoiceChip::picked, this, [this] {
    (void)store_.set(keys::checksums_source.name, settings::Value(source_->current_data().toString().toStdString()), settings::Scope::User);
  });
  hex_ = bar_chip(tr("Hex"), tr("Sums in hex, else in decimal (digests are always hex)"), store_.get(keys::checksums_hex), &panel_);
  connect(hex_, &QAbstractButton::toggled, this, [this](bool on) { (void)store_.set(keys::checksums_hex.name, settings::Value(on), settings::Scope::User); });
  QToolButton* options = bar_icon("sliders-horizontal", tr("Options"), tr("how the sums are made: XOR, carry, complements, word order"), &panel_);
  options->setPopupMode(QToolButton::InstantPopup);
  auto* menu = new ItemMenu(options);
  // Each tick follows its setting: turning one complement on turns the other off.
  std::vector<std::pair<QPointer<QAction>, settings::Key<bool>>> flags;
  const auto flag = [&](const QString& label, const settings::Key<bool>& key) {
    QAction* a = menu->addAction(label);
    a->setCheckable(true);
    a->setChecked(store_.get(key));
    connect(a, &QAction::toggled, this, [this, name = std::string(key.name)](bool on) { (void)set_setting(store_, name, settings::Value(on), settings::Scope::User); });
    flags.emplace_back(a, key);
  };
  flag(tr("XOR the Words (Checksum-8/16/32)"), keys::checksums_xor);
  flag(tr("Fold the Carries Back (Checksum-8/16/32)"), keys::checksums_carry);
  flag(tr("Ones' Complement"), keys::checksums_ones);
  flag(tr("Two's Complement"), keys::checksums_twos);
  ItemMenu* order = menu->addMenu(tr("Word Order (Checksum-16/32)"));
  for (const auto& [label, id] : std::vector<std::pair<QString, std::string>>{{tr("Big-Endian (Ghidra's)"), "big"}, {tr("Little-Endian"), "little"}, {tr("The Program's"), "program"}}) {
    QAction* a = order->addAction(label);
    a->setCheckable(true);
    a->setChecked(store_.get(keys::checksums_word_order) == id);
    connect(a, &QAction::triggered, this, [this, id] { (void)store_.set(keys::checksums_word_order.name, settings::Value(id), settings::Scope::User); });
  }
  options->setMenu(menu);
  QToolButton* refresh = bar_icon("refresh-cw", tr("Refresh"), tr("sum it now, however large"), &panel_);
  connect(refresh, &QToolButton::clicked, this, &ChecksumsPanel::refresh_now);
  for (QWidget* part : {static_cast<QWidget*>(source_), static_cast<QWidget*>(hex_), static_cast<QWidget*>(options), static_cast<QWidget*>(refresh)}) panel_.bar()->addWidget(part);
  subscription_ = store_.subscribe([this, show_source, flags = std::move(flags)](const std::vector<std::string>& changed) {
    if (!std::ranges::any_of(changed, [](const std::string& k) { return k.starts_with("checksums."); })) return;
    QMetaObject::invokeMethod(this, [this, show_source, flags] {
      show_source();
      const QSignalBlocker still(hex_);
      hex_->setChecked(store_.get(keys::checksums_hex));
      for (const auto& [a, key] : flags) {
        if (a == nullptr) continue;
        const QSignalBlocker quiet(a);
        a->setChecked(store_.get(key));
      }
    });
    Q_EMIT wanted();
  });
}

ChecksumsPanel::~ChecksumsPanel() = default;

void ChecksumsPanel::refresh_now() {
  forced_ = true;
  Q_EMIT wanted();
}

TableRows ChecksumsPanel::rows(ListingView& view, std::shared_ptr<ProgramDocument> document) {
  // What's chosen follows the listing.
  if (view_ != &view) {
    if (view_ != nullptr) disconnect(view_, nullptr, this, nullptr);
    view_ = &view;
    connect(&view, &ListingView::selection_changed, this, [this] {
      if (store_.get(keys::checksums_source) == "selection") Q_EMIT wanted();
    });
    connect(&view, &ListingView::cursor_moved, this, [this] {
      const std::string s = store_.get(keys::checksums_source);
      if (s == "function" || s == "block") Q_EMIT wanted();
    });
  }
  document_ = std::move(document);
  const bool forced = std::exchange(forced_, false);
  results_.clear();
  const listing::ListingModel& m = view.model();
  const program::Program& p = m.program();
  const std::string source = store_.get(keys::checksums_source);
  copy::ChecksumOptions o;
  o.xor_words = store_.get(keys::checksums_xor);
  o.carry = store_.get(keys::checksums_carry);
  o.ones_complement = store_.get(keys::checksums_ones);
  o.twos_complement = !o.ones_complement && store_.get(keys::checksums_twos);
  const std::string word = store_.get(keys::checksums_word_order);
  o.word_order = word == "little" ? copy::ChecksumOptions::WordOrder::Little : word == "program" ? copy::ChecksumOptions::WordOrder::Program : copy::ChecksumOptions::WordOrder::Big;
  program::AddressSet within;
  copy::ChecksumSource from = copy::ChecksumSource::Memory;
  QString what, name;
  if (source == "selection") {
    within = view.selection();
    what = tr("%n byte(s) selected", nullptr, static_cast<int>(std::min<std::uint64_t>(within.count(), 1u << 30)));
  } else if (source == "function") {
    if (const program::Function* f = m.function_containing(view.cursor_address())) {
      for (const auto& [first, last] : f->body) within.add(first, last);
      if (f->symbol != nullptr) name = QString::fromStdString(m.symbols().shown_path(*f->symbol));
    }
    what = tr("The function's %n byte(s)", nullptr, static_cast<int>(std::min<std::uint64_t>(within.count(), 1u << 30)));
  } else if (source == "block") {
    if (const program::MemoryBlock* b = p.block_at(view.cursor_address())) {
      within.add(b->start, b->end());
      name = QString::fromStdString(b->name);
      what = tr("Block %1").arg(name);
    }
  } else if (source == "memory") {
    within = p.loaded_and_initialized();
    what = tr("All initialized memory");
  } else {
    from = source == "file" ? copy::ChecksumSource::OriginalFile : copy::ChecksumSource::PatchedFile;
    what = source == "file" ? tr("The file as imported") : tr("The file with its patches");
  }
  std::uint64_t size = from == copy::ChecksumSource::Memory ? within.intersection(p.loaded_and_initialized()).count()
                                                          : (p.file_bytes().empty() ? 0 : static_cast<std::uint64_t>(p.file_bytes().front().size));
  const auto limit = static_cast<std::uint64_t>(std::max<std::int64_t>(0, store_.get(keys::checksums_auto_limit)));
  // What's summed, by name, and how much of it.
  panel_.about()->set({}, name, size == 0 ? QString() : size == 1 ? tr("1 byte") : tr("%1 bytes").arg(QLocale().toString(static_cast<qulonglong>(size))));
  const auto none = [this](const QString& title, const QString& text) {
    panel_.set_empty({title, text, {}}, {title, text, {}});
    panel_.clear();
    return TableRows{};
  };
  if (from == copy::ChecksumSource::Memory && within.empty()) {
    if (source == "selection") return none(tr("Nothing selected"), tr("Select bytes in the listing, or choose something else to sum."));
    if (source == "function") return none(tr("No function here"), tr("Put the cursor in a function, or choose something else to sum."));
    return none(tr("No memory here"), tr("Put the cursor in a block that has bytes, or choose something else to sum."));
  }
  if (size > limit && !forced) return none(count_text(static_cast<std::int64_t>(size), "byte(s)"), tr("%1: too many to sum as the cursor moves. Refresh sums them.").arg(what));
  const std::vector<std::string> ids = store_.get(keys::checksums_algorithms);
  auto got = copy::checksums(p, ids, o, from, from == copy::ChecksumSource::Memory ? &within : nullptr);
  if (!got) {
    panel_.clear(QString::fromStdString(got.error().message));
    return {};
  }
  results_ = std::move(*got);
  const auto rows = std::make_shared<std::vector<copy::ChecksumResult>>(results_);
  const bool hex = store_.get(keys::checksums_hex);
  const auto row = [rows](int r) -> const copy::ChecksumResult& { return (*rows)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows->size());
  t.columns = {
      {"algorithm", tr("Algorithm"), [row](int r) { return name_of(row(r).id); }},
      {"value", tr("Value"), [row, hex](int r) { return QString::fromStdString(hex || !is_sum(row(r).id) ? row(r).hex() : row(r).decimal()); }, {}, false, true},
  };
  t.stretch = "value";
  t.noun = tr("checksums");
  t.noun_one = tr("checksum");
  t.summary = [of = name.isEmpty() ? what : name + QStringLiteral(", ") + count_text(static_cast<std::int64_t>(size), "byte(s)")] { return QStringList{of}; };
  return t;
}

}  // namespace geryon::ui

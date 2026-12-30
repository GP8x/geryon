#include "string_candidates.hh"

#include <QAction>
#include <QActionGroup>
#include <QHBoxLayout>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLocale>
#include <QMenu>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTimer>
#include <QPushButton>
#include <QToolButton>
#include <QTreeView>
#include <QWidgetAction>
#include <filesystem>
#include <map>
#include <set>

#include "charset_picker.hh"
#include "geryon/analysis/decision_tree.hh"
#include "geryon/changeset/strings.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/symbols.hh"
#include "geryon/program/program.hh"
#include "geryon/program/settings.hh"
#include "geryon/search/strings.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui_core/design.hh"
#include "geryon/ui/shell_style.hh"

namespace geryon::ui {

namespace {

using program::Address;

QString status_text(std::int64_t status) {
  switch (static_cast<search::StringStatus>(status)) {
    case search::StringStatus::Defined: return QObject::tr("Defined");
    case search::StringStatus::Undefined: return QObject::tr("Not defined");
    case search::StringStatus::Partial: return QObject::tr("Partly defined");
    case search::StringStatus::Conflict: return QObject::tr("Over code or data");
  }
  return {};
}

}  // namespace

StringCandidates::StringCandidates(settings::Store& store, TablePanel& panel, QObject* parent) : QObject(parent), store_(store), panel_(panel) {
  timer_ = new QTimer(this);
  timer_->setSingleShot(true);
  connect(timer_, &QTimer::timeout, this, &StringCandidates::step);

  toggle_ = bar_chip(tr("Candidates"), tr("Strings found in memory beside the defined ones, as Ghidra's String Search and Encoded Strings find them"), false, &panel_);
  options_ = bar_icon("sliders-horizontal", tr("Options"), tr("what a candidate is, and how a string is made of one"), &panel_);
  options_->setPopupMode(QToolButton::InstantPopup);
  auto* menu = new ItemMenu(options_);
  const auto number = [&](const QString& label, const settings::Key<std::int64_t>& key, int lo, int hi) {
    auto* row = new QWidget(menu);
    auto* l = new QHBoxLayout(row);
    l->setContentsMargins(space(Space::M), metrics::tight, space(Space::M), metrics::tight);  // as a menu item
    l->addWidget(new QLabel(label, row), 1);
    auto* box = new QSpinBox(row);
    box->setRange(lo, hi);
    box->setValue(static_cast<int>(store_.get(key)));
    l->addWidget(box);
    connect(box, &QSpinBox::valueChanged, this, [this, name = std::string(key.name)](int v) {
      (void)store_.set(name, settings::Value(static_cast<std::int64_t>(v)), settings::Scope::User);
    });
    auto* action = new QWidgetAction(menu);
    action->setDefaultWidget(row);
    menu->addAction(action);
  };
  number(tr("Characters at least"), keys::strings_min_length, 2, 1000);
  number(tr("Alignment"), keys::strings_alignment, 1, 64);
  const auto flag = [&](const QString& label, const settings::Key<bool>& key) {
    QAction* a = menu->addAction(label);
    a->setCheckable(true);
    a->setChecked(store_.get(key));
    connect(a, &QAction::toggled, this, [this, name = std::string(key.name)](bool on) { (void)store_.set(name, settings::Value(on), settings::Scope::User); });
  };
  flag(tr("Ending with a NUL"), keys::strings_null_terminated);
  flag(tr("ASCII (1-, 2- and 4-byte units)"), keys::strings_ascii);
  flag(tr("Pascal Strings Only"), keys::strings_pascal);
  ItemMenu* models = menu->addMenu(tr("Word Model"));
  connect(models, &QMenu::aboutToShow, this, [this, models] { fill_models(models); });
  flag(tr("Words Only"), keys::strings_words_only);
  ItemMenu* charsets = menu->addMenu(tr("Other Charsets"));
  // The charset picker: the bytes of the string selected (or at the cursor) read in each.
  QAction* pick = charsets->addAction(icon("languages"), tr("Choose from the Bytes Here\u2026"));
  pick->setObjectName(QStringLiteral("StringsChooseCharsets"));
  pick->setToolTip(tr("Read the selected string's bytes, or those at the cursor, in each charset, and tick the ones to search in"));
  connect(pick, &QAction::triggered, this, [this] {
    if (const QString why = choose_charsets(); !why.isEmpty()) notify_refusal(&panel_, why);
  });
  charsets->addSeparator();
  connect(charsets, &QMenu::aboutToShow, this, [this, charsets] {
    // Ticked as the setting is now (the picker or another window may have changed it).
    const settings::StringList chosen = store_.get(keys::strings_charsets);
    for (QAction* a : charsets->actions()) {
      if (!a->isCheckable()) continue;
      const QSignalBlocker quiet(a);
      a->setChecked(std::ranges::find(chosen, a->text().toStdString()) != chosen.end());
    }
  });
  for (const std::string& name : program::charset_names()) {
    if (name == "US-ASCII") continue;
    QAction* a = charsets->addAction(QString::fromStdString(name));
    a->setCheckable(true);
    const settings::StringList chosen = store_.get(keys::strings_charsets);
    a->setChecked(std::ranges::find(chosen, name) != chosen.end());
    connect(a, &QAction::toggled, this, [this, name](bool on) {
      settings::StringList now = store_.get(keys::strings_charsets);
      std::erase(now, name);
      if (on) now.push_back(name);
      (void)store_.set(keys::strings_charsets.name, settings::Value(now), settings::Scope::User);
    });
  }
  {
    // Encoded Strings' options and filters, for the charsets.
    ItemMenu* filters = menu->addMenu(tr("Charset Filters"));
    const auto filter = [&](const QString& label, const settings::Key<bool>& key) {
      QAction* a = filters->addAction(label);
      a->setCheckable(true);
      a->setChecked(store_.get(key));
      connect(a, &QAction::toggled, this, [this, name = std::string(key.name)](bool on) { (void)store_.set(name, settings::Value(on), settings::Scope::User); });
    };
    filter(tr("Align Start of String"), keys::strings_encoded_align_start);
    filter(tr("Truncate at Reference"), keys::strings_encoded_break_on_ref);
    filters->addSeparator();
    filter(tr("Exclude Codec Errors"), keys::strings_encoded_exclude_codec_errors);
    filter(tr("Exclude Control Characters"), keys::strings_encoded_exclude_control);
    filter(tr("Exclude Invalid Strings (Word Model)"), keys::strings_encoded_require_valid);
    filters->addSeparator();
    ItemMenu* scripts = filters->addMenu(tr("Required Script"));
    connect(scripts, &QMenu::aboutToShow, this, [this, scripts] { fill_scripts(scripts); });
    filter(tr("Allow Latin (A-Z)"), keys::strings_encoded_allow_latin);
    filter(tr("Allow Common (0-9, !?)"), keys::strings_encoded_allow_common);
    filter(tr("Allow Any Other Script"), keys::strings_encoded_allow_other);
  }
  // How they're made, and Make Char Array.
  menu->addSeparator();
  connect(menu->addAction(tr("Make Char Array")), &QAction::triggered, this, [this] { (void)make_selected(true); });
  ItemMenu* make_menu = menu->addMenu(tr("Making Strings"));
  {
    // Offset: characters to leave out at the start, for this session (StringTableProvider's).
    auto* row = new QWidget(make_menu);
    auto* l = new QHBoxLayout(row);
    l->setContentsMargins(space(Space::M), metrics::tight, space(Space::M), metrics::tight);  // as a menu item
    l->addWidget(new QLabel(tr("Skip characters"), row), 1);
    offset_ = new QSpinBox(row);
    offset_->setRange(0, 1 << 16);
    l->addWidget(offset_);
    auto* action = new QWidgetAction(make_menu);
    action->setDefaultWidget(row);
    make_menu->addAction(action);
  }
  const auto make_flag = [&](const QString& label, const settings::Key<bool>& key) {
    QAction* a = make_menu->addAction(label);
    a->setCheckable(true);
    a->setChecked(store_.get(key));
    connect(a, &QAction::toggled, this, [this, name = std::string(key.name)](bool on) { (void)store_.set(name, settings::Value(on), settings::Scope::User); });
  };
  make_flag(tr("Auto Label"), keys::strings_make_auto_label);
  make_flag(tr("Include Alignment Nulls"), keys::strings_make_alignment_nulls);
  make_flag(tr("Truncate If Needed"), keys::strings_make_truncate);
  options_->setMenu(menu);
  make_ = new QPushButton(tr("Make String"), &panel_);
  make_->setToolTip(tr("Make the candidates selected strings, one step of undo"));
  for (QWidget* part : {static_cast<QWidget*>(toggle_), static_cast<QWidget*>(options_), static_cast<QWidget*>(make_)}) panel_.bar()->addWidget(part);
  options_->setVisible(false);
  make_->setVisible(false);
  connect(toggle_, &QAbstractButton::toggled, this, [this](bool on) {
    options_->setVisible(on);
    make_->setVisible(on);
    if (!on) {
      timer_->stop();
      run_.reset();
      found_.clear();
      stats_ = {};
    }
    Q_EMIT toggled(on);
  });
  connect(make_, &QPushButton::clicked, this, [this] { (void)make_selected(); });
  // A changed option finds them again.
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    const bool ours = std::ranges::any_of(changed, [](const std::string& key) { return key.starts_with("strings.candidates."); });
    if (ours && enabled() && view_ != nullptr) refresh(view_, document_);
  });
}

StringCandidates::~StringCandidates() = default;

bool StringCandidates::enabled() const { return toggle_->isChecked(); }

void StringCandidates::set_enabled(bool on) { toggle_->setChecked(on); }

bool StringCandidates::running() const { return run_ != nullptr; }

void StringCandidates::set_offset(int chars) { offset_->setValue(chars); }

std::shared_ptr<const search::StringModel> StringCandidates::word_model() {
  const std::string name = store_.get(keys::strings_word_model);
  if (name.empty() || document_ == nullptr) return nullptr;
  if (name == words_name_) return words_;
  words_name_ = name;
  words_.reset();
  // A .sng file, or one by name in the install's stringngrams, as NGramUtils finds it.
  std::filesystem::path file = name;
  std::error_code ec;
  if (!std::filesystem::is_regular_file(file, ec)) {
    file = analysis::find_data_file(analysis::module_data_dirs(document_->install_root()), std::filesystem::path("stringngrams") / (name.ends_with(".sng") ? name : name + ".sng"));
  }
  if (auto loaded = search::StringModel::load(file)) words_ = std::make_shared<const search::StringModel>(std::move(*loaded));
  return words_;
}

std::shared_ptr<const search::TrigramModel> StringCandidates::trigram_model() {
  const std::string name = store_.get(keys::strings_word_model);
  if (name.empty() || document_ == nullptr) return nullptr;
  if (name == trigrams_name_) return trigrams_;
  trigrams_name_ = name;
  trigrams_.reset();
  std::filesystem::path file = name;
  std::error_code ec;
  if (!std::filesystem::is_regular_file(file, ec)) {
    file = analysis::find_data_file(analysis::module_data_dirs(document_->install_root()), std::filesystem::path("stringngrams") / (name.ends_with(".sng") ? name : name + ".sng"));
  }
  if (auto loaded = search::TrigramModel::load(file)) trigrams_ = std::make_shared<const search::TrigramModel>(std::move(*loaded));
  return trigrams_;
}

void StringCandidates::fill_scripts(ItemMenu* menu) {
  // The scripts the last search's charset strings had, with how many had each, and the one
  // chosen.
  menu->clear();
  auto* group = new QActionGroup(menu);
  const std::string chosen = store_.get(keys::strings_encoded_required_script);
  const auto add = [&](const QString& label, const std::string& value) {
    QAction* a = menu->addAction(label);
    a->setCheckable(true);
    a->setChecked(value == chosen);
    group->addAction(a);
    connect(a, &QAction::triggered, this, [this, value] { (void)store_.set(keys::strings_encoded_required_script.name, settings::Value(value), settings::Scope::User); });
  };
  add(tr("Any"), "");
  std::map<std::string, std::size_t> scripts = stats_.scripts;
  if (!chosen.empty()) scripts.try_emplace(chosen, 0);
  for (const auto& [script, count] : scripts) add(tr("%1 (%2)").arg(QString::fromStdString(script)).arg(count), script);
}

QString StringCandidates::left_out() const {
  const std::size_t gone = stats_.excluded();
  return gone == 0 ? QString() : tr("%1 left out").arg(QLocale().toString(static_cast<qulonglong>(gone)));
}

QString StringCandidates::left_out_why() const {
  if (stats_.excluded() == 0) return {};
  QStringList why;
  const auto line = [&](std::size_t n, const QString& what) {
    if (n > 0) why << tr("%1 %2").arg(n).arg(what);
  };
  line(stats_.length, tr("too short"));
  line(stats_.codec_errors, tr("with codec errors"));
  line(stats_.control, tr("with control characters"));
  line(stats_.required_script, tr("without the required script"));
  line(stats_.other_scripts, tr("with other scripts"));
  line(stats_.latin, tr("with Latin letters"));
  line(stats_.common, tr("with Common characters"));
  line(stats_.invalid, tr("invalid by the word model"));
  return tr("Of %1 strings in the charsets: %2").arg(stats_.total).arg(why.join(QStringLiteral(", ")));
}

void StringCandidates::fill_models(ItemMenu* menu) {
  menu->clear();
  auto* group = new QActionGroup(menu);
  const std::string chosen = store_.get(keys::strings_word_model);
  const auto add = [&](const QString& label, const std::string& value) {
    QAction* a = menu->addAction(label);
    a->setCheckable(true);
    a->setChecked(value == chosen);
    group->addAction(a);
    connect(a, &QAction::triggered, this, [this, value] { (void)store_.set(keys::strings_word_model.name, settings::Value(value), settings::Scope::User); });
  };
  add(tr("None"), "");
  // The install's models, and the one chosen if it's a file of the user's.
  std::set<std::string> names;
  if (document_ != nullptr) {
    for (const std::filesystem::path& dir : analysis::module_data_dirs(document_->install_root())) {
      std::error_code ec;
      for (const auto& entry : std::filesystem::directory_iterator(dir / "stringngrams", ec)) {
        if (entry.path().extension() == ".sng") names.insert(entry.path().filename().string());
      }
    }
  }
  if (!chosen.empty()) names.insert(chosen);
  for (const std::string& n : names) add(QString::fromStdString(n), n);
}

void StringCandidates::refresh(ListingView* view, std::shared_ptr<ProgramDocument> document) {
  timer_->stop();
  run_.reset();
  found_.clear();
  view_ = view;
  document_ = std::move(document);
  if (view_ == nullptr || !enabled()) return;
  search::StringQuery q;
  q.min_length = static_cast<int>(store_.get(keys::strings_min_length));
  q.alignment = static_cast<int>(store_.get(keys::strings_alignment));
  q.null_terminated = store_.get(keys::strings_null_terminated);
  q.ascii = store_.get(keys::strings_ascii);
  for (const std::string& c : store_.get(keys::strings_charsets)) q.charsets.push_back(c);
  q.pascal = store_.get(keys::strings_pascal);
  q.words = word_model();
  q.words_only = q.words != nullptr && store_.get(keys::strings_words_only);
  q.align_start = store_.get(keys::strings_encoded_align_start);
  q.break_on_ref = store_.get(keys::strings_encoded_break_on_ref);
  q.exclude_codec_errors = store_.get(keys::strings_encoded_exclude_codec_errors);
  q.exclude_control = store_.get(keys::strings_encoded_exclude_control);
  q.required_script = store_.get(keys::strings_encoded_required_script);
  q.allow_latin = store_.get(keys::strings_encoded_allow_latin);
  q.allow_common = store_.get(keys::strings_encoded_allow_common);
  q.allow_other = store_.get(keys::strings_encoded_allow_other);
  q.require_valid = store_.get(keys::strings_encoded_require_valid);
  if (q.require_valid) q.valid = trigram_model();
  auto made = search::find_strings(view_->model(), q, {}, static_cast<std::size_t>(store_.get(keys::search_max_results)));
  if (!made) {
    panel_.clear(QString::fromStdString(made.error().message));
    return;
  }
  run_ = std::move(*made);
  panel_.show_loading(tr("Finding strings…"));
  step();
}

void StringCandidates::step() {
  if (!run_) return;
  if (run_->step(std::chrono::milliseconds(25))) {
    panel_.show_loading(tr("Finding strings… %1%").arg(run_->percent()));
    timer_->start(0);
    return;
  }
  found_ = run_->results().matches;
  if (const search::EncodedStats* st = search::encoded_stats(*run_)) stats_ = *st;
  run_.reset();
  show_rows();
  Q_EMIT changed();
}

void StringCandidates::show_rows() {
  if (view_ == nullptr) return;
  listing::ListingModel* m = &view_->model();
  // The defined strings, then the candidates that aren't one, in address order.
  struct Row {
    Address address;
    QString status, text, type;
    std::uint64_t length = 0;
    bool candidate = false;
    std::optional<bool> word;
    QString scripts;
    bool codec_error = false;
  };
  // FoundDefinedStringIterator: the defined strings get Is Word too, and Words Only keeps them
  // to the words.
  const std::shared_ptr<const search::StringModel> words = word_model();
  const bool words_only = words != nullptr && store_.get(keys::strings_words_only);
  auto rows = std::make_shared<std::vector<Row>>();
  for (const auto& [address, d] : m->defined_data()) {
    const program::StringData sd = program::string_data(m->program(), m->types(), m->data_settings(), d);
    if (!sd.is_string || !sd.value) continue;
    std::optional<bool> word;
    if (words != nullptr) word = words->is_word(*sd.value);
    if (words_only && word != true) continue;
    rows->push_back({d.address, status_text(static_cast<std::int64_t>(search::StringStatus::Defined)),
                     QString::fromUcs4(sd.value->data(), static_cast<qsizetype>(sd.value->size())), QString::fromStdString(m->types().display_name(d.type)),
                     static_cast<std::uint64_t>(d.length), false, word, QString()});
  }
  for (const search::Match& c : found_) {
    if (c.value == static_cast<std::int64_t>(search::StringStatus::Defined)) continue;
    rows->push_back({c.address, status_text(c.value.value_or(0)), QString::fromStdString(c.text), QString::fromStdString(c.field), c.length, true, c.word, QString()});
  }
  for (Row& r : *rows) {
    const std::u32string text = r.text.toStdU32String();
    const search::StringInfo info = search::string_info(text);
    QStringList names;
    for (const std::string& n : info.scripts) names << QString::fromStdString(n);
    r.scripts = names.join(QStringLiteral(", "));
    r.codec_error = info.codec_error;
  }
  std::ranges::stable_sort(*rows, {}, &Row::address);
  const auto row = [rows](int r) -> const Row& { return (*rows)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(rows->size());
  t.columns = {
      {"location", tr("Location"), [row](int r) { return QString::fromStdString(program::ghidra_address_string(row(r).address)); },
       [row](int a, int b) { return row(a).address < row(b).address; }, false, true},
      {"status", tr("Status"), [row](int r) { return row(r).status; }},
      {"value", tr("String Value"), [row](int r) { return row(r).text; }},
      {"type", tr("Type"), [row](int r) { return row(r).type; }},
      {"length", tr("Length"), [row](int r) { return QString::number(row(r).length); }, [row](int a, int b) { return row(a).length < row(b).length; }, true},
  };
  if (words != nullptr) {
    t.columns.push_back({"word", tr("Is Word"), [row](int r) { return row(r).word == true ? tr("Word") : QString(); }});
  }
  t.columns.push_back({"scripts", tr("Script"), [row](int r) { return row(r).scripts; }});
  t.columns.push_back({"codec", tr("Codec Errors"), [row](int r) { return row(r).codec_error ? tr("Yes") : QString(); }});
  t.address = [row](int r) { return std::optional<Address>(row(r).address); };
  t.tinted = "status";
  t.tint = [row](int r) -> std::string_view {
    if (!row(r).candidate) return "";
    return row(r).status == status_text(static_cast<std::int64_t>(search::StringStatus::Conflict)) ? "ui.warning" : "ui.accent";
  };
  t.stretch = "value";
  t.all_columns = true;
  t.summary = [out = left_out()] { return out.isEmpty() ? QStringList() : QStringList{out}; };
  t.summary_tip = left_out_why();
  panel_.set_rows(std::move(t));
}

QString StringCandidates::choose_charsets() {
  if (view_ == nullptr) return tr("No program is open");
  const listing::ListingModel& m = view_->model();
  // The first string selected (a candidate's bytes as found), else what's at the cursor.
  Address at = view_->cursor_address();
  std::optional<int> length;
  if (const std::vector<Address> selected = panel_.selected_addresses(); !selected.empty()) {
    at = selected.front();
    for (const search::Match& c : found_) {
      if (c.address == at) length = static_cast<int>(std::min<std::uint64_t>(c.length, 4096));
    }
  }
  const std::vector<std::uint8_t> bytes = charset_preview_bytes(m, at, length, store_.get(keys::strings_charset_picker_bytes));
  if (bytes.empty()) return tr("There are no bytes there to read");
  std::vector<std::string> offered;
  for (const std::string& n : program::charset_names()) {
    if (n != "US-ASCII") offered.push_back(n);  // ASCII is a choice of its own
  }
  const settings::StringList now = store_.get(keys::strings_charsets);
  const std::optional<std::vector<std::string>> got =
      pick_charsets(&panel_, bytes, m.program().big_endian(), at, offered, std::vector<std::string>(now.begin(), now.end()));
  if (!got) return {};
  (void)store_.set(keys::strings_charsets.name, settings::Value(settings::StringList(got->begin(), got->end())), settings::Scope::User);
  return {};
}

QString StringCandidates::make_selected(bool char_array) {
  if (document_ == nullptr || view_ == nullptr) return tr("No program is open");
  std::vector<search::Match> chosen;
  for (const Address a : panel_.selected_addresses()) {
    for (const search::Match& c : found_) {
      if (c.address == a && c.value != static_cast<std::int64_t>(search::StringStatus::Defined)) chosen.push_back(c);
    }
  }
  if (chosen.empty()) return tr("Select candidates that aren't defined");
  changeset::MakeStringOptions options;
  options.offset = offset_->value();
  options.alignment = static_cast<int>(store_.get(keys::strings_alignment));
  options.auto_label = store_.get(keys::strings_make_auto_label);
  options.alignment_nulls = store_.get(keys::strings_make_alignment_nulls);
  options.truncate = store_.get(keys::strings_make_truncate);
  options.char_array = char_array;
  const QString label = char_array ? tr("Make Char Arrays") : tr("Make Strings");
  // Where each starts, past the characters left out, and what's there now.
  const listing::ListingModel& m = view_->model();
  std::vector<std::pair<Address, std::optional<std::string>>> starts;
  for (const search::Match& c : chosen) {
    const bool wide = c.field == "unicode" || c.field == "PascalUnicode";
    const int field = c.field == "PascalString255" ? 1 : c.field == "PascalString" || c.field == "PascalUnicode" ? 2 : 0;
    const std::uint64_t skip = options.offset == 0 ? 0 : static_cast<std::uint64_t>(field + options.offset * (wide ? 2 : c.field == "unicode32" ? 4 : 1));
    const Address at{c.address.space, c.address.offset + skip};
    starts.emplace_back(at, m.data_type_at(at));
  }
  if (auto done = document_->apply_changeset(changeset::make_strings(chosen, label.toStdString(), options)); !done) {
    return QString::fromStdString(done.error().message);
  }
  // What was made: new data where each starts (MakeStringsTask leaves out what's in the way
  // unless it may cut it short).
  int made = 0;
  for (const auto& [at, was] : starts) {
    const std::optional<std::string> now = m.data_type_at(at);
    if (now && now != was) ++made;
  }
  refresh(view_, document_);
  const int left = static_cast<int>(chosen.size()) - made;
  if (left == 0) return tr("%n string(s) made", nullptr, made);
  return tr("%1 made, %2 not: something else is in the way (Truncate If Needed cuts them short)").arg(made).arg(left);
}

}  // namespace geryon::ui

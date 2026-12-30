#include "geryon/ui/first_run.hh"

#include <QApplication>
#include <QFile>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/paths.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui_core/design.hh"
#include "icon_label.hh"
#include "settings_home.hh"
#include "settings_rows.hh"

namespace geryon::ui {

using settings::Scope;
using settings::Spec;
using settings::Value;
using settings_window::Choices;
using settings_window::PresetCards;
using settings_window::RowHost;
using settings_window::ThemeStrip;

namespace {

QLabel* text_label(const QString& text, TextRole role, QWidget* parent, bool quiet = false) {
  auto* l = new QLabel(text, parent);
  l->setTextFormat(Qt::PlainText);
  l->setWordWrap(true);
  set_text_role(l, role);
  if (quiet) l->setProperty("quiet", true);
  return l;
}

constexpr std::string_view kCodeSize = "appearance.code_font.size";
constexpr std::string_view kUiSize = "appearance.ui_font.size";
constexpr std::string_view kAi = "ai.enabled";

/// The steps of the text size: the code font's size, and the interface's in points from the
/// desktop's (0: the desktop's own).
struct TextStep {
  const char* words;
  double code;
  double ui;
};
constexpr TextStep kSteps[] = {{"Smaller", 9.0, -1.0}, {"Regular", 10.0, 0.0}, {"Larger", 12.0, 2.0}, {"Largest", 14.0, 4.0}};

/// The page's edits: your settings, saved as they're made; what each was before, so Skip can
/// put them back.
class Host final : public RowHost {
 public:
  Host(settings::Store& store, settings::StandardDirs dirs) : store_(store), dirs_(std::move(dirs)) {}

  [[nodiscard]] const settings::Store& store() const override { return store_; }
  [[nodiscard]] settings::Context context() const override { return {}; }
  [[nodiscard]] Scope scope() const override { return Scope::User; }
  [[nodiscard]] const Choices* choices(std::string_view) const override { return nullptr; }
  Result<void> set(const Spec& spec, const Value& value) override {
    note(spec.key);
    if (auto done = store_.set(spec.key, value, Scope::User); !done) return done;
    return saved();
  }
  Result<void> reset(const Spec& spec) override {
    note(spec.key);
    if (auto done = store_.reset(spec.key, Scope::User); !done) return done;
    return saved();
  }
  /// Told after each change: the page's pictures and cards read their values again.
  std::function<void()> changed;
  void row_menu(const Spec&, QWidget*) override {}

  Result<void> put(std::string_view key, const Value& value) {
    const Spec* spec = store_.registry().find(key);
    if (spec == nullptr) return {};
    return set(*spec, value);
  }
  Result<void> take_out(std::string_view key) {
    const Spec* spec = store_.registry().find(key);
    if (spec == nullptr) return {};
    return reset(*spec);
  }
  /// Your values before the page, set again (or taken out where you had none).
  void put_back() {
    for (const auto& [key, was] : before_) {
      if (was) {
        (void)store_.set(key, *was, Scope::User);
      } else {
        (void)store_.reset(key, Scope::User);
      }
    }
    if (!before_.empty()) (void)settings::save_scope(store_, Scope::User, dirs_.user);
    before_.clear();
  }

 private:
  Result<void> saved() {
    auto done = settings::save_scope(store_, Scope::User, dirs_.user);
    if (changed) changed();
    return done;
  }

  void note(const std::string& key) {
    if (before_.contains(key)) return;
    std::optional<Value> was;
    if (const auto layer = store_.writable_layer(Scope::User)) {
      if (auto it = layer->values.find(key); it != layer->values.end()) was = it->second;
    }
    before_.emplace(key, std::move(was));
  }

  settings::Store& store_;
  settings::StandardDirs dirs_;
  std::map<std::string, std::optional<Value>> before_;
};

/// A row of Settings' put in one of these cards, which has the margins it brings.
void flush(QLayout* row) {
  row->setContentsMargins(0, 0, 0, 0);
  for (int i = 0; i < row->count(); ++i) {
    if (QLayout* inner = row->itemAt(i)->layout()) inner->setContentsMargins(0, 0, 0, 0);
  }
}

/// A card of the page: a heading with its glyph, a line, and what to choose.
QFrame* card(const QString& title, const char* glyph, const QString& line, QWidget* parent, QVBoxLayout*& body) {
  auto* frame = new QFrame(parent);
  frame->setObjectName(QStringLiteral("FirstRunCard"));
  auto* v = new QVBoxLayout(frame);
  v->setContentsMargins(space(Space::L), space(Space::M), space(Space::L), space(Space::L));
  v->setSpacing(space(Space::S));
  auto* head = new QHBoxLayout;
  head->setSpacing(space(Space::S));
  auto* mark = new QLabel(frame);
  const int px = icon_px(IconSize::Row);
  set_label_icon(mark, glyph, px);
  head->addWidget(mark);
  head->addWidget(text_label(title, TextRole::Strong, frame));
  head->addStretch(1);
  v->addLayout(head);
  if (!line.isEmpty()) v->addWidget(text_label(line, TextRole::Small, frame, true));
  body = v;
  return frame;
}

/// The step the sizes are at now, if one.
int step_now(const settings::Store& store) {
  const auto code = store.resolve(kCodeSize);
  if (!code) return -1;
  const double size = std::get<double>(code->value);
  for (int i = 0; i < static_cast<int>(std::size(kSteps)); ++i) {
    if (std::abs(kSteps[i].code - size) < 0.01) return i;
  }
  return -1;
}

}  // namespace

std::filesystem::path first_run_marker() { return paths::user_state_dir() / "first_run_shown"; }

bool first_run_due(const settings::StandardDirs& dirs) {
  std::error_code ec;
  return !std::filesystem::exists(dirs.user / settings::kManagedFileName, ec) && !std::filesystem::exists(first_run_marker(), ec);
}

void show_first_run(MainWindow& window, settings::Store& store, const settings::StandardDirs& dirs, const FirstRunGhidra& ghidra) {
  // Marked first: a page that crashes Geryon isn't shown again at the next start.
  {
    std::error_code ec;
    std::filesystem::create_directories(first_run_marker().parent_path(), ec);
    QFile marker(QString::fromStdString(first_run_marker().string()));
    if (marker.open(QIODevice::WriteOnly)) marker.close();
  }
  Host host(store, dirs);
  // The desktop's interface size, before the page changes it.
  const double desktop_pt = QApplication::font().pointSizeF() > 0 ? QApplication::font().pointSizeF() : 10.0;

  FormDialog dialog(&window, QStringLiteral("first_run"), QSize(860, 0));
  dialog.setObjectName(QStringLiteral("FirstRun"));
  dialog.set_title(QObject::tr("First Steps"));
  dialog.set_state(QObject::tr("Four choices to start with. Each is a setting of yours, on Settings ▸ Home afterwards."));
  dialog.set_icon("wand");
  QVBoxLayout* page = dialog.body();
  page->setSpacing(space(Space::L));

  // Ghidra, when there's none: what Geryon reads from it, and the way to point at one.
  if (ghidra.missing) {
    QVBoxLayout* b = nullptr;
    QFrame* frame = card(QObject::tr("Ghidra"), "triangle-alert",
                         QObject::tr("No Ghidra install was found. Geryon reads processors, function IDs and type archives from one."), &dialog, b);
    frame->setObjectName(QStringLiteral("FirstRunGhidra"));
    auto* acts = new QHBoxLayout;
    acts->setSpacing(space(Space::M));
    auto* choose = new QPushButton(QObject::tr("Choose folder…"), frame);
    choose->setObjectName(QStringLiteral("FirstRunChooseGhidra"));
    choose->setAutoDefault(false);
    auto* details = new QPushButton(QObject::tr("Details…"), frame);
    details->setObjectName(QStringLiteral("FirstRunGhidraDetails"));
    details->setAutoDefault(false);
    acts->addWidget(choose);
    acts->addWidget(details);
    acts->addStretch(1);
    b->addLayout(acts);
    QObject::connect(choose, &QPushButton::clicked, frame, [frame, choose, run = ghidra.choose] {
      if (!run || !run()) return;
      choose->setEnabled(false);
      if (auto* line = frame->findChild<QLabel*>(); line != nullptr) line->setText(QObject::tr("Found."));
    });
    QObject::connect(details, &QPushButton::clicked, frame, [run = ghidra.details] {
      if (run) run();
    });
    page->addWidget(frame);
  }

  // Look: the themes as pictures.
  ThemeStrip* strip = nullptr;
  {
    QVBoxLayout* b = nullptr;
    QFrame* frame = card(QObject::tr("Look"), "palette", {}, &dialog, b);
    strip = new ThemeStrip(host, frame);
    flush(strip->layout());
    b->addWidget(strip);
    page->addWidget(frame);
  }
  // Keys: the presets, with a few of their keys.
  PresetCards* presets = nullptr;
  {
    QVBoxLayout* b = nullptr;
    QFrame* frame = card(QObject::tr("Keys"), "keyboard", QObject::tr("The keys your fingers know. Each can be changed after, on Keys and commands."), &dialog, b);
    presets = new PresetCards(host, window.keymaps(), frame);
    presets->set_foot_shown(false);
    flush(presets->layout());
    b->addWidget(presets);
    page->addWidget(frame);
  }
  // Text size, and AI, side by side.
  auto* pair = new QHBoxLayout;
  pair->setSpacing(space(Space::L));
  QLabel* sample = nullptr;
  {
    QVBoxLayout* b = nullptr;
    QFrame* frame = card(QObject::tr("Text size"), "type", QObject::tr("The code and the interface together; each can be set apart on Appearance."), &dialog, b);
    QStringList words;
    for (const TextStep& s : kSteps) words << QObject::tr(s.words);
    sample = new QLabel(QStringLiteral("int parse_record(session *ctx, byte *buf)"), frame);
    sample->setObjectName(QStringLiteral("FirstRunSample"));
    sample->setFont(code_font(store));
    QWidget* sizes = choice_control(words, step_now(store), frame, [&host, &store, sample, desktop_pt](int i) {
      const TextStep& s = kSteps[static_cast<std::size_t>(i)];
      (void)host.put(kCodeSize, s.code);
      if (s.ui == 0.0) {
        (void)host.take_out(kUiSize);
      } else {
        (void)host.put(kUiSize, std::round((desktop_pt + s.ui) * 2.0) / 2.0);
      }
      sample->setFont(code_font(store));
    });
    sizes->setObjectName(QStringLiteral("FirstRunTextSize"));
    b->addWidget(sizes, 0, Qt::AlignLeft);
    b->addWidget(sample);
    b->addStretch(1);
    pair->addWidget(frame, 1);
  }
  bool ai_now = false;
  {
    QVBoxLayout* b = nullptr;
    QFrame* frame = card(QObject::tr("AI"), "sparkles", {}, &dialog, b);
    const auto on = store.resolve(kAi);
    const bool enabled = on && std::get<bool>(on->value);
    QLabel* says = text_label({}, TextRole::Small, frame, true);
    says->setObjectName(QStringLiteral("FirstRunAiLine"));
    says->setWordWrap(true);
    const auto say = [says](int i) {
      says->setText(i == 0   ? QObject::tr("After Start, Settings opens at AI ▸ Profiles to add one. A key is asked for in its own prompt.")
                    : i == 1 ? QObject::tr("Nothing now: AI ▸ Profiles is in Settings when you want it.")
                             : QObject::tr("The AI's commands and panels are off. AI features on Settings ▸ Home turns them on."));
    };
    QWidget* when = choice_control({QObject::tr("Now"), QObject::tr("Later"), QObject::tr("Never")}, enabled ? 1 : 2, frame, [&host, &ai_now, say](int i) {
      ai_now = i == 0;
      if (i == 2) {
        (void)host.put(kAi, false);
      } else {
        (void)host.take_out(kAi);
      }
      say(i);
    });
    when->setObjectName(QStringLiteral("FirstRunAi"));
    say(enabled ? 1 : 2);
    b->addWidget(when, 0, Qt::AlignLeft);
    b->addWidget(says);
    b->addStretch(1);
    pair->addWidget(frame, 1);
  }
  page->addLayout(pair);
  host.changed = [strip, presets]() {
    strip->refresh({});
    presets->refresh({});
  };

  QPushButton* skip = dialog.add_secondary(QObject::tr("Skip"));
  skip->setObjectName(QStringLiteral("FirstRunSkip"));
  QObject::connect(skip, &QPushButton::clicked, &dialog, [&dialog, &host] {
    host.put_back();
    dialog.reject();
  });
  QPushButton* start = dialog.set_accept(QObject::tr("Start"));
  dialog.cancel_button()->hide();  // Skip says it: the picks go back
  // Focus on Start, not on the first picture (its ring would read as chosen).
  QTimer::singleShot(0, start, [start] { start->setFocus(Qt::OtherFocusReason); });
  const int result = dialog.exec();
  if (result != QDialog::Accepted) {
    host.put_back();
    return;
  }
  if (ai_now) window.show_settings_page(QStringLiteral("ai.profiles"));
}

}  // namespace geryon::ui

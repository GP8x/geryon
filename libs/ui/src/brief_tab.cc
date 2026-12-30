#include "geryon/ui/brief_tab.hh"

#include <QPointer>
#include <QLocale>
#include <QKeyEvent>
#include <QFileInfo>
#include <QStackedWidget>
#include <QPlainTextEdit>
#include <QBoxLayout>
#include <QDateTime>
#include <QFileDialog>
#include <QGridLayout>
#include <QJsonObject>
#include <QLabel>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QScrollBar>

#include <array>
#include <fstream>

#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/project/project.hh"
#include "geryon/ai/brief.hh"
#include "geryon/ui/notes_tab.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_commands.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_panels.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/answer_view.hh"
#include "geryon/ui/assistant.hh"
#include "geryon/ui/code_ai.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/proposed_edit.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

using nlohmann::json;

namespace {

QString q(const std::string& s) { return QString::fromStdString(s); }

QString text_of(const json& j, const char* key) { return j.is_object() && j.contains(key) && j[key].is_string() ? q(j[key].get<std::string>()) : QString(); }

QStringList list_of(const json& j, const char* key) {
  QStringList out;
  if (j.is_object() && j.contains(key) && j[key].is_array()) {
    for (const json& x : j[key]) {
      if (x.is_string()) out << q(x.get<std::string>());
    }
  }
  return out;
}

/// Under this width the text has the tab to itself.
constexpr int kNarrow = 640;

QLabel* heading(const QString& text, TextRole role, QWidget* parent) {
  auto* l = new QLabel(text, parent);
  l->setWordWrap(true);
  set_text_role(l, role);
  return l;
}

}  // namespace

BriefTab::BriefTab(MainWindow& window, QString program, QWidget* parent) : EditorTab(parent), window_(window), program_(std::move(program)) {
  setObjectName(QStringLiteral("BriefTab"));
  auto* col = new QVBoxLayout(this);
  col->setContentsMargins(0, 0, 0, 0);
  col->setSpacing(0);
  // Above it: Export Markdown, Ask about this.
  auto* bar = new QWidget(this);
  bar->setObjectName(QStringLiteral("BriefBar"));
  auto* b = new QHBoxLayout(bar);
  b->setContentsMargins(space(Space::M), space(Space::XS), space(Space::M), space(Space::XS));
  b->setSpacing(space(Space::S));
  b->addStretch(1);
  auto* export_md = new QPushButton(icon("download"), tr("Export…"), bar);
  export_md->setObjectName(QStringLiteral("BriefExport"));
  export_md->setProperty("quiet", true);
  connect(export_md, &QPushButton::clicked, this, [this] {
    const QString file = QFileDialog::getSaveFileName(this, tr("Export the Brief as Markdown"), program_.section(QLatin1Char('/'), -1) + QStringLiteral("-brief.md"), tr("Markdown (*.md)"));
    if (file.isEmpty()) return;
    if (auto written = export_markdown(file.toStdString()); !written) return notify_error(this, tr("Couldn't export the brief"), q(written.error().message));
    notify(this, tr("Exported %1").arg(QFileInfo(file).fileName()), Tone::Success, folder_note(file));
  });
  b->addWidget(export_md);
  export_ = export_md;
  auto* ask = new QPushButton(icon("message-square", icon_ink(ButtonKind::Primary)), tr("Ask about this"), bar);
  ask->setObjectName(QStringLiteral("BriefAsk"));
  ask->setProperty("primary", true);
  ask->setToolTip(tr("Your next message in the Assistant takes this brief with it"));
  connect(ask, &QPushButton::clicked, this, &BriefTab::ask_about);
  b->addWidget(ask);
  ask_ = ask;
  edit_ = new QPushButton(icon("pencil"), tr("Edit"), bar);
  edit_->setObjectName(QStringLiteral("BriefEdit"));
  edit_->setCheckable(true);
  edit_->setToolTip(tr("The brief as Markdown, to change; Done keeps it"));
  connect(edit_, &QPushButton::toggled, this, &BriefTab::set_editing);
  auto* change = new QPushButton(icon("sparkles", "ui.ai"), tr("Ask for changes…"), bar);
  change->setObjectName(QStringLiteral("BriefAskChanges"));
  change->setProperty("quiet", true);
  change->setToolTip(tr("Have the Assistant change the brief as you say: what it writes comes back as a proposal"));
  b->insertWidget(b->indexOf(edit_), change);
  change_ = change;
  b->addWidget(edit_);
  cancel_ = new QPushButton(tr("Cancel"), bar);
  cancel_->setObjectName(QStringLiteral("BriefCancel"));
  cancel_->setProperty("quiet", true);
  cancel_->hide();
  connect(cancel_, &QPushButton::clicked, this, &BriefTab::cancel_editing);
  b->insertWidget(b->indexOf(edit_), cancel_);
  col->addWidget(bar);
  bar_ = bar;
  changes_ = new ProposedEdit(window_, this);
  col->addWidget(changes_);
  connect(change, &QPushButton::clicked, this, [this] { changes_->ask_with_prompt(program_, tr("brief"), markdown()); });
  pages_ = new QStackedWidget(this);
  read_ = new QWidget(pages_);
  auto* across = new QHBoxLayout(read_);
  across->setContentsMargins(0, 0, 0, 0);
  across->setSpacing(0);
  scroll_ = new QScrollArea(read_);
  scroll_->setFrameShape(QFrame::NoFrame);
  scroll_->setWidgetResizable(true);
  across->addWidget(scroll_, 1);
  pages_->addWidget(read_);
  editor_ = new QPlainTextEdit(pages_);
  editor_->setObjectName(QStringLiteral("BriefEditor"));
  editor_->setFont(code_font(window_.workspace().store()));
  editor_->installEventFilter(this);
  connect(editor_, &QPlainTextEdit::textChanged, this, [this] { Q_EMIT state_changed(); });
  pages_->addWidget(editor_);
  // The Assistant's changes, marked while they wait.
  proposed_ = new DocumentChanges(code_font(window_.workspace().store()), pages_);
  proposed_->setObjectName(QStringLiteral("BriefProposed"));
  connect(proposed_, &DocumentChanges::link, this, [this](const QUrl& url) { go_to_named(window_.workspace(), program_, url); });
  pages_->addWidget(proposed_);
  col->addWidget(pages_, 1);
  connect(changes_, &ProposedEdit::proposed, this, [this](const QString& text) {
    set_editing(false);
    proposed_->show_changes(markdown(), text, names_in(window_.workspace(), program_));
    pages_->setCurrentWidget(proposed_);
  });
  connect(changes_, &ProposedEdit::accepted, this, [this](const QString& text) {
    if (auto kept = keep(text, {.author = "ai", .model = changes_->model().toStdString()}); !kept) notify_error(this, tr("Couldn't keep the brief"), QString::fromStdString(kept.error().message));
  });
  connect(changes_, &ProposedEdit::busy_changed, this, &BriefTab::update_bar);
  connect(&window_.workspace().ai().work(), &AiWork::answer_changed, this, &BriefTab::triage_changed);
  connect(changes_, &ProposedEdit::closed, this, [this] {
    pages_->setCurrentWidget(read_);
    refresh();
  });
  const auto again = [this](const QString& changed) {
    if (changed == program_) refresh();
  };
  connect(&window_.workspace().ai().work(), &AiWork::brief_changed, this, again);
  connect(&window_.workspace(), &Workspace::document_ready, this, again);  // what it names is there from now on
  refresh();
}

QString BriefTab::title() const { return tr("Brief: %1").arg(program_.section(QLatin1Char('/'), -1)); }
QString BriefTab::short_title() const { return program_.section(QLatin1Char('/'), -1); }
QString BriefTab::kind_word() const { return tr("brief"); }

QString BriefTab::tip() const { return tr("The AI's brief of %1: what it does, as its triage said").arg(program_); }

QJsonObject BriefTab::save() const {
  QJsonObject out;
  out[QStringLiteral("kind")] = QStringLiteral("brief");
  out[QStringLiteral("program")] = program_;
  return out;
}

void BriefTab::refresh() {
  AiWork& work = window_.workspace().ai().work();
  const std::optional<ai::Brief> brief = work.brief(program_);
  std::shared_ptr<ProgramDocument> document;
  for (const auto& d : window_.workspace().open_documents()) {
    if (d->path() == program_ && d->loaded()) document = d;
  }
  renamed_ = brief && document != nullptr ? ai::renamed_since(*brief, ai::function_names(document->listing())) : -1;
  const QString name = program_.section(QLatin1Char('/'), -1);
  delete side_;
  side_ = nullptr;
  narrow_ = width() < kNarrow;
  auto* page = new QWidget;
  page->setObjectName(QStringLiteral("BriefPage"));
  auto* main = new QVBoxLayout(page);
  main->setContentsMargins(space(Space::XL), space(Space::L), space(Space::XL), space(Space::L));
  main->setSpacing(space(Space::M));
  if (!brief) {
    main->addWidget(heading(tr("No brief of %1 yet").arg(name), TextRole::Title, page));
    auto* how = new QLabel(tr("A brief says what the program does, where to start and what's still open, and stays with the program."), page);
    how->setWordWrap(true);
    how->setForegroundRole(QPalette::PlaceholderText);
    main->addWidget(how);
    auto* line = new QHBoxLayout;
    line->setSpacing(space(Space::S));
    auto* triage = new QPushButton(icon("sparkles", "ui.window"), tr("Triage %1").arg(name), page);
    triage->setObjectName(QStringLiteral("BriefTriage"));
    triage->setProperty("tone", QStringLiteral("ai"));
    triage->setEnabled(document != nullptr && !triaging());
    triage->setToolTip(document != nullptr ? tr("The AI reads the program's outline and its main functions, and writes the brief") : tr("Open %1 first").arg(name));
    connect(triage, &QPushButton::clicked, this, [this] { this->triage(); });
    line->addWidget(triage);
    if (triaging()) {
      line->addWidget(new ProgressMark(page));
      line->addWidget(new QLabel(tr("Writing the brief…"), page));
    }
    line->addStretch(1);
    main->addLayout(line);
    main->addStretch(1);
    scroll_->setWidget(page);
    page_ = page;
    update_bar();
    Q_EMIT title_changed();
    return;
  }
  update_bar();
  const json& a = brief->answer;
  const answer::Resolve names = names_in(window_.workspace(), program_);
  // Its Markdown, what names something in the program a chip that goes there.
  const auto words = [&](const QString& markdown, const QString& object) {
    auto* view = new AnswerView(page);
    view->setObjectName(object);
    view->set_code_font(code_font(window_.workspace().store()));
    view->set_resolver(names);
    view->set_markdown(markdown);
    connect(view, &AnswerView::link, this, [this](const QUrl& url) { go_to_named(window_.workspace(), program_, url); });
    return view;
  };
  std::vector<std::pair<QString, QWidget*>> sections;  // the outline's
  int under_title = 0;
  const auto titled = [&](const QString& text, qsizetype level) {
    auto* h = heading(text, level == 1 ? TextRole::Title : level == 2 ? TextRole::Heading : TextRole::Strong, page);
    main->addWidget(h);
    if (level == 1 && page->findChild<QLabel*>(QStringLiteral("BriefTitle")) == nullptr) {
      h->setObjectName(QStringLiteral("BriefTitle"));
      under_title = main->count();
      sections.emplace_back(tr("What it does"), h);  // the title is of what it says first
    } else if (level <= 2) {
      sections.emplace_back(text, h);
    }
  };
  QStringList traits;
  if (const auto t = a.find("traits"); t != a.end() && t->is_array()) {
    for (const json& x : *t) traits << text_of(x, "label");
  }
  const auto add_traits = [&] {
    auto* chips = new QWidget(page);
    QLayout* flow = flow_layout(chips);
    for (const json& x : a["traits"]) {
      const QString kind = text_of(x, "kind");
      const Tone tone = kind == QLatin1String("network") ? Tone::Accent : kind == QLatin1String("risk") ? Tone::Warning : kind == QLatin1String("crypto") ? Tone::Ai : Tone::Neutral;
      auto* chip = new Chip(text_of(x, "label"), tone, chips);
      chip->setObjectName(QStringLiteral("BriefTrait"));
      flow->addWidget(chip);
    }
    main->addWidget(chips);
  };
  // Functions, a row each: what it does, and how it's named now; narrow, what it does is under it.
  const auto add_functions = [&](const std::vector<std::pair<QString, QString>>& rows) {
    auto* grid = new QGridLayout;
    grid->setHorizontalSpacing(space(Space::M));
    grid->setVerticalSpacing(space(Space::S));
    int r = 0;
    for (const auto& [f, does] : rows) {
      grid->addWidget(words(QStringLiteral("`%1`").arg(f), QStringLiteral("BriefStartFunction")), r, 0, Qt::AlignTop);
      if (document != nullptr) {
        const listing::ListingModel& m = document->listing();
        const std::optional<program::Address> at = m.find(f.toStdString());
        const program::Function* fn = at ? m.function_at(*at) : nullptr;
        const bool unnamed = fn == nullptr || fn->symbol == nullptr || m.symbols().name(*fn->symbol).starts_with("FUN_");
        auto* state = new Chip(fn == nullptr ? tr("not found") : unnamed ? tr("default name") : tr("named"), fn == nullptr ? Tone::Warning : unnamed ? Tone::Neutral : Tone::Success, page);
        state->setObjectName(QStringLiteral("BriefStartState"));
        grid->addWidget(state, r, narrow_ ? 1 : 2, Qt::AlignTop);
      }
      QWidget* role = words(does, QStringLiteral("BriefStartRole"));
      if (narrow_) {
        grid->addWidget(role, ++r, 0, 1, 3);
      } else {
        grid->addWidget(role, r, 1, Qt::AlignTop);
      }
      ++r;
    }
    grid->setColumnStretch(narrow_ ? 2 : 1, 1);
    main->addLayout(grid);
  };
  // What it talks to, by kind.
  const auto add_talks = [&] {
    const json talks = a.contains("talks_to") ? a["talks_to"] : json::object();
    auto* grid = new QGridLayout;
    grid->setHorizontalSpacing(space(Space::M));
    int r = 0;
    const auto add = [&](const QString& label, const QStringList& said, const QString& as) {
      if (said.isEmpty()) return;
      QStringList shown;
      for (const QString& s : said) shown << as.arg(s);
      auto* l = new QLabel(label, page);
      l->setForegroundRole(QPalette::PlaceholderText);
      grid->addWidget(l, r, 0, Qt::AlignTop);
      grid->addWidget(words(shown.join(QLatin1Char(' ')), QStringLiteral("BriefTalks")), r++, 1);
    };
    add(tr("Imports"), list_of(talks, "imports"), QStringLiteral("`%1`"));
    add(tr("Strings"), list_of(talks, "strings"), QStringLiteral("\"%1\""));
    grid->setColumnStretch(1, 1);
    main->addLayout(grid);
  };
  // A section at a time, as it reads now: what's still as the AI wrote it, and what was changed or
  // is new, with who wrote that at its foot.
  std::vector<std::string> as_written;
  for (const std::string& section : ai::document_sections(ai::written_text(*brief))) as_written.push_back(ai::section_hash(section));
  const std::vector<ai::SectionAuthor> authors = ai::brief_authors(*brief);
  const std::vector<std::string> now = ai::document_sections(ai::brief_text(*brief));
  int yours = 0;  // sections you changed or added
  for (std::size_t i = 0; i < now.size(); ++i) {
    if (i < authors.size() && authors[i].author == "you" && std::ranges::find(as_written, ai::section_hash(now[i])) == as_written.end()) ++yours;
  }
  // Its head: what it is, when, by what, and what of it is yours.
  auto* head = new QHBoxLayout;
  head->setSpacing(space(Space::S));
  head->addWidget(new Chip(tr("AI brief"), Tone::Ai, page), 0, Qt::AlignTop);
  QString said = tr("%1 · written %2 by %3").arg(name, date_text(brief->written), q(brief->profile.empty() ? brief->model : brief->profile)).toHtmlEscaped();
  if (yours > 0) said += QStringLiteral(" · ") + tr("you edited %n section(s)", nullptr, yours);
  if (!brief->edited.empty()) said += QStringLiteral(" · <a href=\"revert\">") + tr("back to how it was written") + QStringLiteral("</a>");
  auto* meta = new QLabel(said, page);
  meta->setObjectName(QStringLiteral("BriefMeta"));
  meta->setTextFormat(Qt::RichText);
  meta->setWordWrap(true);
  meta->setForegroundRole(QPalette::PlaceholderText);
  connect(meta, &QLabel::linkActivated, this, [this] { revert_edits(); });
  head->addWidget(meta, 1);
  main->addLayout(head);
  under_title = main->count();
  for (std::size_t i = 0; i < now.size(); ++i) {
    const bool own = std::ranges::find(as_written, ai::section_hash(now[i])) != as_written.end();
    QString text = q(now[i]).trimmed(), title;
    if (text.startsWith(QLatin1Char('#'))) {
      const QString line = text.section(QLatin1Char('\n'), 0, 0);
      const qsizetype level = std::ranges::find_if(line, [](QChar c) { return c != QLatin1Char('#'); }) - line.begin();
      title = line.mid(level).trimmed().remove(QLatin1Char('`'));
      titled(title, level);
      text = text.section(QLatin1Char('\n'), 1).trimmed();
    }
    // Its traits' line, functions told a line each and what it talks to as they're best read.
    const QString line = traits.join(QStringLiteral(" · "));
    const bool with_traits = !traits.isEmpty() && (text == line || text.endsWith(QLatin1Char('\n') + line));
    if (with_traits) text = text.chopped(line.size()).trimmed();
    static const QRegularExpression told(QStringLiteral("^- `([^`]+)`: (.+)$"));
    std::vector<std::pair<QString, QString>> functions;
    const QStringList lines = text.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString& each : lines) {
      if (const QRegularExpressionMatch m = told.match(each); m.hasMatch()) functions.emplace_back(m.captured(1), m.captured(2));
    }
    if (title == QLatin1String("Where to start") && !functions.empty() && functions.size() == static_cast<std::size_t>(lines.size())) {
      add_functions(functions);
    } else if (own && (text.startsWith(QLatin1String("Imports: `")) || text.startsWith(QLatin1String("Strings: \"")))) {
      add_talks();
    } else if (!text.isEmpty()) {
      main->addWidget(words(text, own ? QStringLiteral("BriefWords") : QStringLiteral("BriefEditedView")));
    }
    if (with_traits) add_traits();
    const QString by = own || i >= authors.size() ? QString() : author_text(authors[i]);
    if (by.isEmpty()) continue;
    auto* foot = heading(by, TextRole::Small, page);
    foot->setObjectName(QStringLiteral("BriefAuthor"));
    foot->setForegroundRole(QPalette::PlaceholderText);
    main->addWidget(foot);
  }
  main->addStretch(1);
  // Beside it: the outline, the sources, how stale. Narrow, all but the outline is a line under
  // the title.
  QWidget* about = narrow_ ? new QWidget(page) : new QWidget(read_);
  about->setObjectName(QStringLiteral("BriefAbout"));
  const auto label = [&](const QString& text) {
    auto* l = heading(text, TextRole::Label, about);
    l->setForegroundRole(QPalette::PlaceholderText);
    return l;
  };
  QStringList from;
  const auto count = [&](const char* key, const QString& one, const QString& many) {
    if (!brief->sources.is_object() || !brief->sources.contains(key) || !brief->sources[key].is_number()) return;
    const int n = brief->sources[key].get<int>();
    from << (n == 1 ? one : many.arg(n));
  };
  count("functions", tr("1 function read"), tr("%1 functions read"));
  count("strings", tr("1 string"), tr("%1 strings"));
  count("imports", tr("1 import"), tr("%1 imports"));
  const auto source = [&](const QString& text) {
    auto* l = new QLabel(text, about);
    l->setObjectName(QStringLiteral("BriefSource"));
    return l;
  };
  auto* stale = new QLabel(about);
  stale->setObjectName(QStringLiteral("BriefStale"));
  stale->setWordWrap(!narrow_);
  stale->setText(renamed_ < 0    ? tr("Open %1 to see what changed since").arg(name)
                 : renamed_ == 0 ? tr("No function renamed since")
                 : renamed_ == 1 ? tr("1 function renamed since")
                                 : tr("%1 functions renamed since").arg(renamed_));
  stale->setProperty("warn", renamed_ > 0);
  auto* again = new QPushButton(icon("rotate-ccw"), tr("Refresh"), about);
  again->setObjectName(QStringLiteral("BriefRefresh"));
  again->setToolTip(tr("Triages the program again: a new brief in its place"));
  again->setEnabled(document != nullptr && !triaging());
  connect(again, &QPushButton::clicked, this, [this] { triage(); });
  QWidget* writing = nullptr;
  if (triaging()) {
    writing = new QWidget(about);
    auto* line = new QHBoxLayout(writing);
    line->setContentsMargins(0, 0, 0, 0);
    line->addWidget(new ProgressMark(writing));
    line->addWidget(new QLabel(tr("Writing it again…"), writing));
    line->addStretch(1);
  }
  if (narrow_) {
    QLayout* line = flow_layout(about);
    if (!from.isEmpty()) {
      QLabel* read = source(from.join(QStringLiteral(" · ")));
      read->setForegroundRole(QPalette::PlaceholderText);
      line->addWidget(read);
    }
    line->addWidget(stale);
    line->addWidget(again);
    if (writing != nullptr) line->addWidget(writing);
    main->insertWidget(under_title, about);
  } else {
    auto* side = new QVBoxLayout(about);
    side->setContentsMargins(0, space(Space::L), space(Space::L), space(Space::L));
    side->setSpacing(space(Space::S));
    if (!sections.empty()) side->addWidget(label(tr("On this page")));
    for (const auto& [text, target] : sections) {
      auto* go_there = new QPushButton(text, about);
      go_there->setObjectName(QStringLiteral("BriefOutline"));
      go_there->setFlat(true);
      go_there->setProperty("quiet", true);
      connect(go_there, &QPushButton::clicked, this, [this, page, target] { scroll_->verticalScrollBar()->setValue(target->mapTo(page, QPoint()).y() - space(Space::L)); });
      side->addWidget(go_there, 0, Qt::AlignLeft);
    }
    side->addWidget(label(tr("Sources")));
    for (const QString& text : from) side->addWidget(source(text));
    side->addWidget(label(tr("Stale?")));
    side->addWidget(stale);
    side->addWidget(again, 0, Qt::AlignLeft);
    if (writing != nullptr) side->addWidget(writing);
    side->addStretch(1);
    read_->layout()->addWidget(about);
    side_ = about;
  }
  scroll_->setWidget(page);
  page_ = page;
  Q_EMIT title_changed();
}

Result<void> BriefTab::export_markdown(const std::filesystem::path& file) const {
  const std::optional<ai::Brief> brief = window_.workspace().ai().work().brief(program_);
  if (!brief) return fail(Errc::NotFound, "there's no brief of " + program_.toStdString() + " yet");
  std::ofstream out(file, std::ios::binary | std::ios::trunc);
  if (!out) return fail(Errc::Io, "can't write " + file.string());
  out << ai::brief_text(*brief) << '\n';
  if (!out) return fail(Errc::Io, "can't write " + file.string());
  return {};
}

void BriefTab::ask_about() {
  AiWork& work = window_.workspace().ai().work();
  // The thread in front, if it's about this program or nothing yet; else one of its own.
  if (!work.chat().program.isEmpty() && work.chat().program != program_) work.new_chat();
  work.attach_brief(program_);
  window_.ai_commands().reveal(Assistant::Section::Chat);
  if (Assistant* assistant = window_.ai_commands().assistant(); assistant != nullptr && assistant->chat() != nullptr) assistant->chat()->show_chat();
}

void BriefTab::resizeEvent(QResizeEvent* event) {
  EditorTab::resizeEvent(event);
  fit_bar();
  if (narrow_ != (width() < kNarrow)) refresh();
}

void BriefTab::fit_bar() {
  const std::array<std::pair<QPushButton*, QString>, 4> steps{{{export_, tr("Export…")}, {change_, tr("Ask for changes…")}, {ask_, tr("Ask about this")}, {edit_, editing() ? tr("Done") : tr("Edit")}}};
  for (const auto& [button, text] : steps) button->setText(text);
  for (const auto& [button, text] : steps) {
    if (bar_->sizeHint().width() <= width()) return;
    button->setText(QString());
  }
}

QString BriefTab::markdown() const {
  const std::optional<ai::Brief> brief = window_.workspace().ai().work().brief(program_);
  return brief ? q(ai::brief_text(*brief)) : QString();
}

Result<void> BriefTab::keep(const QString& text, const ai::SectionAuthor& by) {
  std::optional<ai::Brief> brief = window_.workspace().ai().work().brief(program_);
  const project::Project* project = window_.workspace().session().project();
  if (!brief || project == nullptr) return {};
  ai::edit_brief(*brief, text.toStdString(), by, QDateTime::currentDateTime().toString(Qt::ISODate).toStdString());
  return ai::keep_brief(project->locator().sidecar(), *brief);
}

void BriefTab::ask_for_changes(const QString& wanted) { changes_->ask(program_, tr("brief"), wanted, markdown()); }

bool BriefTab::has_proposal() const { return changes_->waiting(); }

void BriefTab::accept_proposal() { changes_->accept(); }

bool BriefTab::editing() const { return pages_->currentWidget() == editor_; }

void BriefTab::set_editing(bool on) {
  if (on == editing()) return;
  const QSignalBlocker quiet(edit_);
  edit_->setChecked(on);
  edit_->setText(on ? tr("Done") : tr("Edit"));
  cancel_->setVisible(on);
  if (on) {
    if (!window_.workspace().ai().work().brief(program_)) return set_editing(false);
    editor_->setPlainText(markdown());
    opened_ = editor_->toPlainText();
    pages_->setCurrentWidget(editor_);
    editor_->setFocus();
    update_bar();
    return;
  }
  // Done: kept, what you changed yours; as it was, with nothing changed.
  if (editor_->toPlainText() != opened_) {
    if (auto kept = keep(editor_->toPlainText(), {.author = "you"}); !kept) {
      notify_error(this, tr("Couldn't keep the brief"), QString::fromStdString(kept.error().message));
      edit_->setChecked(true);  // what was typed stays
      edit_->setText(tr("Done"));
      cancel_->show();
      return;
    }
  }
  opened_ = editor_->toPlainText();
  pages_->setCurrentWidget(read_);
  refresh();
}

void BriefTab::cancel_editing() {
  if (!editing()) return;
  const QSignalBlocker quiet(edit_);
  edit_->setChecked(false);
  edit_->setText(tr("Edit"));
  cancel_->hide();
  opened_ = editor_->toPlainText();
  pages_->setCurrentWidget(read_);
  refresh();
}

bool BriefTab::unsaved() const { return editing() && editor_->toPlainText() != opened_; }

bool BriefTab::eventFilter(QObject* watched, QEvent* event) {
  // Escape leaves the editor while nothing was changed in it.
  if (watched == editor_ && event->type() == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape && !unsaved()) {
    cancel_editing();
    return true;
  }
  return EditorTab::eventFilter(watched, event);
}

bool BriefTab::triaging() const { return triage_ != 0; }

void BriefTab::triage(const QString& instead) {
  std::shared_ptr<ProgramDocument> document;
  for (const auto& d : window_.workspace().open_documents()) {
    if (d->path() == program_ && d->loaded()) document = d;
  }
  AiWork& work = window_.workspace().ai().work();
  if (document != nullptr && instead.isEmpty() &&
      window_.ai_commands().ask_first(window_.workspace().store().get(ai::keys::actions_profile, window_.workspace().session().context()), document->name(),
                                      [self = QPointer(this)](const QString& other) {
                                        if (self != nullptr) self->triage(other);
                                      })) {
    return;
  }
  auto started = work.triage(document, {}, instead);
  if (!started) return notify_error(this, tr("Couldn't triage the program"), q(started.error().message), retry_note(this, [this] { triage(); }));
  triage_ = *started;
  refresh();
}

void BriefTab::triage_changed(int id) {
  if (triage_ == 0 || id != triage_) return;
  const auto& answers = window_.workspace().ai().work().answers();
  const auto a = std::ranges::find(answers, id, &AiAnswer::id);
  if (a != answers.end() && a->state == AiAnswer::State::Running) return;
  triage_ = 0;
  if (a != answers.end() && a->state == AiAnswer::State::Failed) notify_error(this, tr("Couldn't write the brief"), a->error, retry_note(this, [this] { triage(); }));
  refresh();
}

void BriefTab::update_bar() {
  const bool there = window_.workspace().ai().work().brief(program_).has_value();
  const bool busy = changes_->busy();
  export_->setEnabled(there && !editing());
  ask_->setEnabled(there);
  change_->setEnabled(there && !editing() && !busy);
  edit_->setEnabled(there && !busy);
  fit_bar();
}

void BriefTab::revert_edits() {
  std::optional<ai::Brief> brief = window_.workspace().ai().work().brief(program_);
  if (!brief || brief->edited.empty()) return;
  const ai::Brief was = *brief;
  brief->edited.clear();
  brief->edited_at.clear();
  brief->authors.clear();
  if (const project::Project* project = window_.workspace().session().project()) {
    if (auto kept = ai::keep_brief(project->locator().sidecar(), *brief); !kept) return notify_error(this, tr("Couldn't take the edits back"), QString::fromStdString(kept.error().message));
  }
  refresh();
  Note note;
  note.undo = [self = QPointer<BriefTab>(this), was] {
    if (self == nullptr) return;
    if (const project::Project* project = self->window_.workspace().session().project()) (void)ai::keep_brief(project->locator().sidecar(), was);
    self->refresh();
  };
  notify(this, tr("The brief is back to how it was written"), Tone::Success, std::move(note));
}

}  // namespace geryon::ui

#include "geryon/ui/notes_tab.hh"

#include <QKeyEvent>
#include <QFileInfo>
#include <QCheckBox>
#include <QDate>
#include <QLocale>
#include <QFileDialog>
#include <QHash>
#include <QJsonObject>
#include <QHBoxLayout>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QStackedWidget>
#include <QVBoxLayout>

#include "geryon/base/file.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/ai_host.hh"
#include "geryon/ui/ai_work.hh"
#include "geryon/ui/answer_view.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/proposed_edit.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

NotesTab::NotesTab(MainWindow& window, QString program, QWidget* parent) : EditorTab(parent), window_(window), program_(std::move(program)) {
  setObjectName(QStringLiteral("NotesTab"));
  auto* outer = new QVBoxLayout(this);
  outer->setContentsMargins(0, 0, 0, 0);
  outer->setSpacing(0);
  QHBoxLayout* bar = bar_layout();
  auto* about = new QLabel(tr("Notes on %1: yours and the AI's, kept with the project").arg(program_.section(QLatin1Char('/'), -1)), this);
  about->setForegroundRole(QPalette::PlaceholderText);
  bar->addWidget(about, 1);
  bar->addStretch(1);  // the title gone, the buttons keep their size
  bar_ = bar;
  about_ = about;
  pin_ = new QCheckBox(tr("Pin to chats"), this);
  pin_->setObjectName(QStringLiteral("NotesPin"));
  pin_->setToolTip(tr("The notes go with every chat message about this program, counted in the meter"));
  bar->addWidget(pin_);
  auto* out = new QPushButton(icon("download"), tr("Export…"), this);
  out->setObjectName(QStringLiteral("NotesExport"));
  out->setProperty("quiet", true);
  out->setToolTip(tr("The notes as a Markdown file"));
  bar->addWidget(out);
  export_ = out;
  auto* ask = new QPushButton(icon("sparkles", "ui.ai"), tr("Ask for changes…"), this);
  ask->setObjectName(QStringLiteral("NotesAsk"));
  ask->setProperty("quiet", true);
  ask->setToolTip(tr("Have the Assistant change the notes as you say: what it writes comes back as a proposal"));
  bar->addWidget(ask);
  ask_ = ask;
  edit_ = new QPushButton(icon("pencil"), tr("Edit"), this);
  edit_->setObjectName(QStringLiteral("NotesEdit"));
  edit_->setCheckable(true);
  cancel_ = new QPushButton(tr("Cancel"), this);
  cancel_->setObjectName(QStringLiteral("NotesCancel"));
  cancel_->setProperty("quiet", true);
  cancel_->hide();
  connect(cancel_, &QPushButton::clicked, this, &NotesTab::cancel_editing);
  bar->addWidget(cancel_);
  bar->addWidget(edit_);
  outer->addLayout(bar);
  // The Assistant's changes, while they wait: what they'd change, Reject, Accept.
  changes_ = new ProposedEdit(window_, this);
  outer->addWidget(changes_);
  connect(ask, &QPushButton::clicked, this, [this] { changes_->ask_with_prompt(program_, tr("project notes"), text_); });
  connect(changes_, &ProposedEdit::proposed, this, [this](const QString& text) {
    proposed_->show_changes(text_, text, names_in(window_.workspace(), program_));
    pages_->setCurrentWidget(proposed_);
  });
  connect(changes_, &ProposedEdit::accepted, this, [this](const QString& text) {
    AiWork& work = window_.workspace().ai().work();
    ai::Notes n = work.notes(program_);
    n.text = text.toStdString() + "\n";
    if (auto kept = work.set_notes(program_, n, {.author = "ai", .model = changes_->model().toStdString()}); !kept) notify_error(this, tr("Couldn't keep the notes"), QString::fromStdString(kept.error().message));
  });
  connect(changes_, &ProposedEdit::busy_changed, this, [this] {
    ask_->setEnabled(!editing() && !changes_->busy());
    edit_->setEnabled(!changes_->busy());
  });
  connect(changes_, &ProposedEdit::closed, this, [this] {
    pages_->setCurrentIndex(0);
    refresh();
  });
  pages_ = new QStackedWidget(this);
  auto* scroll = new QScrollArea(pages_);
  scroll->setWidgetResizable(true);
  scroll->setFrameShape(QFrame::NoFrame);
  auto* page = new QWidget(scroll);
  auto* col = new QVBoxLayout(page);
  col->setContentsMargins(space(Space::XL), space(Space::L), space(Space::XL), space(Space::L));
  view_ = new AnswerView(page);
  view_->setObjectName(QStringLiteral("NotesView"));
  view_->set_code_font(code_font(window_.workspace().store()));
  col->addWidget(view_);
  col->addStretch(1);
  scroll->setWidget(page);
  pages_->addWidget(scroll);
  editor_ = new QPlainTextEdit(pages_);
  editor_->setObjectName(QStringLiteral("NotesEditor"));
  editor_->setFont(code_font(window_.workspace().store()));
  editor_->installEventFilter(this);
  connect(editor_, &QPlainTextEdit::textChanged, this, [this] { Q_EMIT state_changed(); });
  editor_->setPlaceholderText(tr("Markdown: headings, lists, `code` and addresses (00101190) as links"));
  pages_->addWidget(editor_);
  // The proposal: what it changes, marked.
  proposed_ = new DocumentChanges(code_font(window_.workspace().store()), pages_);
  proposed_->setObjectName(QStringLiteral("NotesProposed"));
  pages_->addWidget(proposed_);
  outer->addWidget(pages_, 1);
  connect(edit_, &QPushButton::toggled, this, &NotesTab::set_editing);
  connect(pin_, &QCheckBox::toggled, this, [this](bool on) {
    AiWork& work = window_.workspace().ai().work();
    ai::Notes n = work.notes(program_);
    if (n.pinned == on) return;
    n.pinned = on;
    if (auto kept = work.set_notes(program_, n); !kept) {
      notify_error(this, tr("Couldn't pin the notes"), QString::fromStdString(kept.error().message));
      refresh();
    }
  });
  connect(out, &QPushButton::clicked, this, [this] {
    const QString file = QFileDialog::getSaveFileName(this, tr("Export the Notes"), program_.section(QLatin1Char('/'), -1) + QStringLiteral("-notes.md"), tr("Markdown (*.md)"));
    if (file.isEmpty()) return;
    if (!export_markdown(file)) return notify_error(this, tr("Couldn't export the notes"), tr("%1 can't be written").arg(file));
    notify(this, tr("Exported %1").arg(QFileInfo(file).fileName()), Tone::Success, folder_note(file));
  });
  // An address in them, or a name: there, in the program's tab.
  const auto go = [this](const QUrl& url) { go_to_named(window_.workspace(), program_, url); };
  connect(view_, &AnswerView::link, this, go);
  connect(proposed_, &DocumentChanges::link, this, go);
  const auto again = [this](const QString& changed) {
    if (changed == program_ && !editing()) refresh();
  };
  connect(&window_.workspace().ai().work(), &AiWork::notes_changed, this, again);
  connect(&window_.workspace(), &Workspace::document_ready, this, again);  // its names are chips from now on
  refresh();
}

QString NotesTab::title() const { return tr("Notes: %1").arg(program_.section(QLatin1Char('/'), -1)); }
QString NotesTab::short_title() const { return program_.section(QLatin1Char('/'), -1); }
QString NotesTab::kind_word() const { return tr("notes"); }

QString NotesTab::tip() const { return tr("The project notes on %1").arg(program_); }

answer::Resolve names_in(const Workspace& workspace, const QString& program) {
  std::weak_ptr<ProgramDocument> document;
  for (const auto& d : workspace.open_documents()) {
    if (d->path() == program && d->loaded()) document = d;
  }
  if (document.expired()) return {};
  // The program's names, read once they're first asked for: a long document asks for many.
  struct Names {
    std::size_t read = 0;  ///< how many places it was read from: again when they change
    QHash<QString, answer::Named> symbols = {}, strings = {};
  };
  return [held = std::move(document), names = std::make_shared<Names>()](const QString& words, bool quoted) -> answer::Named {
    using answer::Entity;
    using Place = listing::ListingModel::Place;
    const std::shared_ptr<ProgramDocument> d = held.lock();
    if (d == nullptr || !d->loaded()) return {};
    const listing::ListingModel& m = d->listing();
    const auto to = [](program::Address a) { return QStringLiteral("geryon:") + QString::fromStdString(program::ghidra_address_string(a)); };
    if (const auto& places = m.places(); names->read != places.size()) {
      *names = {.read = places.size()};
      for (const Place& p : places) {
        const QString name = QString::fromStdString(p.name);
        if (p.kind == Place::Kind::String) {
          if (!names->strings.contains(name)) names->strings.insert(name, {Entity::String, to(p.address)});
          continue;
        }
        const answer::Named there{p.kind == Place::Kind::Label ? Entity::Label : Entity::Function, to(p.address)};
        const QString last = name.section(QStringLiteral("::"), -1);  // without its namespaces, where that's one of them
        for (const QString& known : {name, last}) {
          if (!names->symbols.contains(known)) names->symbols.insert(known, there);
        }
      }
    }
    const QHash<QString, answer::Named>& known = quoted ? names->strings : names->symbols;
    if (const auto it = known.find(words); it != known.end()) return *it;
    static const QRegularExpression hex(QStringLiteral("^(?:0x)?[0-9a-fA-F]{6,16}$"));
    if (quoted || !hex.match(words).hasMatch()) return {};
    const std::optional<program::Address> at = m.find(words.toStdString());
    return at ? answer::Named{Entity::Address, to(*at)} : answer::Named{};
  };
}

void go_to_named(Workspace& workspace, const QString& program, const QUrl& link) {
  if (link.scheme() != QLatin1String("geryon")) return;
  ProgramTab* tab = workspace.find_tab(program);
  if (tab == nullptr || tab->document() == nullptr || !tab->document()->loaded() || tab->view() == nullptr) return;
  const auto at = changeset::parse_address(tab->document()->program(), link.path().toStdString());
  if (!at) return;
  if (auto* window = qobject_cast<MainWindow*>(tab->window())) window->editor().show_tab(tab);
  tab->view()->go_to(*at);
  tab->view()->setFocus();
}

QString author_text(const ai::SectionAuthor& author) {
  if (author.author.empty()) return {};
  const QString day = day_text(QDate::fromString(QString::fromStdString(author.date), Qt::ISODate));
  if (author.author != "ai") return QObject::tr("You · %1").arg(day);
  return author.model.empty() ? QObject::tr("AI · %1").arg(day) : QObject::tr("AI · %1 · %2").arg(QString::fromStdString(author.model), day);
}

QString with_authors(std::string_view text, const std::vector<ai::SectionAuthor>& authors) {
  QString out;
  const std::vector<std::string> sections = ai::document_sections(text);
  for (std::size_t i = 0; i < sections.size(); ++i) {
    QString section = QString::fromStdString(sections[i]);
    while (section.endsWith(QLatin1Char('\n'))) section.chop(1);
    out += section;
    const ai::SectionAuthor* a = i < authors.size() ? &authors[i] : nullptr;
    if (a != nullptr && !a->author.empty()) {
      QString said = author_text(*a);  // in italics, its own Markdown's marks escaped
      for (const QChar mark : {QLatin1Char('\\'), QLatin1Char('*'), QLatin1Char('_'), QLatin1Char('`')}) said.replace(mark, QStringLiteral("\\") + mark);
      out += QStringLiteral("\n\n*") + said + QStringLiteral("*");
    }
    out += QStringLiteral("\n\n");
  }
  return out;
}

QJsonObject NotesTab::save() const { return QJsonObject{{QStringLiteral("kind"), QStringLiteral("notes")}, {QStringLiteral("program"), program_}}; }

void NotesTab::refresh() {
  const ai::Notes n = window_.workspace().ai().work().notes(program_);
  text_ = QString::fromStdString(n.text);
  view_->set_resolver(names_in(window_.workspace(), program_));
  view_->set_markdown(text_.trimmed().isEmpty() ? tr("*No notes yet: Edit to write some, or Add to notes under an answer.*") : with_authors(n.text, n.authors));
  const QSignalBlocker quiet(pin_);
  pin_->setChecked(n.pinned);
}

bool NotesTab::editing() const { return pages_->currentWidget() == editor_; }

QString NotesTab::text() const { return editing() ? editor_->toPlainText() : text_; }

void NotesTab::set_editing(bool on) {
  if (on == editing()) return;
  const QSignalBlocker quiet(edit_);
  edit_->setChecked(on);
  edit_->setText(on ? tr("Done") : tr("Edit"));
  cancel_->setVisible(on);
  ask_->setEnabled(!on);
  if (on) {
    editor_->setPlainText(text_);
    opened_ = editor_->toPlainText();
    pages_->setCurrentWidget(editor_);
    editor_->setFocus();
    return;
  }
  // Done: kept, then shown; as they were, with nothing changed.
  if (editor_->toPlainText() != opened_) {
    AiWork& work = window_.workspace().ai().work();
    ai::Notes n = work.notes(program_);
    n.text = editor_->toPlainText().toStdString();
    if (auto kept = work.set_notes(program_, n, {.author = "you"}); !kept) {
      notify_error(this, tr("Couldn't keep the notes"), QString::fromStdString(kept.error().message));
      edit_->setChecked(true);  // what was typed stays
      edit_->setText(tr("Done"));
      cancel_->show();
      return;
    }
  }
  cancel_editing();
}

void NotesTab::cancel_editing() {
  const QSignalBlocker quiet(edit_);
  edit_->setChecked(false);
  edit_->setText(tr("Edit"));
  cancel_->hide();
  ask_->setEnabled(!changes_->busy());
  opened_ = editor_->toPlainText();
  pages_->setCurrentWidget(pages_->widget(0));
  refresh();
}

bool NotesTab::unsaved() const { return editing() && editor_->toPlainText() != opened_; }

bool NotesTab::eventFilter(QObject* watched, QEvent* event) {
  if (watched == editor_ && event->type() == QEvent::KeyPress && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape && !unsaved()) {
    cancel_editing();
    return true;
  }
  return EditorTab::eventFilter(watched, event);
}

void NotesTab::resizeEvent(QResizeEvent* event) {
  EditorTab::resizeEvent(event);
  fit_bar();
}

void NotesTab::fit_bar() {
  about_->show();
  ask_->setText(tr("Ask for changes…"));
  export_->setText(tr("Export…"));
  const auto fits = [this] { return bar_->sizeHint().width() <= width(); };
  if (fits()) return;
  about_->hide();
  for (QPushButton* b : {ask_, export_}) {
    if (fits()) return;
    b->setText(QString());
  }
}

void NotesTab::ask_assistant(const QString& wanted) { changes_->ask(program_, tr("project notes"), wanted, text_); }

bool NotesTab::has_proposal() const { return changes_->waiting(); }

void NotesTab::accept_proposal() { changes_->accept(); }

void NotesTab::reject_proposal() { changes_->reject(); }

bool NotesTab::export_markdown(const QString& file) const { return write_file_atomic(file.toStdString(), text().toStdString()).has_value(); }

}  // namespace geryon::ui

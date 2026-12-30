#ifdef GERYON_SCRIPTING
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/extensions.hh"
#include "geryon/ui/python_analyzer.hh"
#include "geryon/ui/script_dialogs.hh"
#include "geryon/ui/script_host.hh"
#endif
#include "geryon/ui/workspace.hh"
#include "geryon/ui/messages.hh"

#include "geryon/ui_core/listing_options.hh"

#include "geryon/ui/archive_registry.hh"
#include "geryon/ui/ai_host.hh"

#include <QBoxLayout>
#include <QCheckBox>
#include <QCoreApplication>
#include <QDataStream>
#include <QDateTime>
#include <QEvent>
#include <QFile>
#include <QFileInfo>
#include <QGridLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QKeyEvent>
#include <QLabel>
#include <QLocale>
#include <QPushButton>
#include <QTimer>
#include <QPointer>
#include <QJsonObject>
#include <QSaveFile>

#include <algorithm>
#include <utility>

#include "geryon/base/log.hh"
#include "geryon/base/paths.hh"
#include "geryon/db/database.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/diff/program_diff.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/fallback_jobs.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/indicators.hh"
#include "geryon/ui/layout_manager.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_settings.hh"
#include "geryon/ui/program_tab.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/settings_window.hh"
#include "geryon/ui_core/tasks.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "card_frame.hh"
#include "icon_label.hh"
#include "task_feeds.hh"

namespace geryon::ui {

namespace {

constexpr qint32 kSessionVersion = 3;  ///< 3: each window's layout in use, and the other's state

/// When a crash's recovery snapshot was taken: the newer of its two files', or none.
QDateTime snapshot_time(const std::filesystem::path& dir) {
  QDateTime newest;
  for (const char* file : {"snapshotA.grf", "snapshotB.grf"}) {
    const QFileInfo info(QString::fromStdString((dir / file).string()));
    if (info.exists() && (!newest.isValid() || info.lastModified() > newest)) newest = info.lastModified();
  }
  return newest;
}

/// "3 changes" since a program was saved, as steps of undo; empty when they can't be counted.
QString unsaved_changes(const ProgramDocument& document) {
  const std::optional<int> steps = document.unsaved_steps();
  if (!steps || *steps <= 0) return {};
  return *steps == 1 ? QObject::tr("1 change") : QObject::tr("%1 changes").arg(*steps);
}

/// How long ago, in words: "a few seconds ago", "25 minutes ago", "2 hours ago", "yesterday at
/// 17:42", or the day further back.
QString said_ago(const QDateTime& then) {
  const QDateTime now = QDateTime::currentDateTime();
  const qint64 seconds = std::max<qint64>(0, then.secsTo(now));
  if (seconds < 60) return QObject::tr("a few seconds ago");
  if (seconds < 3600) {
    const qint64 minutes = seconds / 60;
    return minutes == 1 ? QObject::tr("a minute ago") : QObject::tr("%1 minutes ago").arg(minutes);
  }
  if (then.date() == now.date()) {
    const qint64 hours = seconds / 3600;
    return hours == 1 ? QObject::tr("an hour ago") : QObject::tr("%1 hours ago").arg(hours);
  }
  if (then.date() == now.date().addDays(-1)) return QObject::tr("yesterday at %1").arg(QLocale().toString(then.time(), QLocale::ShortFormat));
  return QObject::tr("on %1").arg(QLocale().toString(then.date(), QLocale::ShortFormat));
}

/// The same, short, for a row of a list: "just now", "25 min", "2 h", "yesterday", the day.
QString short_ago(const QDateTime& then) {
  const QDateTime now = QDateTime::currentDateTime();
  const qint64 seconds = std::max<qint64>(0, then.secsTo(now));
  if (seconds < 60) return QObject::tr("just now");
  if (seconds < 3600) return QObject::tr("%1 min").arg(seconds / 60);
  if (then.date() == now.date()) return QObject::tr("%1 h").arg(seconds / 3600);
  if (then.date() == now.date().addDays(-1)) return QObject::tr("yesterday");
  return QLocale().toString(then.date(), QLocale::ShortFormat);
}

/// When, in words: the time today, "yesterday at 17:42", else the day and the time.
QString said_when(const QDateTime& then) {
  const QDate today = QDate::currentDate();
  const QString time = QLocale().toString(then.time(), QLocale::ShortFormat);
  if (then.date() == today) return time;
  if (then.date() == today.addDays(-1)) return QObject::tr("yesterday at %1").arg(time);
  return QObject::tr("%1 at %2").arg(QLocale().toString(then.date(), QLocale::ShortFormat), time);
}

/// What closing a program unsaved loses: how many changes, and since when (`saved`, invalid
/// when it isn't known).
QString at_stake(const ProgramDocument& document, const QDateTime& saved) {
  const QString changes = unsaved_changes(document);
  if (!changes.isEmpty()) {
    return saved.isValid() ? QObject::tr("<b>%1</b> since you saved %2.").arg(changes, said_ago(saved)) : QObject::tr("<b>%1</b> since it was last saved.").arg(changes);
  }
  return saved.isValid() ? QObject::tr("Unsaved changes since you saved %1.").arg(said_ago(saved)) : QObject::tr("It has unsaved changes.");
}

/// The most lines the list of changes shows before saying how many more there are.
constexpr qsizetype kChangeLines = 50;

/// Where a program's unsaved changes are, a line each: the functions holding them with how many
/// places in each, then the addresses outside any function as ranges.
QString where_changed(const ProgramDocument& document) {
  if (!document.loaded()) return {};
  const listing::ListingModel& model = document.listing();
  std::map<program::Address, std::pair<const program::Function*, int>> functions;  // by entry
  program::AddressSet outside;
  for (const auto& [at, marks] : model.unsaved()) {
    if (!at.valid() || !at.space->is_memory()) continue;
    if (const program::Function* f = model.function_containing(at)) {
      auto& [function, places] = functions[f->entry];
      function = f;
      ++places;
    } else {
      outside.add(at, model.unit_end(at));
    }
  }
  const auto address = [](program::Address a) { return QString::fromStdString(program::ghidra_address_string(a)); };
  QStringList lines;
  for (const auto& [entry, held] : functions) {
    const auto& [function, places] = held;
    const QString name = function->symbol != nullptr ? QString::fromStdString(model.symbols().name(*function->symbol)) : address(entry);
    lines << (places == 1 ? QObject::tr("%1 · 1 place").arg(name) : QObject::tr("%1 · %2 places").arg(name).arg(places));
  }
  for (const program::AddressSet::Range& r : outside.ranges()) {
    lines << (r.first == r.last ? address(r.first) : QObject::tr("%1–%2").arg(address(r.first), address(r.last)));
  }
  if (lines.size() > kChangeLines) {
    const qsizetype more = lines.size() - kChangeLines;
    lines.resize(kChangeLines);
    lines << QObject::tr("and %1 more").arg(more);
  }
  return lines.join(QLatin1Char('\n'));
}

/// The most code units a recovery's changes are marked at: past it, each range is marked at its
/// start only.
constexpr std::size_t kMostMarks = 1 << 16;

/// Says a save failed, why in plain words, with Retry: the save again. `closing` when a close
/// waited on it.
void say_unsaved(QWidget* where, const std::shared_ptr<ProgramDocument>& document, const Error& error, bool closing) {
  Note note;
  note.action = QObject::tr("Retry");
  note.act = [w = QPointer<QWidget>(where), weak = std::weak_ptr<ProgramDocument>(document)] {
    const std::shared_ptr<ProgramDocument> again = weak.lock();
    if (again == nullptr) return;
    if (auto saved = again->save(); !saved) return say_unsaved(w, again, saved.error(), false);
    notify(w, QObject::tr("Saved %1").arg(again->name()), Tone::Success);
  };
  // The one in front can be saved as another program instead.
  if (auto* window = where != nullptr ? qobject_cast<MainWindow*>(where->window()) : nullptr; window != nullptr && window->current_document() == document) {
    note.also = QObject::tr("Save As…");
    note.also_act = [w = QPointer<MainWindow>(window)] {
      if (w != nullptr) (void)w->save_program_as();
    };
  }
  notify_failure(where, closing ? QObject::tr("Couldn't save %1, so nothing was closed").arg(document->name()) : QObject::tr("Couldn't save %1").arg(document->name()),
                 plain_cause(error), QString::fromStdString(error.message), std::move(note));
}

#ifdef GERYON_SCRIPTING
/// A value of a script's as its field shows it.
QString shown(const QJsonValue& value) {
  if (value.isBool()) return value.toBool() ? QStringLiteral("true") : QStringLiteral("false");
  if (value.isDouble()) {
    const double d = value.toDouble();
    return d == static_cast<double>(static_cast<qlonglong>(d)) ? QString::number(static_cast<qlonglong>(d)) : QString::number(d);
  }
  return value.toString();
}

/// An integer as Python reads one: any base, with its prefix.
std::optional<qlonglong> whole_number(const QString& text) {
  const QString t = text.trimmed();
  bool ok = false;
  qlonglong value = 0;
  if (t.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)) value = t.mid(2).toLongLong(&ok, 16);
  else if (t.startsWith(QLatin1String("-0x"), Qt::CaseInsensitive)) value = -t.mid(3).toLongLong(&ok, 16);
  else if (t.startsWith(QLatin1String("0o"), Qt::CaseInsensitive)) value = t.mid(2).toLongLong(&ok, 8);
  else if (t.startsWith(QLatin1String("0b"), Qt::CaseInsensitive)) value = t.mid(2).toLongLong(&ok, 2);
  else value = t.toLongLong(&ok, 10);
  return ok ? std::optional(value) : std::nullopt;
}

/// A JSON value as a run takes an answer.
QString answer_of(const QJsonValue& value) { return QString::fromUtf8(QJsonDocument(QJsonArray{value}).toJson(QJsonDocument::Compact)).mid(1).chopped(1); }

/// What's typed, as a run takes it for a question of `kind` ("int", "float", else text); none
/// while it isn't one.
std::optional<QString> typed_answer(const QString& text, const QString& kind) {
  if (kind == QLatin1String("int")) {
    const auto value = whole_number(text);
    return value ? std::optional(QString::number(*value)) : std::nullopt;
  }
  if (kind == QLatin1String("float")) {
    bool ok = false;
    const double value = text.trimmed().toDouble(&ok);
    return ok ? std::optional(QString::number(value, 'g', 17)) : std::nullopt;
  }
  return answer_of(text);
}
#endif

}  // namespace

Workspace::Workspace(settings::Store& store, std::filesystem::path config_dir, RecentProjectsService recent)
    : store_(store), config_dir_(std::move(config_dir)), recent_(std::move(recent)), tasks_(std::make_unique<TaskRegistry>()) {
  feeds_ = new TaskFeeds(*tasks_, this);
  keep_notifications(tasks_.get());  // errors and warnings stay in the task list
  session_ = new ProjectSession(store_, this);
  jobs_ = new FallbackJobs(store_, *session_, this);
  feeds_->watch(*jobs_);
  layouts_ = new LayoutManager(store_, config_dir_, this);
  indicators_ = new Indicators(store_, this);
  overlays_ = new Overlays(store_, *this, this);
  archives_ = new ArchiveRegistry(store_, *session_, this);
  ai_ = new AiHost(*this);
  feeds_->watch(ai_->work(), *session_);
#ifdef GERYON_SCRIPTING
  extensions_ = new Extensions(*this);
#endif
  connect(indicators_, &Indicators::changed, this, [this] {
    for (const auto& document : open_documents()) document->show_guesses(indicators_->shown());
  });
  // Sessions per project: saved as a project closes, restored as one opens.
  connect(session_, &ProjectSession::about_to_close, this, &Workspace::save_session);
  connect(session_, &ProjectSession::opened, this, [this] { restore_session(); });
  // The archives open with a project are its: kept as it closes, opened again with it.
  // Without one they're the user's, opened again at the start if no project is.
  connect(session_, &ProjectSession::about_to_close, archives_, [this] {
    archives_->save_state();
    archives_->close_all();
  });
  connect(session_, &ProjectSession::opened, archives_, [this] { archives_->restore_state(); });
  QTimer::singleShot(0, archives_, [this] {
    if (!session_->is_open() && archives_->archives().empty()) archives_->restore_state();
  });
  // Decompiler settings change what's decompiled: open programs start over.
  decompiler_settings_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    // What's decompiled, that is: how long a bisect waits, or whether the decompiler moves the
    // listing, changes nothing that's been done.
    if (std::ranges::none_of(changed, [](const std::string& key) {
          return key.starts_with("decompiler.") && !key.starts_with("decompiler.bisect.") && key != keys::decompiler_follow_out.name;
        })) {
      return;
    }
    QMetaObject::invokeMethod(this, [this] {
      for (const auto& [path, weak] : documents_) {
        auto document = weak.lock();
        if (document == nullptr) continue;
        update_setups(*document);
        if (document->loaded()) document->reset_decompiler();
      }
    }, Qt::QueuedConnection);
  });
  // A listing field option: every open program's listing takes it up. Queued before its
  // views' own relayouts (subscribed later), so they lay out with it.
  listing_settings_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    const auto& all = listing_options();
    if (std::ranges::none_of(changed, [&](const std::string& key) {
          return key.starts_with("listing.") && std::ranges::any_of(all, [&](const ListingOption& o) { return o.key == key; });
        })) {
      return;
    }
    QMetaObject::invokeMethod(this, [this] {
      for (const auto& [path, weak] : documents_) {
        if (auto document = weak.lock(); document != nullptr && document->loaded()) document->apply_listing_options();
      }
    }, Qt::QueuedConnection);
  });
  // Processor Options: every open program's disassembler starts from them.
  processor_settings_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    if (std::ranges::none_of(changed, [](const std::string& key) { return key == keys::processor_options.name; })) return;
    QMetaObject::invokeMethod(this, [this] {
      for (const auto& [path, weak] : documents_) {
        if (auto document = weak.lock(); document != nullptr && document->loaded()) document->apply_processor_options();
      }
    }, Qt::QueuedConnection);
  });
  // Its programs will want the install's languages: read them meanwhile.
  connect(session_, &ProjectSession::opened, this, [this] { ProgramDocument::prefetch(store_); });
  // A closed project's windows go with it, but for one to open the next.
  connect(session_, &ProjectSession::closed, this, [this] {
    program_settings_.clear();
    while (!quitting_ && windows_.size() > 1) {
      MainWindow* last = windows_.back();
      remove_window(last);
      last->close();
    }
  });
}

Workspace::~Workspace() {
  if (kept_notifications() == tasks_.get()) keep_notifications(nullptr);
  // What ends from here on is no one's task: the registry goes with the members.
  delete std::exchange(feeds_, nullptr);
#ifdef GERYON_SCRIPTING
  extensions_->stop();  // what goes from here on tells no hook, and starts no Python
  scripts_.reset();  // Python lets go of the windows and the settings before they go
#endif
  recovered_.clear();  // a saved version still being read goes with the rest
  // Programs whose last view went late, which there's no event loop left to delete.
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
}

#ifdef GERYON_SCRIPTING
ScriptHost& Workspace::scripts() {
  if (scripts_ == nullptr) {
    scripts_ = std::make_unique<ScriptHost>(*this);
    if (feeds_ != nullptr) feeds_->watch(*scripts_);
    // What a run asks is asked once, in the window in front, and waits for its answer.
    connect(scripts_.get(), &ScriptHost::run_asked, scripts_.get(), [this](int id, int ticket, const QString& payload) {
      ScriptHost& host = *scripts_;
      const ScriptRun* run = host.script_run(id);
      const QJsonObject asked = QJsonDocument::fromJson(payload.toUtf8()).object();
      const QString script = run != nullptr ? run->title : tr("the Python console");
      if (asked.contains(QStringLiteral("params"))) {
        // A form: its fields as a parameters dialog's, its answers by name. The script is
        // waiting on it: it goes on with Continue.
        QJsonObject described = asked;
        if (described.value(QStringLiteral("title")).toString().isEmpty()) described[QStringLiteral("title")] = run != nullptr ? run->title : tr("Python console");
        described[QStringLiteral("asked_by")] = script;
        auto* form = new ScriptParametersDialog(described, {}, asked_over(active_window()));
        form->setAttribute(Qt::WA_DeleteOnClose);
        form->set_accept(tr("Continue"));
        connect(form, &QDialog::finished, &host, [&host, form, ticket](int result) {
          if (result != QDialog::Accepted) {
            host.answer(ticket, std::nullopt);
            return;
          }
          host.answer(ticket, QString::fromUtf8(QJsonDocument(form->values()).toJson(QJsonDocument::Compact)));
        });
        form->open();
        return;
      }
      // One value: the question is the title, Cancel gives the script no answer. The host may
      // go while it's asked.
      const QPointer<ScriptHost> held(&host);
      QWidget* parent = active_window();
      const QString question = asked.value(QStringLiteral("question")).toString();
      const QJsonValue given = asked.value(QStringLiteral("default"));
      const QString kind = asked.value(QStringLiteral("kind")).toString();
      const QJsonArray choices = asked.value(QStringLiteral("choices")).toArray();
      std::optional<QString> answer;
      if (!choices.isEmpty()) {
        Pick k;
        k.title = question;
        for (qsizetype i = 0; i < choices.size(); ++i) {
          k.rows.push_back({shown(choices[i])});
          if (!given.isNull() && !given.isUndefined() && shown(choices[i]) == shown(given)) k.current = static_cast<int>(i);
        }
        k.footer = tr("Asked by %1").arg(script);
        if (const std::optional<int> at = pick(parent, k); at && *at >= 0 && *at < choices.size()) answer = answer_of(choices[*at]);
      } else if (kind == QLatin1String("bool")) {
        // Yes and No answer the script's own question, as buttons: Cancel · No · Yes, Enter
        // taking the script's default.
        const bool yes_by_default = given.toBool();
        bool said_no = false;
        Ask a;
        a.title = question;
        a.body = tr("Asked by <b>%1</b>.").arg(script.toHtmlEscaped());
        a.accept = tr("Yes");
        a.wire = [&said_no, yes_by_default](QPushButton* yes) {
          if (yes == nullptr || yes->parentWidget() == nullptr) return;
          // No goes between Cancel and Yes. It closes the card as Yes does, said_no telling them apart.
          QPushButton* no = card_button(tr("No"), yes->parentWidget());
          no->setObjectName(QStringLiteral("ScriptAskNo"));
          if (auto* foot = qobject_cast<QBoxLayout*>(yes->parentWidget()->layout())) foot->insertWidget(foot->indexOf(yes), no);
          QObject::connect(no, &QPushButton::clicked, yes, [&said_no, yes] {
            said_no = true;
            yes->click();
          });
          if (yes_by_default) return;
          // No is the default: it shows Enter, has the focus, and takes Enter wherever it lands.
          struct EnterTakesNo final : QObject {
            QPushButton* no = nullptr;
            bool eventFilter(QObject*, QEvent* e) override {
              if (e->type() != QEvent::KeyPress) return false;
              const int key = static_cast<QKeyEvent*>(e)->key();
              if (key != Qt::Key_Return && key != Qt::Key_Enter) return false;
              no->click();
              return true;
            }
          };
          auto* enter = new EnterTakesNo;
          enter->no = no;
          enter->setParent(yes->window());
          yes->window()->installEventFilter(enter);
          set_enter_cap(yes, false);
          set_enter_cap(no, true);
          yes->window()->setProperty("enter", no->text());
          no->setFocus();
        };
        if (ask(parent, a).accepted()) answer = said_no ? QStringLiteral("false") : QStringLiteral("true");
      } else {
        const bool number = kind == QLatin1String("int") || kind == QLatin1String("float");
        Prompt p;
        p.title = question;
        p.value = given.isNull() || given.isUndefined() ? QString() : shown(given);
        p.hint = tr("Asked by %1.").arg(script);
        p.accept = tr("Continue");
        p.allow_empty = !number;
        if (number) {
          p.check = [kind](const QString& typed) {
            if (typed_answer(typed, kind)) return QString();
            return kind == QLatin1String("int") ? tr("Not a whole number") : tr("Not a number");
          };
        }
        if (const std::optional<QString> typed = prompt(parent, p)) answer = typed_answer(*typed, kind);
      }
      if (held != nullptr) held->answer(ticket, answer);
    });
  }
  return *scripts_;
}
#endif

MainWindow* Workspace::active_window() const {
  for (MainWindow* w : windows_) {
    if (w->isActiveWindow()) return w;
  }
  return windows_.empty() ? nullptr : windows_.front();
}

MainWindow* Workspace::new_window(const MainWindow* like, std::optional<QPoint> at) {
  auto* window = new MainWindow(*this);
  window->setAttribute(Qt::WA_DeleteOnClose);
  if (setup_) setup_(*window);
  if (like != nullptr) {
    window->resize(like->size());
    if (store_.get(keys::new_window_layout) == "copy") window->copy_docks(*like);
  }
  if (at) window->move(*at);
  window->show();
  return window;
}

std::shared_ptr<ProgramDocument> Workspace::opened(const QString& path) const {
  const auto it = documents_.find(path);
  return it != documents_.end() ? it->second.lock() : nullptr;
}

std::shared_ptr<ProgramDocument> Workspace::document(const QString& path) {
  if (auto it = documents_.find(path); it != documents_.end()) {
    if (auto open = it->second.lock()) return open;
  }
  const project::Project* project = session_->project();
  if (project == nullptr) return nullptr;
  // A crash left unsaved work behind: it opens with that work, which loses nothing, and its tabs
  // say so with a way back to the saved version. A read-only project leaves it for later.
  bool recover = false;
  QDateTime taken;
  std::filesystem::path snapshot_dir;
  if (session_->writable() && ProgramDocument::recovery_waiting(*project, path.toStdString(), snapshot_dir)) {
    recover = true;
    taken = snapshot_time(snapshot_dir);
  }
  // Deleted later: the last view can go from inside one of the document's own signals.
  std::shared_ptr<ProgramDocument> document(ProgramDocument::open(store_, *project, path.toStdString(), recover),
                                            [](ProgramDocument* d) { d->deleteLater(); });
  documents_[path] = document;
  if (recover) watch_recovered(document, taken);
  connect(document.get(), &ProgramDocument::ready, this, [this, path] { Q_EMIT document_ready(path); });
  feeds_->watch(*document, path);
  connect(document.get(), &QObject::destroyed, this, [this, path] { Q_EMIT document_closed(path); });
#ifdef GERYON_SCRIPTING
  extensions_->watch(document);  // the hooks on what happens to it
  // The extensions' analyzers, in its analyses as the native ones are.
  document->set_more_analyzers([held = QPointer<Extensions>(extensions_), weak = std::weak_ptr<ProgramDocument>(document)]() -> MoreAnalyzers {
    const std::shared_ptr<ProgramDocument> doc = weak.lock();
    if (held == nullptr || doc == nullptr) return {};
    return python_analyzers(held->analyzers(), doc->path().toStdString(), doc->settings_context());
  });
#endif
  // A function comparison's applies take from another open program, by its path.
  document->set_program_sources([this](const std::string& other) -> listing::ListingModel* {
    const QString name = QString::fromStdString(other);
    const auto it = documents_.find(name);
    std::shared_ptr<ProgramDocument> open = it != documents_.end() ? it->second.lock() : nullptr;
    if (open == nullptr) {
      // A snapshot Program Diff holds.
      const auto held = snapshots_.find(name);
      open = held != snapshots_.end() ? held->second.lock() : nullptr;
    }
    return open != nullptr && open->loaded() ? &open->listing() : nullptr;
  });
  document->set_project_lookup([session = session_](const std::string& file) -> std::optional<project::FileEntry> {
    const project::Project* open = session->project();
    return open != nullptr ? open->real_file(file) : std::nullopt;
  });
  // While the project's files are read whole (an archive of it is written), nothing writes them.
  document->set_write_gate([session = session_] { return session->files_held(); });
  if (ProgramSettings* settings = program_settings(path)) {
    document->set_settings_context(settings->context());
    update_setups(*document);
    // A function's own decompiler options, in the program once it's open. The settings
    // are found by the program's path each time: a closed project takes them away.
    ProgramDocument* doc = document.get();
    const auto kept = [this, path]() -> ProgramSettings* {
      const auto it = program_settings_.find(path);
      return it != program_settings_.end() ? it->second.get() : nullptr;
    };
    connect(doc, &ProgramDocument::ready, doc, [this, kept, doc] {
      ProgramSettings* own = kept();
      if (own == nullptr) return;
      const std::set<std::string> before = own->functions();
      own->set_program(&doc->program(), [doc](program::Address function, const std::string& toml) { return doc->keep_function_options(function, toml); });
      if (own->functions() == before) return;
      update_setups(*doc);
      doc->reset_decompiler();
    });
    connect(doc, &ProgramDocument::function_options_changed, doc, [this, kept, doc] {
      ProgramSettings* own = kept();
      if (own == nullptr) return;
      own->reload_program();
      update_setups(*doc);
      doc->reset_decompiler();
    });
    connect(doc, &QObject::destroyed, this, [kept] {
      if (ProgramSettings* own = kept()) own->set_program(nullptr, {});
    });
    doc->set_before_save([kept] {
      ProgramSettings* own = kept();
      if (own == nullptr) return;
      if (auto r = own->move_into_program(); !r) log_warn("settings", "the sidecar's options for functions stay there: {}", r.error().message);
    });
  }
  return document;
}

ProgramSettings* Workspace::program_settings(const QString& path) {
  if (auto it = program_settings_.find(path); it != program_settings_.end()) return it->second.get();
  if (session_->project() == nullptr || session_->is_archive()) return nullptr;
  auto made = std::make_unique<ProgramSettings>(store_, *session_, path.toStdString());
  made->load();
  return program_settings_.emplace(path, std::move(made)).first->second.get();
}

void Workspace::update_setups(ProgramDocument& document) {
  ProgramSettings* settings = program_settings(document.path());
  if (settings == nullptr) return;
  std::map<std::string, std::shared_ptr<const decomp::DecompileSetup>> setups;
  for (const std::string& key : settings->functions()) {
    auto setup = std::make_shared<decomp::DecompileSetup>();
    setup->options = decomp::decompile_options(store_, settings->context_of(key));
    setups.emplace(key, std::move(setup));
  }
  document.set_function_setups(std::move(setups));
}

namespace {

SettingsWindow::Place program_place(ProgramSettings& settings, const QString& path) {
  return {settings::Scope::Program, Workspace::tr("This program"), Workspace::tr("the program %1").arg(path.section(QLatin1Char('/'), -1)), settings.context(),
          [&settings] { return settings.save(); }};
}

}  // namespace

void Workspace::add_program_place(SettingsWindow& editor, const QString& path) {
  ProgramSettings* settings = program_settings(path);
  if (settings == nullptr) return;
  editor.add_place(program_place(*settings, path), true);
}

void Workspace::add_function_places(SettingsWindow& editor, const QString& path, program::Address function, const QString& name) {
  ProgramSettings* settings = program_settings(path);
  if (settings == nullptr) return;
  editor.add_place(program_place(*settings, path), false);
  editor.add_place({settings::Scope::Function, tr("Function %1").arg(name), tr("the function %1").arg(name), settings->context(function),
                    [settings, function] { return settings->save(function); }},
                   true);
}

void Workspace::reset_function_options(const QString& path, program::Address function) {
  ProgramSettings* settings = program_settings(path);
  if (settings == nullptr) return;
  if (auto r = settings->reset(function); !r) log_warn("settings", "{}", r.error().message);
  for (const auto& [open, weak] : documents_) {
    auto document = weak.lock();
    if (open != path || document == nullptr) continue;
    update_setups(*document);
    if (document->loaded()) document->reset_decompiler();
  }
}

ProgramTab* Workspace::find_tab(const QString& path) const {
  for (MainWindow* w : windows_) {
    for (ProgramTab* tab : w->editor().tabs()) {
      if (tab->path() == path) return tab;
    }
  }
  return nullptr;
}

std::filesystem::path Workspace::layout_file() const {
  if (session_->is_open() && !session_->is_archive()) return session_->project()->locator().sidecar() / "ui" / "layout.bin";
  return paths::user_state_dir() / "layout.bin";
}

void Workspace::save_session() {
  // A versioned blob: the windows, each with its geometry, its docks' state from Qt-ADS and its
  // tab groups as JSON, then the layout in use (Code, AI) and the other's docks and tab groups.
  // Without a project there's only the first window's shape to keep.
  const bool project = session_->is_open();
  const auto count = project ? windows_.size() : std::min<std::size_t>(windows_.size(), 1);
  if (count == 0) return;
  QByteArray blob;
  {
    QDataStream out(&blob, QIODevice::WriteOnly);
    const auto active = std::ranges::find(windows_, active_window());
    out << QByteArray("GERYON-LAYOUT") << kSessionVersion << static_cast<qint32>(count)
        << static_cast<qint32>(std::ranges::distance(windows_.begin(), active));
    for (std::size_t i = 0; i < count; ++i) {
      MainWindow& w = *windows_[i];
      QJsonObject kept = w.editor().save();
      kept.insert(QStringLiteral("tables"), w.program_panels().arrangements());
      const QByteArray tabs = project ? QJsonDocument(kept).toJson(QJsonDocument::Compact) : QByteArray();
      const QByteArray other_tabs = project ? QJsonDocument(w.other_layout_tabs()).toJson(QJsonDocument::Compact) : QByteArray();
      out << w.saveGeometry() << w.dock_state() << tabs << w.window_layout_name() << w.other_layout_docks() << other_tabs;
    }
  }
  const std::filesystem::path file = layout_file();
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  QSaveFile f(QString::fromStdString(file.string()));
  if (!f.open(QIODevice::WriteOnly) || f.write(blob) != blob.size() || !f.commit()) {
    log_warn("ui", "can't save the session to {}", file.string());
  }
}

bool Workspace::restore_session() {
  QFile f(QString::fromStdString(layout_file().string()));
  if (!f.open(QIODevice::ReadOnly)) return false;
  QDataStream in(f.readAll());
  QByteArray magic;
  qint32 version = 0;
  in >> magic >> version;
  if (in.status() != QDataStream::Ok || magic != "GERYON-LAYOUT") return false;
  if (version == 1) {  // one window, without tabs
    QByteArray geometry, state;
    in >> geometry >> state;
    return in.status() == QDataStream::Ok && !windows_.empty() && windows_.front()->restore_state(geometry, state, {});
  }
  if (version != 2 && version != kSessionVersion) return false;  // 2: without the layouts
  qint32 count = 0, active = 0;
  in >> count >> active;
  bool restored = false;
  for (qint32 i = 0; i < count && in.status() == QDataStream::Ok; ++i) {
    QByteArray geometry, state, tabs, other_docks, other_tabs;
    QString layout;
    in >> geometry >> state >> tabs;
    if (version >= 3) in >> layout >> other_docks >> other_tabs;
    if (in.status() != QDataStream::Ok) break;
    MainWindow* window = static_cast<std::size_t>(i) < windows_.size() ? windows_[static_cast<std::size_t>(i)] : new_window(nullptr);
    restored = window->restore_state(geometry, state, QJsonDocument::fromJson(tabs).object()) || restored;
    window->restore_window_layouts(layout, other_docks, QJsonDocument::fromJson(other_tabs).object());
    window->program_panels().arrange(QJsonDocument::fromJson(tabs).object().value(QLatin1String("tables")).toObject());
  }
  if (active >= 0 && static_cast<std::size_t>(active) < windows_.size()) windows_[static_cast<std::size_t>(active)]->raise();
  return restored;
}

void Workspace::add_snapshot(const std::shared_ptr<ProgramDocument>& snapshot) {
  std::erase_if(snapshots_, [](const auto& kept) { return kept.second.expired(); });
  snapshots_[snapshot->path()] = snapshot;
}

std::vector<std::shared_ptr<ProgramDocument>> Workspace::open_documents() const {
  std::vector<std::shared_ptr<ProgramDocument>> out;
  for (const auto& [path, weak] : documents_) {
    if (auto document = weak.lock()) out.push_back(std::move(document));
  }
  return out;
}

bool Workspace::confirm_close(QWidget* parent, const std::vector<std::shared_ptr<ProgramDocument>>& documents) {
  std::vector<std::shared_ptr<ProgramDocument>> unsaved;
  for (const auto& document : documents) {
    if (document->unsaved()) unsaved.push_back(document);
  }
  if (unsaved.empty()) return true;
  // Asked once, however many there are: nothing is saved or dropped until the answer. What the
  // project can't take (it's read-only) isn't offered to be saved.
  std::vector<bool> saving(unsaved.size());
  std::vector<QDateTime> last_saved(unsaved.size());
  for (std::size_t i = 0; i < unsaved.size(); ++i) {
    saving[i] = session_->writable() && unsaved[i]->read_only_reason().isEmpty();
    last_saved[i] = saved_at(unsaved[i]->path());
  }
  const auto savable = std::count(saving.begin(), saving.end(), true);
  Ask a;
  std::vector<QCheckBox*> ticks(unsaved.size(), nullptr);
  // Several programs: a row each, ticked to be saved, with how much is unsaved and since when.
  const auto rows = [&] {
    auto* list = new QWidget;
    auto* grid = new QGridLayout(list);
    grid->setContentsMargins(0, 0, 0, 0);
    grid->setHorizontalSpacing(space(Space::M));
    for (std::size_t i = 0; i < unsaved.size(); ++i) {
      const ProgramDocument& document = *unsaved[i];
      const int row = static_cast<int>(i);
      if (saving[i]) {
        auto* tick = new QCheckBox(document.name(), list);
        tick->setChecked(true);
        tick->setToolTip(document.path());
        grid->addWidget(tick, row, 0, 1, 2);
        ticks[i] = tick;
      } else {
        auto* lock = new QLabel(list);
        const int px = icon_px(IconSize::Row);
        set_label_icon(lock, "book-lock", px, "ui.secondary_text");
        grid->addWidget(lock, row, 0, Qt::AlignCenter);
        auto* name = new QLabel(document.name(), list);
        name->setToolTip(document.path());
        grid->addWidget(name, row, 1);
      }
      const QString folder = document.path().section(QLatin1Char('/'), -2, -2);
      auto* where = new QLabel(saving[i] ? folder : tr("read-only: can't be saved"), list);
      where->setProperty("quiet", true);
      grid->addWidget(where, row, 2);
      QStringList how_much{unsaved_changes(document).isEmpty() ? tr("unsaved changes") : unsaved_changes(document)};
      if (last_saved[i].isValid()) how_much << short_ago(last_saved[i]);
      auto* changes = new QLabel(how_much.join(QStringLiteral(" · ")), list);
      changes->setObjectName(QStringLiteral("SaveRowChanges"));
      changes->setProperty("quiet", true);
      grid->addWidget(changes, row, 3, Qt::AlignRight);
    }
    grid->setColumnStretch(2, 1);
    return list;
  };
  if (savable == 0) {
    // Nothing can be saved: closing loses it, so the act is red and Enter keeps it open.
    a.kind = AskKind::Destructive;
    if (unsaved.size() == 1) {
      a.title = tr("Close %1 without saving?").arg(unsaved.front()->name());
      a.body = at_stake(*unsaved.front(), last_saved.front()) + QStringLiteral("<br>") + tr("The project is read-only, so they can't be saved.");
    } else {
      a.title = tr("Close %1 programs without saving?").arg(unsaved.size());
      a.body = tr("The project is read-only, so their changes can't be saved.");
      a.content = rows();
      a.width = AskWidth::Medium;
    }
    a.accept = tr("Close without saving");
  } else if (unsaved.size() == 1) {
    // What's at stake, and where: the list of changes folds open in the card.
    const ProgramDocument& document = *unsaved.front();
    a.title = tr("Save changes to %1?").arg(document.name());
    a.body = at_stake(document, last_saved.front());
    a.details = where_changed(document);
    a.details_title = tr("Changes");
    a.lose = tr("Don't save");
    a.accept = tr("Save");
  } else {
    const auto first = static_cast<std::size_t>(std::find(saving.begin(), saving.end(), true) - saving.begin());
    a.title = savable == 1 ? tr("Save changes to %1?").arg(unsaved[first]->name()) : tr("Save changes to %1 programs?").arg(savable);
    a.body = tr("The ticked ones are saved; the rest close without their changes.");
    a.content = rows();
    a.lose = tr("Don't save");
    a.accept = tr("Save %1 and close").arg(savable);
    a.width = AskWidth::Medium;
    // The button says how many are saved, and waits while none is ticked.
    a.wire = [&saving, &ticks](QPushButton* accept) {
      if (accept == nullptr) return;
      const auto follow = [&saving, accept] {
        const auto ticked = std::count(saving.begin(), saving.end(), true);
        accept->setText(ticked > 0 ? tr("Save %1 and close").arg(ticked) : tr("Save and close"));
        accept->setEnabled(ticked > 0);
      };
      for (QCheckBox* tick : ticks) {
        if (tick != nullptr) QObject::connect(tick, &QCheckBox::toggled, accept, follow);
      }
    };
  }
  // The ticks are read before the card goes, and its content with it.
  for (std::size_t i = 0; i < ticks.size(); ++i) {
    if (ticks[i] != nullptr) QObject::connect(ticks[i], &QCheckBox::toggled, ticks[i], [&saving, i](bool on) { saving[i] = on; });
  }
  const Answered answered = ask(parent, a);
  if (answered.answer == Answer::Cancel || answered.answer == Answer::Other) return false;
  if (answered.answer == Answer::Lose || savable == 0) {
    for (const auto& document : unsaved) document->discard_recovery();
    return true;
  }
  for (std::size_t i = 0; i < unsaved.size(); ++i) {
    if (!saving[i]) continue;
    if (auto saved = unsaved[i]->save(); !saved) {
      say_unsaved(parent, unsaved[i], saved.error(), true);
      return false;
    }
  }
  for (std::size_t i = 0; i < unsaved.size(); ++i) {
    if (!saving[i]) unsaved[i]->discard_recovery();
  }
  return true;
}

bool Workspace::confirm_close_tabs(QWidget* parent, const std::vector<EditorTab*>& closing) {
  std::vector<std::shared_ptr<ProgramDocument>> leaving;
  std::vector<ProgramDocument*> staying;
  for (const MainWindow* window : windows_) {
    for (ProgramTab* tab : window->editor().tabs()) {
      if (tab->document() == nullptr) continue;
      if (std::ranges::find(closing, static_cast<EditorTab*>(tab)) == closing.end()) {
        staying.push_back(tab->document().get());
      } else if (std::ranges::find(leaving, tab->document()) == leaving.end()) {
        leaving.push_back(tab->document());
      }
    }
  }
  std::erase_if(leaving, [&](const auto& document) { return std::ranges::find(staying, document.get()) != staying.end(); });
  return confirm_close(parent, leaving);
}

void Workspace::quit() {
  QWidget* parent = windows_.empty() ? nullptr : static_cast<QWidget*>(windows_.front());
  if (!confirm_close(parent, open_documents()) || !archives_->confirm_close(parent)) return;
  save_session();
  archives_->save_state();
  quitting_ = true;
  session_->close();
  const std::vector<MainWindow*> all = windows_;
  for (MainWindow* w : all) w->close();
}

QDateTime Workspace::saved_at(const QString& path) const {
  // Each save writes the program's next version as a file of its own.
  const project::Project* project = session_->project();
  if (project == nullptr) return {};
  const auto entry = project->real_file(path.toStdString());
  if (!entry) return {};
  const auto file = db::current_buffer_file(entry->item.data_dir);
  if (!file) return {};
  return QFileInfo(QString::fromStdString(file->string())).lastModified();
}

void Workspace::watch_recovered(const std::shared_ptr<ProgramDocument>& document, const QDateTime& taken) {
  const QString path = document->path();
  ProgramDocument* doc = document.get();
  Recovered& recovered = recovered_[path];
  recovered = Recovered{};
  recovered.document = doc;
  recovered.taken = taken;
  // The saved version, read alongside: where the two differ is the work that was recovered.
  recovered.saved = std::shared_ptr<ProgramDocument>(ProgramDocument::open_snapshot(store_, session_->project(), path.toStdString(), ProgramDocument::Snapshot{}),
                                                     [](ProgramDocument* d) { d->deleteLater(); });
  ProgramDocument* saved = recovered.saved.get();
  connect(doc, &ProgramDocument::ready, this, [this, path] { compare_recovered(path); });
  connect(saved, &ProgramDocument::ready, this, [this, path] { compare_recovered(path); });
  connect(saved, &ProgramDocument::failed, this, [this, path, saved](const QString& why) {
    log_warn("ui", "can't read the saved version of {} to compare: {}", path.toStdString(), why.toStdString());
    const auto it = recovered_.find(path);
    if (it == recovered_.end() || it->second.saved.get() != saved) return;
    it->second.saved.reset();
    if (it->second.kept) forget_recovered(path, it->second.document);
  });
  // Saved, the work is the program's own; gone, or never read, there's nothing to say.
  connect(doc, &ProgramDocument::save_state_changed, this, [this, path, doc] {
    if (doc->loaded() && !doc->unsaved()) forget_recovered(path, doc);
  });
  connect(doc, &ProgramDocument::failed, this, [this, path, doc] { forget_recovered(path, doc); });
  connect(doc, &QObject::destroyed, this, [this, path, doc] { forget_recovered(path, doc); });
}

void Workspace::compare_recovered(const QString& path) {
  const auto it = recovered_.find(path);
  if (it == recovered_.end() || it->second.changes || it->second.saved == nullptr || !it->second.saved->loaded()) return;
  const std::shared_ptr<ProgramDocument> document = opened(path);
  if (document == nullptr || document.get() != it->second.document || !document->loaded()) return;
  const std::shared_ptr<ProgramDocument> saved = std::exchange(it->second.saved, nullptr);
  // At the same addresses: it's the same program, but for the work a crash left.
  auto found = diff::diff_programs(document->listing(), saved->listing());
  if (!found) {
    log_warn("ui", "can't compare {} with its saved version: {}", path.toStdString(), found.error().message);
    if (it->second.kept) forget_recovered(path, document.get());
    return;
  }
  program::AddressSet changes;
  for (const program::AddressSet::Range& r : found->all().ranges()) {
    if (r.first.space->is_memory()) changes.add(r.first, r.last);
  }
  // Unsaved changes as any others: the change markers, Select Program Changes and the list of
  // changes when it closes show them. Each code unit they touch is marked, up to kMostMarks.
  listing::ListingModel& model = document->listing();
  std::size_t marked = 0;
  for (const program::AddressSet::Range& r : changes.ranges()) {
    for (program::Address at = r.first;;) {
      model.mark_unsaved(at, 1);
      const program::Address end = model.unit_end(at);
      if (++marked >= kMostMarks || !(end < r.last)) break;
      at = end;
      ++at.offset;
    }
  }
  it->second.changes = std::move(changes);
  // What's unsaved changed as the views see it: the overlays and the markers take it up.
  const bool kept = it->second.kept;
  Q_EMIT document->save_state_changed();
  if (kept) {
    forget_recovered(path, document.get());  // the banner went before this was known
  } else {
    Q_EMIT recovery_changed(path);
  }
}

void Workspace::forget_recovered(const QString& path, const ProgramDocument* document) {
  const auto it = recovered_.find(path);
  if (it == recovered_.end() || it->second.document != document) return;
  recovered_.erase(it);
  Q_EMIT recovery_changed(path);
}

QString Workspace::recovery_notice(const ProgramDocument& document) const {
  const auto it = recovered_.find(document.path());
  if (it == recovered_.end() || it->second.document != &document || it->second.kept) return {};
  const Recovered& recovered = it->second;
  const QString name = document.name().toHtmlEscaped();
  const std::size_t places = recovered.changes ? recovered.changes->ranges().size() : 0;
  const bool when = recovered.taken.isValid();
  if (places == 0) {
    return when ? tr("%1 wasn't closed properly. Its unsaved changes from %2 were recovered.").arg(name, said_when(recovered.taken))
                : tr("%1 wasn't closed properly. Its unsaved changes were recovered.").arg(name);
  }
  const QString count = tr("%n unsaved change(s)", nullptr, static_cast<int>(places));
  if (places == 1) {
    return when ? tr("%1 wasn't closed properly. <b>%2</b> from %3 was recovered.").arg(name, count, said_when(recovered.taken))
                : tr("%1 wasn't closed properly. <b>%2</b> was recovered.").arg(name, count);
  }
  return when ? tr("%1 wasn't closed properly. <b>%2</b> from %3 were recovered.").arg(name, count, said_when(recovered.taken))
              : tr("%1 wasn't closed properly. <b>%2</b> were recovered.").arg(name, count);
}

program::AddressSet Workspace::recovered_changes(const QString& path) const {
  const auto it = recovered_.find(path);
  return it != recovered_.end() && it->second.changes ? *it->second.changes : program::AddressSet();
}

void Workspace::keep_recovered(const QString& path) {
  const auto it = recovered_.find(path);
  if (it == recovered_.end()) return;
  // Still being compared with the saved version: the banner goes now, and the comparison goes on
  // to mark the work as unsaved changes.
  if (it->second.saved != nullptr && !it->second.changes) {
    it->second.kept = true;
    Q_EMIT recovery_changed(path);
    return;
  }
  forget_recovered(path, it->second.document);
}

bool Workspace::discard_recovered(QWidget* parent, const QString& path) {
  const std::shared_ptr<ProgramDocument> document = opened(path);
  if (document == nullptr) return false;
  const QDateTime saved = saved_at(path);
  Ask a;
  a.kind = AskKind::Destructive;
  a.title = tr("Discard the recovered changes to %1?").arg(document->name());
  a.body = saved.isValid() ? tr("The saved version from %1 opens instead. The recovered changes are gone for good.").arg(said_when(saved))
                           : tr("The saved version opens instead. The recovered changes are gone for good.");
  a.accept = tr("Discard changes");
  if (!ask(parent, a).accepted()) return false;
  // Nothing of it is kept to recover, and its tabs close without asking about it.
  forget_recovered(path, document.get());
  document->discard_recovery();
  std::vector<QPointer<MainWindow>> showing;
  for (MainWindow* window : windows_) {
    std::vector<EditorTab*> closing;
    for (ProgramTab* tab : window->editor().tabs()) {
      if (tab->path() == path) closing.push_back(tab);
    }
    if (closing.empty()) continue;
    showing.emplace_back(window);
    for (EditorTab* tab : closing) window->close_tab_unasked(tab);
  }
  // Read again as it's saved, in the windows that showed it, where it was.
  forget_document(path);
  QTimer::singleShot(0, this, [path, showing] {
    for (const QPointer<MainWindow>& window : showing) {
      if (window != nullptr) window->add_program_tab(path);
    }
  });
  return true;
}

void Workspace::remove_window(MainWindow* window) { std::erase(windows_, window); }

void Workspace::window_closing(MainWindow& window) {
  if (quitting_ || std::ranges::find(windows_, &window) == windows_.end()) return;
  if (windows_.size() > 1) {
    window.close_all_tabs();
    remove_window(&window);
    return;
  }
  save_session();
  session_->close();
  remove_window(&window);
}

}  // namespace geryon::ui

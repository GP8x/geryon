#include "rows_filter.hh"

#include <QAbstractItemView>
#include <QAction>
#include <QEvent>
#include <QLineEdit>
#include <QTimer>

#include "geryon/ui/components.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

constexpr int kTyping = 150;  // ms with no key: typing has stopped
constexpr int kSlow = 25;     // ms: a filter that took this long waits for it

}  // namespace

NothingMatches::NothingMatches(QAbstractItemView* view, QLineEdit* field) : QObject(field), view_(view), field_(field), clear_(new QAction(tr("Clear the Filter"), this)) {
  connect(clear_, &QAction::triggered, field_, &QLineEdit::clear);
  if (view_ == nullptr) return;
  words_ = new EmptyState(view_->viewport());
  words_->setObjectName(QStringLiteral("NothingMatches"));
  words_->hide();
  view_->viewport()->installEventFilter(this);
}

void NothingMatches::say(bool nothing) {
  if (words_ == nullptr) return;
  if (!nothing) return words_->hide();
  words_->set_empty(EmptyPicture::Search, tr("Nothing matches \"%1\"").arg(field_->text()), {}, {clear_}, false);
  words_->setGeometry(view_->viewport()->rect());
  words_->show();
  words_->raise();
}

bool NothingMatches::eventFilter(QObject* watched, QEvent* event) {
  if (event->type() == QEvent::Resize) words_->setGeometry(view_->viewport()->rect());
  return QObject::eventFilter(watched, event);
}

RowsFilter::RowsFilter(settings::Store& store, QLineEdit* field, QAbstractItemView* view, Apply apply)
    : QObject(field), store_(store), field_(field), view_(view), apply_(std::move(apply)), nothing_(new NothingMatches(view, field)), typing_(new QTimer(this)) {
  typing_->setSingleShot(true);
  typing_->setInterval(kTyping);
  connect(typing_, &QTimer::timeout, this, &RowsFilter::run);
  connect(field_, &QLineEdit::textChanged, this, [this](const QString& text) {
    // Cleared, everything's back at once.
    took_ >= kSlow && !text.isEmpty() ? typing_->start() : run();
  });
  subscription_ = store_.subscribe([this](const std::vector<std::string>& changed) {
    for (const std::string& key : changed) {
      if (key.starts_with("panels.filter.")) return (void)QMetaObject::invokeMethod(this, [this] { run(); }, Qt::QueuedConnection);
    }
  });
}

TextFilter RowsFilter::filter() const { return TextFilter(field_->text(), store_.get(keys::panel_filter_mode), store_.get(keys::panel_filter_case)); }

void RowsFilter::run() {
  typing_->stop();
  QElapsedTimer t;
  t.start();
  const int shown = apply_(filter());
  if (view_ != nullptr) view_->viewport()->update();  // the rows that stay have other marks
  took_ = t.elapsed();
  nothing_->say(shown == 0 && !field_->text().isEmpty());
}

}  // namespace geryon::ui

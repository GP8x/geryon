#include "geryon/ui_core/ui_settings.hh"
#include "geryon/ui/panel_keys.hh"

#include <QItemSelectionModel>
#include <QApplication>
#include <QKeyEvent>
#include <QPointer>
#include <QToolButton>

#include <algorithm>

#include "geryon/settings/files.hh"
#include "geryon/ui/shell_style.hh"

namespace geryon::ui {

namespace {

class PanelKeys : public QObject {
 public:
  PanelKeys(QLineEdit* filter, QAbstractItemView* list) : QObject(list), filter_(filter), list_(list) {
    filter->installEventFilter(this);
    list->installEventFilter(this);
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    const bool asked = event->type() == QEvent::ShortcutOverride;
    if ((!asked && event->type() != QEvent::KeyPress) || filter_ == nullptr || list_ == nullptr) return QObject::eventFilter(watched, event);
    auto* key = static_cast<QKeyEvent*>(event);
    const bool plain = (key->modifiers() & ~Qt::KeypadModifier) == Qt::NoModifier;
    if (watched == list_) {
      if (!key->matches(QKeySequence::Find) && !(plain && key->key() == Qt::Key_Slash)) return QObject::eventFilter(watched, event);
      if (!asked) {
        filter_->setFocus(Qt::ShortcutFocusReason);
        filter_->selectAll();
      }
    } else if (plain && key->key() == Qt::Key_Escape) {
      if (!asked) {
        if (filter_->text().isEmpty()) {
          list_->setFocus(Qt::OtherFocusReason);
        } else {
          filter_->clear();
        }
      }
    } else if (plain && key->key() == Qt::Key_Down) {
      if (!asked) {
        list_->setFocus(Qt::OtherFocusReason);
        // Taking the keys makes a row current by itself, without choosing it.
        if (list_->selectionModel() != nullptr && !list_->selectionModel()->hasSelection()) {
          const QModelIndex first = list_->currentIndex().isValid() ? list_->currentIndex() : list_->model()->index(0, 0, list_->rootIndex());
          if (first.isValid()) list_->selectionModel()->setCurrentIndex(first, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
        }
      }
    } else {
      return QObject::eventFilter(watched, event);
    }
    event->accept();
    return true;
  }

 private:
  QPointer<QLineEdit> filter_;
  QPointer<QAbstractItemView> list_;
};

}  // namespace

bool click_goes(const settings::Store& store) { return store.get(keys::panel_single_click) && QApplication::keyboardModifiers() == Qt::NoModifier; }

void use_panel_keys(QLineEdit* filter, QAbstractItemView* list) { new PanelKeys(filter, list); }

QToolButton* follow_toggle(settings::Store& store, const settings::Key<bool>& key, QWidget* parent) {
  QToolButton* toggle = bar_button("link", QObject::tr("Follow the Cursor"), parent);
  toggle->setObjectName(QStringLiteral("PanelFollow"));
  toggle->setProperty("rare", true);
  toggle->setCheckable(true);
  toggle->setChecked(store.get(key));
  QObject::connect(toggle, &QToolButton::toggled, toggle, [&store, &key](bool on) {
    if (on == store.get(key)) return;
    if (store.set(key.name, on, settings::Scope::User)) (void)settings::save_scope(store, settings::Scope::User, settings::standard_dirs().user);
  });
  // Set elsewhere, by Settings or a command: it says so here too.
  struct Watch : QObject {
    using QObject::QObject;
    settings::Store::Subscription subscription;
  };
  auto* watch = new Watch(toggle);
  watch->subscription = store.subscribe([&store, &key, toggle](const std::vector<std::string>& changed) {
    if (std::ranges::find(changed, std::string(key.name)) == changed.end()) return;
    QMetaObject::invokeMethod(toggle, [&store, &key, toggle] { toggle->setChecked(store.get(key)); }, Qt::QueuedConnection);
  });
  return toggle;
}

}  // namespace geryon::ui

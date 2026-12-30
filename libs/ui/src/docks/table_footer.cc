#include "geryon/ui/table_footer.hh"

#include <QHBoxLayout>
#include <QLabel>
#include <QLocale>
#include <QToolButton>

#include "geryon/ui/components.hh"
#include "giving_label.hh"
#include "geryon/ui_core/design.hh"

namespace geryon::ui {

QString count_words(qint64 shown, qint64 all, const QString& many, const QString& one) {
  const QLocale locale;
  const QString& noun = all == 1 && !one.isEmpty() ? one : many;
  if (shown != all) return TableFooter::tr("%1 of %2 %3").arg(locale.toString(shown), locale.toString(all), noun);
  return QStringLiteral("%1 %2").arg(locale.toString(all), noun);
}

TableFooter::TableFooter(QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("TableFooter"));
  setAttribute(Qt::WA_StyledBackground);  // its line and color are the style sheet's
  setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
  row_ = new QHBoxLayout(this);
  row_->setContentsMargins(space(Space::S), space(Space::XS), space(Space::S), space(Space::XS));
  row_->setSpacing(space(Space::S));
  working_ = new ProgressMark(this);
  working_->setObjectName(QStringLiteral("PanelWorking"));
  working_->hide();
  text_ = new GivingLabel(QString(), Qt::ElideRight, this);
  text_->setObjectName(QStringLiteral("PanelCount"));
  note_ = new QLabel(this);
  note_->setObjectName(QStringLiteral("PanelSelected"));
  for (QLabel* label : {text_, note_}) {
    label->setFont(role_font(TextRole::Small, label->font()));
    label->setTextFormat(Qt::PlainText);
  }
  row_->addWidget(working_);
  row_->addWidget(text_);  // in a narrow panel it's this that gives way
  row_->addStretch(1);
  row_->addWidget(note_);
  hide();
}

void TableFooter::show_if_any() { setVisible(!text_->text().isEmpty() || !note_->text().isEmpty() || !working_->isHidden()); }

void TableFooter::set_text(const QString& text) {
  text_->setText(text);
  show_if_any();
}

QString TableFooter::text() const { return text_->text(); }

void TableFooter::set_note(const QString& text) {
  note_->setText(text);
  show_if_any();
}

QString TableFooter::note() const { return note_->text(); }

void TableFooter::set_working(bool on) {
  working_->setVisible(on);
  show_if_any();
}

void TableFooter::clear() {
  text_->clear();
  note_->clear();
  show_if_any();
}

void TableFooter::add(QWidget* control) { row_->addWidget(control); }

QToolButton* TableFooter::add_button() {
  auto* button = new QToolButton(this);
  button->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
  button->setAutoRaise(true);
  button->setFont(note_->font());
  button->hide();
  row_->addWidget(button);
  return button;
}

}  // namespace geryon::ui

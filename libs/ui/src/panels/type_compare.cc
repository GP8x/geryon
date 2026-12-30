#include "geryon/ui/type_compare.hh"

#include <QGridLayout>
#include <QLabel>
#include <QPalette>
#include <QScrollBar>
#include <QTextBrowser>
#include <QUrl>
#include <QVBoxLayout>

#include <string>
#include <vector>

#include "geryon/decomp/high_text.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/type_text.hh"
#include "geryon/listing/model.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/program_panels.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/theme_manager.hh"
#include "geryon/ui/type_preview.hh"
#include "geryon/ui/components.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

}  // namespace

TypeCompareView::TypeCompareView(const QFont& code_font, QWidget* parent) : QWidget(parent) {
  setObjectName(QStringLiteral("type_compare"));
  auto* grid = new QGridLayout(this);
  grid->setContentsMargins(0, 0, 0, 0);
  for (int side = 0; side < 2; ++side) {
    auto* column = new QVBoxLayout;
    heads_[side] = new QLabel(this);
    heads_[side]->setTextFormat(Qt::PlainText);
    heads_[side]->setObjectName(side == 0 ? QStringLiteral("compare_left_head") : QStringLiteral("compare_right_head"));
    names_[side] = new QLabel(this);
    names_[side]->setTextFormat(Qt::PlainText);
    set_text_role(names_[side], TextRole::Strong);
    panes_[side] = new QTextBrowser(this);
    panes_[side]->setObjectName(side == 0 ? QStringLiteral("compare_left") : QStringLiteral("compare_right"));
    panes_[side]->setOpenLinks(false);
    panes_[side]->setFont(code_font);
    panes_[side]->setLineWrapMode(QTextEdit::NoWrap);
    connect(panes_[side], &QTextBrowser::anchorClicked, this, [this, side](const QUrl& url) {
      if (url.scheme() == QLatin1String("type")) Q_EMIT type_clicked(side, url.path().toLongLong());
    });
    column->addWidget(heads_[side]);
    column->addWidget(names_[side]);
    column->addWidget(panes_[side], 1);
    grid->addLayout(column, 0, side);
  }
  // DataTypeComparePanel: the two scroll together.
  for (int side = 0; side < 2; ++side) {
    QScrollBar* other = panes_[1 - side]->verticalScrollBar();
    connect(panes_[side]->verticalScrollBar(), &QScrollBar::valueChanged, this, [this, other](int value) {
      if (syncing_) return;
      syncing_ = true;
      other->setValue(value);
      syncing_ = false;
    });
  }
  clear({}, {});
}

void TypeCompareView::clear(const QString& left_manager, const QString& right_manager) {
  const QString managers[2] = {left_manager, right_manager};
  for (int side = 0; side < 2; ++side) {
    heads_[side]->setText(managers[side].isEmpty() ? QString() : managers[side] + QLatin1Char(':'));
    names_[side]->clear();
    panes_[side]->clear();
  }
  differences_ = 0;
}

void TypeCompareView::set_types(const Side& left, const Side& right) {
  const Side* sides[2] = {&left, &right};
  std::vector<program::TypeLine> shown[2];
  std::vector<std::string> compared[2];
  for (int side = 0; side < 2; ++side) {
    const Side& s = *sides[side];
    const bool present = s.types != nullptr && s.types->find(s.id) != nullptr;
    heads_[side]->setText(s.manager + QLatin1Char(':') + (present ? qs(s.types->category_path(s.types->find(s.id)->category)) : QString()));
    names_[side]->setText(present ? qs(s.types->name(s.id)) : QString());
    if (!present) continue;
    shown[side] = program::type_as_c(*s.types, s.id);
    // Compared without the offsets and sizes, so a field put in or taken out marks itself, not
    // every line after it; as shown where that lays the lines out otherwise.
    program::TypeTextOptions bare;
    bare.offsets = false;
    bare.sizes = false;
    const std::vector<program::TypeLine> plain = program::type_as_c(*s.types, s.id, bare);
    for (const program::TypeLine& line : plain.size() == shown[side].size() ? plain : shown[side]) compared[side].push_back(type_line_text(line).toStdString());
  }
  // Which lines only one side has (HTMLDataTypeRepresentation.diff, by lines).
  std::vector<bool> only[2] = {std::vector<bool>(shown[0].size()), std::vector<bool>(shown[1].size())};
  const bool both = !shown[0].empty() && !shown[1].empty();
  if (both) {
    std::size_t at[2] = {0, 0};
    for (const decomp::DiffLine& line : decomp::diff_lines(compared[0], compared[1])) {
      switch (line.kind) {
        case decomp::DiffLine::Kind::Same:
          ++at[0];
          ++at[1];
          break;
        case decomp::DiffLine::Kind::Removed:
          if (at[0] < only[0].size()) only[0][at[0]] = true;
          ++at[0];
          break;
        case decomp::DiffLine::Kind::Added:
          if (at[1] < only[1].size()) only[1][at[1]] = true;
          ++at[1];
          break;
      }
    }
  }
  differences_ = 0;
  const ThemeManager* themes = ThemeManager::instance();
  const char* tokens[2] = {"types.compare_left", "types.compare_right"};
  for (int side = 0; side < 2; ++side) {
    const Side& s = *sides[side];
    if (shown[side].empty()) {
      // DataTypeComparePanel's "<Removed>" (Ghidra throws instead).
      const QString why = s.missing.isEmpty() ? tr("Not there") : s.missing;
      panes_[side]->setHtml(QStringLiteral("<p><i>%1</i></p>").arg(why.toHtmlEscaped()));
      if (!shown[1 - side].empty()) differences_ += static_cast<int>(shown[1 - side].size());
      continue;
    }
    const QString marked = themes != nullptr ? themes->color(tokens[side]).name() : palette().color(QPalette::AlternateBase).name();
    QString html;
    for (std::size_t i = 0; i < shown[side].size(); ++i) {
      const QString line = type_line_html(shown[side][i]);
      const QString text = line.isEmpty() ? QStringLiteral("&nbsp;") : line;
      if (only[side][i]) {
        ++differences_;
        html += QStringLiteral("<p style='margin:0;background-color:%1'>%2</p>").arg(marked, text);
      } else {
        html += QStringLiteral("<p style='margin:0'>%1</p>").arg(text);
      }
    }
    panes_[side]->setHtml(html);
  }
}

QString TypeCompareView::text(int side) const { return panes_[side == 0 ? 0 : 1]->toPlainText(); }

QString TypeCompareView::heading(int side) const {
  const int s = side == 0 ? 0 : 1;
  return heads_[s]->text() + QLatin1Char('\n') + names_[s]->text();
}

TypeCompareTab::TypeCompareTab(Ref left, Ref right, const QFont& code_font, QWidget* parent) : EditorTab(parent) {
  setObjectName(QStringLiteral("type_compare_tab"));
  sides_[0] = std::move(left);
  sides_[1] = std::move(right);
  auto* layout = new QVBoxLayout(this);
  view_ = new TypeCompareView(code_font, this);
  layout->addWidget(view_);
  for (const Ref& r : sides_) {
    if (r.program != nullptr) connect(r.program, &ProgramDocument::edited, this, &TypeCompareTab::refresh);
    if (r.archive != nullptr) connect(r.archive, &ArchiveDocument::changed, this, &TypeCompareTab::refresh);
  }
  // A type named on either side: shown in the Data Types panel (Ghidra's Show Data Type).
  connect(view_, &TypeCompareView::type_clicked, this, [this](int side, qint64 id) {
    const Ref& r = sides_[side == 0 ? 0 : 1];
    auto* w = qobject_cast<MainWindow*>(window());
    DataTypesPanel* panel = w != nullptr ? w->program_panels().data_types() : nullptr;
    if (panel == nullptr) return;
    const program::DataTypeManager* types = r.archive != nullptr ? &r.archive->types() : r.program != nullptr && r.program->loaded() ? &r.program->listing().types() : nullptr;
    if (types == nullptr || types->find(id) == nullptr) return;
    (void)panel->reveal(r.program.data(), r.archive.data(), types->path(id));
  });
  refresh();
}

TypeCompareView::Side TypeCompareTab::side(const Ref& r) const {
  TypeCompareView::Side s;
  if (r.archive != nullptr) {
    s.manager = r.archive->name();
    s.types = &r.archive->types();
  } else if (r.program != nullptr && r.program->loaded()) {
    s.manager = r.program->name();
    s.types = &r.program->listing().types();
  } else {
    s.missing = tr("Closed");
    return s;
  }
  s.id = r.id;
  if (s.types->find(r.id) == nullptr) {
    s.types = nullptr;
    s.missing = tr("Deleted");
  }
  return s;
}

void TypeCompareTab::refresh() {
  view_->set_types(side(sides_[0]), side(sides_[1]));
  Q_EMIT title_changed();
}

QString TypeCompareTab::title() const {
  const auto name = [this](const Ref& r) {
    const TypeCompareView::Side s = side(r);
    return s.types != nullptr ? qs(s.types->name(s.id)) : s.missing;
  };
  return tr("%1 ⇄ %2").arg(name(sides_[0]), name(sides_[1]));
}

QString TypeCompareTab::tip() const {
  const auto where = [this](const Ref& r) {
    const TypeCompareView::Side s = side(r);
    return s.types != nullptr ? s.manager + QLatin1Char(':') + qs(s.types->path(s.id)) : s.missing;
  };
  return tr("Compare %1 with %2").arg(where(sides_[0]), where(sides_[1]));
}

bool TypeCompareTab::shows(const Ref& left, const Ref& right) const {
  const auto same = [](const Ref& a, const Ref& b) { return a.program == b.program && a.archive == b.archive && a.id == b.id; };
  return same(sides_[0], left) && same(sides_[1], right);
}

}  // namespace geryon::ui

#include "graph/graph_bar.hh"

#include <QCoreApplication>
#include <QSignalBlocker>

#include "docks/panel_docks.hh"

namespace geryon::ui {

namespace {

constexpr int kMostLevels = 8;  // the list's: more are a setting's to ask for

void add_level(ChoiceChip* chip, int levels, const QString& says) {
  chip->add(levels == 0 ? QCoreApplication::translate("GraphBar", "None") : QCoreApplication::translate("GraphBar", "%n level(s)", nullptr, levels), levels, says.arg(levels));
}

}  // namespace

QWidget* add_graph_bar(QWidget* tab, QVBoxLayout* layout, QHBoxLayout* bar) {
  layout->insertLayout(0, bar);
  auto* header = new PanelHeader(tab, layout, bar, PanelHeader::Lead::Left);
  header->set_more(true);
  return header;
}

ChoiceChip* named_choice(const QString& tip, QWidget* parent) {
  auto* chip = new ChoiceChip(tip, parent);
  QObject::connect(chip, &ChoiceChip::current_changed, chip, [chip] { chip->setAccessibleName(chip->text()); });
  return chip;
}

ChoiceChip* level_chip(const QString& tip, const QString& says, int least, QWidget* parent) {
  ChoiceChip* chip = named_choice(tip, parent);
  for (int levels = least; levels <= kMostLevels; ++levels) add_level(chip, levels, says);
  return chip;
}

void set_level(ChoiceChip* chip, int levels, const QString& says) {
  if (chip->find(levels) < 0) add_level(chip, levels, says);
  chip->set_current(chip->find(levels));
}

}  // namespace geryon::ui

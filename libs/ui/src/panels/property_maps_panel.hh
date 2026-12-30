#pragma once

#include <QObject>
#include <memory>
#include <string>
#include <vector>

#include "geryon/program/program.hh"
#include "geryon/settings/store.hh"

namespace geryon::ui {

class ListingView;
class ProgramDocument;
class TablePanel;
struct TableRows;

/// The Property Maps panel: every property map the program registers, empty ones too,
/// with its kind, how many values, whose it is and what it's for. Show Values lists them in a
/// Search tab, Show as Layer draws its addresses as an overlay layer, Delete Map and Delete in
/// Selection remove it (prop_map_remove, prop_remove_range), a known map's loss said first
/// (property_maps.confirm_known).
class PropertyMapsPanel : public QObject {
  Q_OBJECT

 public:
  PropertyMapsPanel(settings::Store& store, TablePanel& panel, QObject* parent = nullptr);
  ~PropertyMapsPanel() override;

  [[nodiscard]] TableRows rows(ListingView& view, std::shared_ptr<ProgramDocument> document);
  [[nodiscard]] const std::vector<program::PropertyMapInfo>& maps() const { return *maps_; }
  /// Whose a map is and what's lost with it, for the known ones ("Ghidra", "Geryon"; "" else).
  struct Known {
    std::string owner, about;
  };
  [[nodiscard]] static Known known(const std::string& name);
  /// The selected map removed, whole or in the listing's selection; `confirm` is asked what's
  /// lost for a known map (the window's card; tests answer it). "" or why not.
  QString delete_selected(bool in_selection, const std::function<bool(const QString&)>& confirm);
  /// The selected map's addresses as an overlay layer, or taken away again.
  void toggle_layer();

 Q_SIGNALS:
  void message(const QString& text);
  void values_wanted(const QString& status, TableRows rows);

 private:
  [[nodiscard]] const program::PropertyMapInfo* selected() const;
  /// The window's card before a known map's delete, for the map selected; a tick stops it asking
  /// (property_maps.confirm_known). True to delete.
  [[nodiscard]] bool ask_delete(bool in_selection);

  settings::Store& store_;
  TablePanel& panel_;
  ListingView* view_ = nullptr;
  std::shared_ptr<ProgramDocument> document_;
  std::shared_ptr<std::vector<program::PropertyMapInfo>> maps_;
};

}  // namespace geryon::ui

#pragma once

#include <QObject>

namespace ads {
class CDockManager;
}

namespace geryon::ui {

/// The pane left of the editors in a window that gets narrow: at most a share of the window, so
/// the editors keep the rest, and as wide as it was once there's room again.
class LeftPane final : public QObject {
 public:
  explicit LeftPane(ads::CDockManager& docks);
  /// The width it opens at in a window `window` wide.
  [[nodiscard]] static int width_in(int window);

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override;

 private:
  void fit(bool narrower);

  ads::CDockManager& docks_;
  int own_ = 0;    ///< as wide as it was before it was given less; 0 while it hasn't been
  int given_ = 0;  ///< the width last given it: any other is the user's
};

}  // namespace geryon::ui

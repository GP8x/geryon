#pragma once

#include <QString>

namespace geryon::settings {
class Store;
}
namespace geryon::ui {
class MainWindow;
}

namespace geryon::app {

/// `--bench-graph`: a function's flow graph laid out and drawn while fitted, panned and zoomed,
/// with the layout's time and each frame's. The program must be open in `window`.
[[nodiscard]] int bench_graph(ui::MainWindow& window, settings::Store& store, const QString& program, const QString& function, const QString& screenshot);

}  // namespace geryon::app

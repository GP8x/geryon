#pragma once

class QCoreApplication;

namespace geryon::ui {

/// Installs the app's English plurals: `tr("%n item(s)", nullptr, n)` says "1 item", "1,234 items".
void install_plurals(QCoreApplication& app);

}  // namespace geryon::ui

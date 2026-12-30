// What gy.overlay asks of the application: python/geryon/overlay.py sends it as JSON.

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/overlays_panel.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/script_host.hh"
#include "geryon/ui/workspace.hh"

namespace geryon::ui {

namespace {

/// An address of the program: its space by name ("" the default) and its offset in hex.
std::optional<program::Address> address_of(const program::Program& p, const QJsonValue& space, const QJsonValue& offset) {
  const std::string name = space.toString().toStdString();
  const program::AddressSpace* s = name.empty() ? p.addresses().default_space() : p.addresses().find(name);
  bool ok = false;
  const std::uint64_t at = offset.toString().toULongLong(&ok, 16);
  if (s == nullptr || !ok) return std::nullopt;
  return program::Address{s, at};
}

}  // namespace

void ScriptHost::script_overlay(int run, const QString& kind, const QString& payload) {
  const QJsonObject asked = QJsonDocument::fromJson(payload.toUtf8()).object();
  const auto say = [this, run](const QString& text, bool error) {
    if (run > 0) {
      Q_EMIT run_output(run, text + QLatin1Char('\n'), error);
    } else {
      Q_EMIT output(text + QLatin1Char('\n'), error);
    }
  };
  // The program named, else the one in front.
  std::shared_ptr<ProgramDocument> document;
  const QString path = asked.value(QStringLiteral("program")).toString();
  if (path.isEmpty()) {
    if (MainWindow* w = workspace_.active_window()) document = w->current_document();
  } else {
    for (const std::shared_ptr<ProgramDocument>& d : workspace_.open_documents()) {
      if (d->path() == path) document = d;
    }
  }
  if (kind == QLatin1String("select") || kind == QLatin1String("highlight")) {
    // gy.selection = … and gy.highlight = …: the listing in front's selection, or its
    // program's Program Highlight.
    const bool selecting = kind == QLatin1String("select");
    const QString said = selecting ? QStringLiteral("gy.selection = …: ") : QStringLiteral("gy.highlight = …: ");
    MainWindow* w = workspace_.active_window();
    ListingView* view = w != nullptr ? w->current_view() : nullptr;
    if (view == nullptr || document == nullptr || w->current_document() != document) {
      return say(said + (path.isEmpty() ? tr("no listing is in front") : tr("no listing of %1 is in front").arg(path)), true);
    }
    program::AddressSet set;
    for (const QJsonValue& v : asked.value(QStringLiteral("ranges")).toArray()) {
      const QJsonArray r = v.toArray();
      if (r.size() != 3) continue;
      const auto first = address_of(document->program(), r[0], r[1]), last = address_of(document->program(), r[0], r[2]);
      if (first && last && !(*last < *first)) set.add(*first, *last);
    }
    if (selecting) return view->set_selection(std::move(set));
    if (ProgramOverlays* o = workspace_.overlays().of(document)) o->set_highlight(set);
    return;
  }
  ProgramOverlays* overlays = workspace_.overlays().of(document);
  const QString call = QStringLiteral("gy.") + kind + QStringLiteral("(): ");
  if (overlays == nullptr) return say(call + (path.isEmpty() ? tr("no program is in front") : tr("the program %1 isn't open").arg(path)), true);
  const program::Program& p = document->program();
  const std::string id = asked.value(QStringLiteral("id")).toString().toStdString();

  if (kind == QLatin1String("overlay.add") || kind == QLatin1String("overlay.change")) {
    const bool adding = kind == QLatin1String("overlay.add");
    const analysis::overlays::Layer* now = overlays->stack().find(id);
    if (!adding && (now == nullptr || overlays->is_builtin(id))) return say(call + tr("there's no layer %1 of a script's").arg(QString::fromStdString(id)), true);
    ProgramOverlays::ScriptLayer layer;
    layer.id = id;
    const auto text = [&](const char* key) -> std::optional<std::string> {
      const QJsonValue v = asked.value(QLatin1String(key));
      return v.isString() ? std::optional(v.toString().toStdString()) : std::nullopt;
    };
    const auto flag = [&](const char* key) -> std::optional<bool> {
      const QJsonValue v = asked.value(QLatin1String(key));
      return v.isBool() ? std::optional(v.toBool()) : std::nullopt;
    };
    layer.name = text("name");
    layer.token = text("color");
    layer.unit = text("unit");
    layer.on = flag("on");
    layer.column = flag("column");
    layer.log_scale = flag("log_scale");
    if (const QJsonValue order = asked.value(QStringLiteral("order")); order.isDouble()) layer.order = order.toInt();
    std::size_t dropped = 0;
    if (const QJsonValue v = asked.value(QStringLiteral("addresses")); v.isArray()) {
      program::AddressSet set;
      for (const QJsonValue& r : v.toArray()) {
        const QJsonArray a = r.toArray();
        const auto first = a.size() == 3 ? address_of(p, a[0], a[1]) : std::nullopt;
        const auto last = a.size() == 3 ? address_of(p, a[0], a[2]) : std::nullopt;
        if (first && last && !(*last < *first)) {
          set.add(*first, *last);
        } else {
          ++dropped;
        }
      }
      layer.addresses = std::move(set);
    }
    if (const QJsonValue v = asked.value(QStringLiteral("values")); v.isArray()) {
      std::vector<std::tuple<program::Address, program::Address, double>> values;
      for (const QJsonValue& r : v.toArray()) {
        const QJsonArray a = r.toArray();
        const auto first = a.size() == 4 ? address_of(p, a[0], a[1]) : std::nullopt;
        const auto last = a.size() == 4 ? address_of(p, a[0], a[2]) : std::nullopt;
        if (first && last && !(*last < *first)) {
          values.emplace_back(*first, *last, a[3].toDouble());
        } else {
          ++dropped;
        }
      }
      layer.values = std::move(values);
    }
    if (const QJsonValue v = asked.value(QStringLiteral("functions")); v.isArray()) {
      std::map<program::Address, double> values;
      for (const QJsonValue& r : v.toArray()) {
        const QJsonArray a = r.toArray();
        const auto entry = a.size() == 3 ? address_of(p, a[0], a[1]) : std::nullopt;
        if (entry && document->listing().function_at(*entry) != nullptr) {
          values[*entry] = a[2].toDouble();
        } else {
          ++dropped;
        }
      }
      layer.function_values = std::move(values);
    }
    // Added again, it starts afresh; changed, what isn't given stays.
    if (adding) (void)overlays->remove_script_layer(id);
    if (auto r = overlays->put_script_layer(layer); !r) return say(call + QString::fromStdString(r.error().message), true);
    if (dropped != 0) say(call + tr("%n of what it was given isn't an address or a function of %1, and was left out", nullptr, static_cast<int>(dropped)).arg(document->name()), true);
    return;
  }
  if (kind == QLatin1String("overlay.remove")) {
    if (!overlays->remove_script_layer(id)) say(call + tr("there's no layer %1 of a script's").arg(QString::fromStdString(id)), true);
    return;
  }
  if (kind == QLatin1String("overlay.expression")) {
    if (auto r = overlays->set_expression(asked.value(QStringLiteral("text")).toString()); !r) say(call + QString::fromStdString(r.error().message), true);
    if (!overlays->expression_error().isEmpty()) say(call + overlays->expression_error(), true);
    return;
  }
  if (kind == QLatin1String("overlay.coverage")) {
    const QString format = asked.value(QStringLiteral("format")).toString();
    MainWindow* w = workspace_.active_window();
    auto done = import_coverage(*overlays, asked.value(QStringLiteral("path")).toString(),
                                format.isEmpty() ? std::nullopt : formats::coverage::format_by_name(format.toStdString()), module_chooser(w, document->name()),
                                asked.value(QStringLiteral("name")).toString());
    if (!done) return say(call + QString::fromStdString(done.error().message), true);
    say(tr("Coverage set %1: %n address(es). %2", nullptr, static_cast<int>(std::min<std::uint64_t>(done->addresses, 0x7fffffff)))
            .arg(done->name, done->report.join(QStringLiteral("; "))),
        false);
    return;
  }
  say(call + tr("not something gy.overlay asks"), true);
}

}  // namespace geryon::ui

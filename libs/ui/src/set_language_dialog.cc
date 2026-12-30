#include "geryon/ui/set_language_dialog.hh"

#include <QObject>
#include <QStringList>
#include <algorithm>
#include <limits>
#include <numeric>
#include <string_view>
#include <tuple>
#include <vector>

#include "geryon/program/program.hh"
#include "geryon/ui/messages.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

QString names_of(const std::vector<std::string>& names) {
  QStringList out;
  for (const std::string& n : names) out << qs(n).toHtmlEscaped();
  return out.join(QStringLiteral(", "));
}

/// "x86 · 64-bit · little endian": a language in words.
QString in_words(const lang::LanguageDescription& d) {
  return QObject::tr("%1 · %2-bit · %3 endian").arg(qs(d.processor)).arg(d.size).arg(qs(d.endian));
}

}  // namespace

LanguageJudgment judge_language(const program::Program& program, const lang::LanguageRegistry& languages, const std::string& language,
                                 const std::string& compiler) {
  LanguageJudgment out;
  if (languages.find(language) == nullptr) {
    out.note = QObject::tr("No language %1 is installed.").arg(qs(language).toHtmlEscaped());
    return out;
  }
  if (language == program.language_id() && compiler == program.compiler_spec_id()) {
    out.note = QObject::tr("This is the language and compiler %1 has.").arg(qs(program.name()).toHtmlEscaped());
    return out;
  }
  auto change = program::preview_language_change(program, languages, language, compiler);
  if (!change) {
    out.note = QObject::tr("Can't work out the change: %1").arg(qs(change.error().message).toHtmlEscaped());
    return out;
  }
  out.change = std::move(*change);
  const program::LanguageChange& c = *out.change;
  if (c.refused) {
    out.note = QObject::tr("Ghidra can't translate %1 to %2: %3").arg(qs(program.name()).toHtmlEscaped(), qs(language).toHtmlEscaped(), qs(*c.refused).toHtmlEscaped());
    return out;
  }
  QStringList lines;
  if (c.compiler_only) {
    lines << QObject::tr("Saved first, then opened again with <b>%1</b>; nothing is disassembled again.").arg(qs(compiler).toHtmlEscaped());
  } else {
    lines << QObject::tr("Saved first, then translated by Ghidra and opened again: all %n instruction(s) are disassembled again.", nullptr,
                         static_cast<int>(std::min<std::uint64_t>(c.instructions, std::numeric_limits<int>::max())));
    if (!c.registers_dropped.empty()) lines << QObject::tr("<b>Values lost</b> for registers it lacks: %1.").arg(names_of(c.registers_dropped));
    if (c.storage_lost > 0) lines << QObject::tr("<b>%n variable(s)</b> stored in registers it lacks get BAD storage.", nullptr, c.storage_lost);
  }
  if (c.organization_changes) lines << QObject::tr("The data organization changes: every structure and union is laid out again.");
  if (!c.options_reset.empty()) lines << QObject::tr("Decompiler options back to their defaults: %1.").arg(names_of(c.options_reset));
  if (!c.extensions_removed.empty()) lines << QObject::tr("<b>Specification extensions removed:</b> %1.").arg(names_of(c.extensions_removed));
  lines << QObject::tr("Undo can't bring the old one back; Program › Revert to Saved Version can.");
  out.note = lines.join(QStringLiteral("<br>"));
  out.lossy = !c.compiler_only && (!c.registers_dropped.empty() || c.storage_lost > 0 || !c.extensions_removed.empty());
  out.can = true;
  return out;
}

QString compiler_name(const lang::LanguageDescription* language, std::string_view id) {
  std::string_view name = id;
  if (language != nullptr) {
    for (const lang::CompilerSpecRef& c : language->compiler_specs) {
      if (c.id == id && !c.name.empty()) name = c.name;
    }
  }
  return name == "golang" ? QStringLiteral("Go") : QString::fromUtf8(name.data(), static_cast<qsizetype>(name.size()));
}

std::pair<std::string, std::string> LanguageRows::at(int row, int chip) const {
  const lang::LanguageDescription* d = languages[static_cast<std::size_t>(row)];
  return {d->id, d->compiler_specs[specs[static_cast<std::size_t>(row)][static_cast<std::size_t>(chip)]].id};
}

LanguageRows language_rows(Picker& k, const lang::LanguageRegistry& languages, const std::string& processor,
                           const std::optional<std::pair<std::string, std::string>>& now) {
  std::vector<const lang::LanguageDescription*> all;
  for (const lang::LanguageDescription& d : languages.all()) {
    if (!d.deprecated && !d.compiler_specs.empty()) all.push_back(&d);
  }
  // The one in use first, then the processor's others (a variant, another size: the likely
  // ones), the widest and the default variant first; then the rest by processor.
  const auto rank = [&](const lang::LanguageDescription* d) {
    const bool in_use = now && d->id == now->first;
    return std::tuple{!in_use, d->processor != processor, d->processor == processor ? -d->size : 0, d->processor == processor && d->variant != "default",
                      d->processor == processor ? std::string_view(d->variant) : std::string_view(d->processor), std::string_view(d->id)};
  };
  std::ranges::sort(all, [&](const lang::LanguageDescription* a, const lang::LanguageDescription* b) { return rank(a) < rank(b); });
  k.columns = {{QObject::tr("Processor")}, {QObject::tr("Variant")}, {QObject::tr("Bits")}, {QObject::tr("Endian")}, {QObject::tr("Compiler")}};
  k.placeholder = QObject::tr("Filter by processor, variant or compiler");
  if (!processor.empty()) k.scopes = {QObject::tr("Same processor"), QObject::tr("All")};
  LanguageRows out;
  for (const lang::LanguageDescription* d : all) {
    PickerRow row;
    row.cells = {qs(d->processor), qs(d->variant), QString::number(d->size), qs(d->endian), QString()};
    // The compiler in use first, where the language has it; then Ghidra's order.
    std::vector<std::size_t> order(d->compiler_specs.size());
    std::iota(order.begin(), order.end(), std::size_t{0});
    std::ranges::stable_partition(order, [&](std::size_t i) { return now && d->compiler_specs[i].id == now->second; });
    for (std::size_t chip = 0; chip < order.size(); ++chip) {
      const lang::CompilerSpecRef& c = d->compiler_specs[order[chip]];
      row.choices << compiler_name(d, c.id);
      if (now && c.id == now->second) row.choice = static_cast<int>(chip);
      if (now && d->id == now->first && c.id == now->second) row.now = static_cast<int>(chip);
    }
    out.languages.push_back(d);
    out.specs.push_back(std::move(order));
    row.search = qs(d->id) + QLatin1Char(' ') + qs(d->description);
    row.fits = processor.empty() || d->processor == processor;
    if (now && d->id == now->first) k.current = static_cast<int>(k.rows.size());
    k.rows.push_back(std::move(row));
  }
  return out;
}

std::optional<std::pair<std::string, std::string>> choose_language(QWidget* parent, const program::Program& program, const lang::LanguageRegistry& languages) {
  const lang::LanguageDescription& own = program.language();
  Picker k;
  k.title = QObject::tr("Which language and compiler for %1?").arg(qs(program.name()));
  k.body = QObject::tr("Now <b>%1</b> with <b>%2</b>").arg(in_words(own).toHtmlEscaped(), qs(program.compiler_spec_id()).toHtmlEscaped());
  k.icon = "cpu";
  k.accept = QObject::tr("Change language");
  k.settle_ms = 250;  // a preview reads both languages' specifications
  const LanguageRows all = language_rows(k, languages, own.processor, std::pair{program.language_id(), program.compiler_spec_id()});
  const auto pair_of = [&](int row, int choice) { return all.at(row, choice); };
  k.live = [&](int row, int choice) {
    const auto [language, compiler] = pair_of(row, choice);
    const LanguageJudgment j = judge_language(program, languages, language, compiler);
    PickerLive said;
    said.note = j.note;
    said.hold = !j.can;
    said.red = j.lossy;
    said.accept = language == program.language_id() ? QObject::tr("Change compiler") : QObject::tr("Change language");
    return said;
  };
  const std::optional<PickedRow> picked = pick_in_dialog(parent, k);
  if (!picked) return std::nullopt;
  return pair_of(picked->row, picked->choice);
}

}  // namespace geryon::ui

#pragma once

#include <QCoreApplication>
#include <QString>

#include <string_view>

namespace geryon::ui {

/// A reference's type in words, from Ghidra's name for it: "Data", "Unconditional call",
/// "Indirect read".
[[nodiscard]] inline QString reference_words(std::string_view type) {
  if (type == "EXTERNAL_REF") return QCoreApplication::translate("ReferenceWords", "External");
  if (type == "PARAM") return QCoreApplication::translate("ReferenceWords", "Parameter");
  if (type == "READ_WRITE") return QCoreApplication::translate("ReferenceWords", "Read and write");
  if (type == "READ_IND") return QCoreApplication::translate("ReferenceWords", "Indirect read");
  if (type == "WRITE_IND") return QCoreApplication::translate("ReferenceWords", "Indirect write");
  if (type == "READ_WRITE_IND") return QCoreApplication::translate("ReferenceWords", "Indirect read and write");
  QString words = QString::fromUtf8(type.data(), static_cast<qsizetype>(type.size())).toLower().replace(QLatin1Char('_'), QLatin1Char(' '));
  if (!words.isEmpty()) words[0] = words[0].toUpper();
  return words;
}

}  // namespace geryon::ui

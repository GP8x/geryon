#pragma once

// What a drag of the Data Types panel's items carries, for the views a type is dropped on.

#include <QMimeData>
#include <QString>
#include <QStringList>

namespace geryon::ui {

/// The kind of data: the dragged items' keys ("<root name>\n<path>"), joined by \x1f.
inline constexpr const char* kDataTypesMime = "application/x-geryon-data-types";

/// The key of the one item a drag carries, or nothing: a drop applies one type.
[[nodiscard]] inline QString dragged_type_key(const QMimeData* data) {
  if (data == nullptr || !data->hasFormat(QString::fromLatin1(kDataTypesMime))) return {};
  const QStringList keys = QString::fromUtf8(data->data(QString::fromLatin1(kDataTypesMime))).split(QLatin1Char('\x1f'), Qt::SkipEmptyParts);
  return keys.size() == 1 ? keys.front() : QString();
}

}  // namespace geryon::ui

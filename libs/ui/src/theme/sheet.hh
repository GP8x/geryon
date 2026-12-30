#pragma once

#include <QString>
#include <QStringView>

namespace geryon::ui {

/// How much a selector weighs in Qt's style sheets: an element 1, an attribute, a state or a part
/// 0x10, a name 0x100.
[[nodiscard]] int selector_weight(QStringView selector);

/// A style sheet with its rules in the order of their selectors' weight, those of the same weight
/// as they were written. Qt weighs a rule by 256 times its selector's weight plus its place in the
/// sheet, so past the 256th rule a later one beats an earlier one that is a step more specific;
/// in this order the place never decides against the weight, however many rules there are. A
/// selector may say `:is(a, b)` for either of them.
[[nodiscard]] QString sheet_in_order(const QString& css);

}  // namespace geryon::ui

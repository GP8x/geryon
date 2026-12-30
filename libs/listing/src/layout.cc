#include "geryon/listing/layout.hh"

namespace geryon::listing {

std::string Element::text() const {
  std::string out;
  for (const Run& r : runs) out += r.text;
  return out;
}

std::string Field::text() const {
  // Every line, as getTextWithLineSeparators gives it: a vertical field keeps lines past
  // its maximum, and unbounded width puts a single-line or packed field on one line.
  if (recorded_text) return *recorded_text;
  const bool lines = flow == Flow::Lines || flow == Flow::Wrapped;
  std::string out;
  for (std::size_t i = 0; i < elements.size(); ++i) {
    if (i > 0 && lines) out += '\n';
    out += elements[i].text();
  }
  return out;
}

}  // namespace geryon::listing

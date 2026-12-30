// A function's signature as the window writes it: one function for the headers over the code
// views, the title row, the hover card, the tables and Edit Function.
#pragma once

#include <QString>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/ui/function_strip.hh"

namespace geryon::decomp {
struct DecodedFunction;
}
namespace geryon::listing {
class ListingModel;
}
namespace geryon::program {
struct Function;
}

namespace geryon::ui {

struct Signature {
  struct Parameter {
    QString type, name;
  };
  QString scope;       ///< the namespaces it's in, "zoo::Dog::"; empty for none
  QString name;
  QString convention;  ///< "__thiscall"; empty where it's the program's usual one
  QString returns;
  std::vector<Parameter> parameters;
  bool varargs = false;
  bool takes_none = false;  ///< known to have no parameters: "(void)"
};

/// As the program has it.
[[nodiscard]] Signature signature_of(const listing::ListingModel& model, const program::Function& f);
/// As the decompiler has it, whose types and parameters may be its own; without a name when its C
/// has none.
[[nodiscard]] Signature signature_of(const decomp::DecodedFunction& c);

enum class SignatureForm : std::uint8_t {
  AsC,        ///< int main(int argc, char **argv)
  NameFirst,  ///< main (int argc, char **argv) → int
};

/// Its text in the theme's colors. By name first the parameters' names are quiet: that's a header.
[[nodiscard]] std::vector<FunctionStrip::Piece> signature_pieces(const Signature& s, SignatureForm form);
/// Its text alone.
[[nodiscard]] QString signature_text(const Signature& s, SignatureForm form);
/// A prototype that's a text already, spaced the same way: "int main (int argc, char * * argv)",
/// as the editor gives it, is "int main(int argc, char **argv)".
[[nodiscard]] QString signature_text(const std::string& prototype);

/// A type as C writes it, a pointer's stars together ("char **"), where the program's display name
/// parts them ("char * *").
[[nodiscard]] QString type_text(std::string_view type);

}  // namespace geryon::ui

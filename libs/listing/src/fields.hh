#pragma once

#include <string_view>

#include "context.hh"

namespace geryon::listing {

/// A field factory (Ghidra's FieldFactory.getField): fills in the field's elements for what
/// the proxy stands for, or returns false when the field has nothing to show there.
using Factory = bool (*)(Context& c, const Proxy& p, Field& f);

/// The factory a format uses for a field name; null for fields Geryon doesn't make (yet),
/// and for spacers without text.
[[nodiscard]] Factory factory_for(Formats::Model model, std::string_view name);

// The factories, by file.
bool label_field(Context& c, const Proxy& p, Field& f);
bool xref_header_field(Context& c, const Proxy& p, Field& f);
bool xref_field(Context& c, const Proxy& p, Field& f);
bool plate_field(Context& c, const Proxy& p, Field& f);
bool pre_comment_field(Context& c, const Proxy& p, Field& f);
bool post_comment_field(Context& c, const Proxy& p, Field& f);
bool memory_block_start_field(Context& c, const Proxy& p, Field& f);
bool eol_comment_field(Context& c, const Proxy& p, Field& f);
bool source_map_field(Context& c, const Proxy& p, Field& f);
bool register_field(Context& c, const Proxy& p, Field& f);
bool register_transition_field(Context& c, const Proxy& p, Field& f);
bool stack_depth_field(Context& c, const Proxy& p, Field& f);
bool function_signature_field(Context& c, const Proxy& p, Field& f);
bool thunked_function_field(Context& c, const Proxy& p, Field& f);
bool call_fixup_field(Context& c, const Proxy& p, Field& f);
bool function_tags_field(Context& c, const Proxy& p, Field& f);
bool function_repeatable_comment_field(Context& c, const Proxy& p, Field& f);
bool function_purge_field(Context& c, const Proxy& p, Field& f);
bool signature_source_field(Context& c, const Proxy& p, Field& f);
bool assigned_variable_field(Context& c, const Proxy& p, Field& f);
bool variable_type_field(Context& c, const Proxy& p, Field& f);
bool variable_location_field(Context& c, const Proxy& p, Field& f);
bool variable_name_field(Context& c, const Proxy& p, Field& f);
bool variable_comment_field(Context& c, const Proxy& p, Field& f);
bool variable_xref_header_field(Context& c, const Proxy& p, Field& f);
bool variable_xref_field(Context& c, const Proxy& p, Field& f);

/// CommentUtils.parseTextForAnnotations: a comment line as shown, tabs expanded and its
/// annotations replaced by what they display.
[[nodiscard]] Element comment_element(const Context& c, const std::string& line, Style style);
/// CommentUtils.fixupAnnotations and sanitize, as SetCommentsCmd stores what the Comments
/// dialog sets: {@symbol <a name of one symbol>} becomes its address, {@variable <name>}
/// {@variable <its storage> <its function's entry>}; NULs go.
[[nodiscard]] std::string fixup_annotations(const Context& c, std::string_view raw, program::Address at);
/// StringUtilities.convertTabsToSpaces (tab size 8).
[[nodiscard]] std::string expand_tabs(const std::string& s);

/// Data.getMnemonicString.
[[nodiscard]] std::string data_mnemonic(const Context& c, const program::DefinedData& d);

}  // namespace geryon::listing

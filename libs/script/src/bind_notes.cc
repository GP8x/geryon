// A program's comments and bookmarks.

#include <algorithm>
#include <cctype>
#include <optional>
#include <regex>
#include <set>
#include <string>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"

namespace geryon::script::detail {

namespace {

constexpr const char* kKinds[] = {"eol", "pre", "post", "plate", "repeatable"};

[[nodiscard]] std::vector<PyComment> all_comments(const ViewPtr& view) {
  (void)view->live();
  std::vector<PyComment> out;
  for (program::Comment& c : unwrap(view->program->comments())) out.push_back({view, c.address, c.kind, std::move(c.text)});
  return out;
}

[[nodiscard]] std::vector<PyBookmark> all_bookmarks(const ViewPtr& view) {
  (void)view->live();
  std::vector<PyBookmark> out;
  for (program::Bookmark& b : unwrap(view->program->bookmarks())) out.push_back({view, b.address, std::move(b.type), std::move(b.category), std::move(b.comment)});
  return out;
}

// A comment's versions, newest first (Listing.getCommentHistory), as dicts.
[[nodiscard]] nb::list history_of(const ViewPtr& view, const program::Address& a, int kind) {
  (void)view->live();
  std::vector<program::CommentHistoryEntry> mine;
  for (program::CommentHistoryEntry& e : unwrap(view->program->comment_history())) {
    if (e.address == a && e.kind == kind && !e.absent) mine.push_back(std::move(e));
  }
  std::ranges::stable_sort(mine, std::greater{}, &program::CommentHistoryEntry::date);
  nb::list out;
  for (const program::CommentHistoryEntry& e : mine) {
    nb::dict d;
    d["user"] = e.user;
    d["date"] = e.date;
    d["text"] = e.text;
    out.append(d);
  }
  return out;
}

}  // namespace

int comment_kind(const std::string& name) {
  std::string lower(name);
  std::ranges::transform(lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  for (int i = 0; i < 5; ++i) {
    if (lower == kKinds[i]) return i;
  }
  throw nb::value_error(("a comment's kind is \"eol\", \"pre\", \"post\", \"plate\" or \"repeatable\", not \"" + name + "\"").c_str());
}

std::optional<std::string> comment_at(const ViewPtr& view, const program::Address& address, int kind) { return view->live().comment_at(address, kind); }

void bind_notes(nb::module_& m) {
  nb::class_<PyComment>(m, "Comment",
                        "A comment at an address, of one of Ghidra's five kinds.\n\n"
                        "    >>> for c in p.comments:\n"
                        "    ...     print(c.address, c.kind, c.text)")
      .def_prop_ro("address", [](const PyComment& c) { return PyAddress{c.view, c.address}; }, "Where it is.")
      .def_prop_ro("kind", [](const PyComment& c) { return std::string(kKinds[std::clamp(c.kind, 0, 4)]); }, "Its kind: ``'eol'``, ``'pre'``, ``'post'``, ``'plate'`` or ``'repeatable'``.")
      .def_prop_ro("text", [](const PyComment& c) { return c.text; }, "What it says.")
      .def_prop_ro("history", [](const PyComment& c) { return history_of(c.view, c.address, c.kind); },
                   "Its versions, newest first: ``{'user', 'date' (ms since 1970), 'text'}`` each.")
      .def("__repr__", [](const PyComment& c) { return "<Comment " + std::string(kKinds[std::clamp(c.kind, 0, 4)]) + " @ " + address_text(c.address) + ">"; });

  nb::class_<PyCommentSet>(m, "CommentSet",
                           "A program's comments, in address order.\n\n"
                           "    >>> p.comments.get(\"main+4\")                 # the end-of-line comment, or None\n"
                           "    >>> p.comments.get(fn, kind=\"plate\")\n"
                           "    >>> p.comments.at(0x401004)                  # {'eol': 'calls the helper'}")
      .def("__len__", [](const PyCommentSet& s) { return all_comments(s.view).size(); })
      .def("__iter__", [](const PyCommentSet& s) { return nb::iter(nb::cast(all_comments(s.view))); })
      .def(
          "get",
          [](const PyCommentSet& s, nb::handle address, const std::string& kind) { return comment_at(s.view, to_address(s.view, address), comment_kind(kind)); },
          nb::arg("address").none(), nb::arg("kind") = "eol", "The comment of a kind at an address, or None.")
      .def(
          "set",
          [](const PyCommentSet& s, nb::handle address, const std::optional<std::string>& text, const std::string& kind) {
            write_comment(s.view, to_address(s.view, address), comment_kind(kind), text);
          },
          nb::arg("address").none(), nb::arg("text").none(), nb::arg("kind") = "eol",
          "Sets the comment of a kind at an address; None clears it:\n"
          "``p.comments.set(\"main\", \"entry point\", kind=\"plate\")``.")
      .def(
          "search",
          [](const PyCommentSet& s, const std::string& pattern, const std::optional<std::vector<std::string>>& kinds, bool regex, bool case_sensitive) {
            std::set<int> wanted;
            if (kinds) {
              for (const std::string& k : *kinds) wanted.insert(comment_kind(k));
            }
            std::optional<std::regex> re;
            if (regex) {
              try {
                re.emplace(pattern, case_sensitive ? std::regex::ECMAScript : std::regex::ECMAScript | std::regex::icase);
              } catch (const std::regex_error& e) {
                throw nb::value_error((std::string("not a regular expression: ") + e.what()).c_str());
              }
            }
            const auto lower = [](std::string text) {
              std::ranges::transform(text, text.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
              return text;
            };
            const std::string needle = case_sensitive ? pattern : lower(pattern);
            std::vector<PyComment> out;
            for (PyComment& c : all_comments(s.view)) {
              if (!wanted.empty() && !wanted.contains(c.kind)) continue;
              const bool hit = re ? std::regex_search(c.text, *re) : (case_sensitive ? c.text : lower(c.text)).find(needle) != std::string::npos;
              if (hit) out.push_back(std::move(c));
            }
            return out;
          },
          nb::arg("pattern"), nb::kw_only(), nb::arg("kinds") = nb::none(), nb::arg("regex") = false, nb::arg("case_sensitive") = false,
          "The comments whose text has ``pattern`` (a regular expression with ``regex``), of the\n"
          "``kinds`` given (all five if none), in address order.")
      .def(
          "history",
          [](const PyCommentSet& s, nb::handle address, const std::string& kind) { return history_of(s.view, to_address(s.view, address), comment_kind(kind)); },
          nb::arg("address").none(), nb::arg("kind") = "eol", "The versions of a comment, newest first, as :attr:`Comment.history` gives them.")
      .def(
          "at",
          [](const PyCommentSet& s, nb::handle address) {
            const program::Address a = to_address(s.view, address);
            nb::dict out;
            for (int kind = 0; kind < 5; ++kind) {
              if (auto text = comment_at(s.view, a, kind)) out[kKinds[kind]] = *text;
            }
            return out;
          },
          nb::arg("address").none(), "Every comment at an address, by kind.");

  nb::class_<PyBookmark>(m, "Bookmark",
                         "A bookmark.\n\n"
                         "    >>> for b in p.bookmarks:\n"
                         "    ...     print(b.address, b.type, b.category, b.comment)")
      .def_prop_ro("address", [](const PyBookmark& b) { return PyAddress{b.view, b.address}; }, "Where it is.")
      .def_prop_ro("type", [](const PyBookmark& b) { return b.type; }, "Its type: ``'Note'``, ``'Analysis'``, ``'Error'`` …")
      .def_prop_ro("category", [](const PyBookmark& b) { return b.category; }, "Its category.")
      .def_prop_ro("comment", [](const PyBookmark& b) { return b.comment; }, "What it says.")
      .def("__repr__", [](const PyBookmark& b) { return "<Bookmark " + b.type + " @ " + address_text(b.address) + ">"; });

  nb::class_<PyBookmarkSet>(m, "BookmarkSet",
                            "A program's bookmarks.\n\n"
                            "    >>> [b.comment for b in p.bookmarks if b.type == \"Note\"]\n"
                            "    >>> p.bookmarks.at(\"main\")")
      .def("__len__", [](const PyBookmarkSet& s) { return all_bookmarks(s.view).size(); })
      .def("__iter__", [](const PyBookmarkSet& s) { return nb::iter(nb::cast(all_bookmarks(s.view))); })
      .def(
          "add",
          [](const PyBookmarkSet& s, nb::handle address, const std::string& comment, const std::string& type, const std::string& category) {
            (void)write(s.view, "bookmark",
                        {{"address", address_field(to_address(s.view, address))}, {"type", text_field(type)}, {"category", text_field(category)}, {"comment", text_field(comment)}});
          },
          nb::arg("address").none(), nb::arg("comment") = "", nb::arg("type") = "Note", nb::arg("category") = "",
          "Sets a bookmark at an address: ``p.bookmarks.add(fn, \"look again\")``. One of the\n"
          "same type and category there is replaced.")
      .def(
          "remove",
          [](const PyBookmarkSet& s, nb::handle address, const std::string& type, const std::string& category) {
            (void)write(s.view, "remove_bookmark", {{"address", address_field(to_address(s.view, address))}, {"type", text_field(type)}, {"category", text_field(category)}});
          },
          nb::arg("address").none(), nb::arg("type") = "Note", nb::arg("category") = "", "Removes the bookmark of a type and category at an address.")
      .def(
          "at",
          [](const PyBookmarkSet& s, nb::handle address) {
            const program::Address a = to_address(s.view, address);
            std::vector<PyBookmark> out;
            for (PyBookmark& b : all_bookmarks(s.view)) {
              if (b.address == a) out.push_back(std::move(b));
            }
            return out;
          },
          nb::arg("address").none(), "The bookmarks at an address.");
}

}  // namespace geryon::script::detail

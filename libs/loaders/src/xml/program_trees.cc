// ProgramTreeXmlMgr: PROGRAM_TREES' trees, each a new tree (named "(k)" on where its name
// is taken) built from its folders and fragments as Java's calls build it. Each tree this makes is
// modeled here as well, so that what ModuleDB would throw (a duplicate name, a circular link, a
// fragment not empty) is known before the item that would throw it.

#include <algorithm>
#include <map>

#include "sections.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

JavaError npe(std::string message) { return JavaError("java.lang.NullPointerException", std::move(message)); }

const std::string& name_of(const Event* e) {
  if (e == nullptr) throw npe("Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
  return e->name;
}

/// One tree as ModuleManager keeps it: its groups by name (unique in a tree, the root's included),
/// each module's children in order, and which fragment holds each address of memory.
struct Tree {
  struct Group {
    bool module = false;
    std::vector<std::string> children;  ///< a module's, in ORDER
    std::vector<std::string> parents;
  };
  std::string name;
  std::string root;
  std::map<std::string, Group> groups;
  /// By space: each range's first address, its last and its fragment.
  std::map<std::string, std::map<std::uint64_t, std::pair<std::uint64_t, std::string>>> owner;

  [[nodiscard]] const Group* find(const std::string& n) const {
    const auto it = groups.find(n);
    return it == groups.end() ? nullptr : &it->second;
  }
  void add(const std::string& child, const std::string& parent, bool module) {
    Group& g = groups[child];
    g.module = module;
    g.parents.push_back(parent);
    groups[parent].children.push_back(child);
  }
  void link(const std::string& child, const std::string& parent) {
    groups[child].parents.push_back(parent);
    groups[parent].children.push_back(child);
  }
  void unlink(const std::string& child, const std::string& parent) {
    auto& kids = groups[parent].children;
    kids.erase(std::ranges::find(kids, child));
    auto& up = groups[child].parents;
    up.erase(std::ranges::find(up, parent));
    if (up.empty()) groups.erase(child);
  }
  /// The range [first, last] of a space made the fragment's, whoever had it (RangeMap.paint).
  void paint(const std::string& space, std::uint64_t first, std::uint64_t last, const std::string& fragment) {
    auto& ranges = owner[space];
    std::vector<std::pair<std::uint64_t, std::pair<std::uint64_t, std::string>>> kept;
    for (auto it = ranges.begin(); it != ranges.end();) {
      const std::uint64_t a = it->first, b = it->second.first;
      if (b < first || a > last) {
        ++it;
        continue;
      }
      if (a < first) kept.push_back({a, {first - 1, it->second.second}});
      if (b > last) kept.push_back({last + 1, {b, it->second.second}});
      it = ranges.erase(it);
    }
    for (auto& k : kept) ranges.insert(std::move(k));
    ranges[first] = {last, fragment};
  }
  [[nodiscard]] bool empty(const std::string& fragment) const {
    for (const auto& [space, ranges] : owner) {
      for (const auto& [first, v] : ranges) {
        if (v.second == fragment) return false;
      }
    }
    return true;
  }
  /// ModuleManager.isDescendant(parent, module): whether `parent` is somewhere under `module`.
  [[nodiscard]] bool under(const std::string& parent, const std::string& module) const {
    std::vector<std::string> pending{module};
    std::vector<std::string> seen;
    while (!pending.empty()) {
      const std::string at = pending.back();
      pending.pop_back();
      if (std::ranges::find(seen, at) != seen.end()) continue;
      seen.push_back(at);
      const Group* g = find(at);
      if (g == nullptr) continue;
      for (const std::string& child : g->children) {
        if (child == parent) return true;
        pending.push_back(child);
      }
    }
    return false;
  }
};

/// One PROGRAM_TREES element's manager: its trees, and the module stack, which a tree's end
/// never pops.
struct Trees {
  Context& ctx;
  std::vector<Tree> trees;
  std::vector<std::pair<std::size_t, std::string>> stack;  ///< (tree, module)
  std::size_t current = 0;
  std::vector<std::string> fragment_names;

  /// The module stack's top, as ModuleDB: the tree it's in and its name (none for the root).
  [[nodiscard]] std::pair<Tree*, std::optional<std::string>> top() {
    if (stack.empty()) throw JavaError("java.util.EmptyStackException", "");
    Tree& t = trees[stack.back().first];
    const std::string& name = stack.back().second;
    return {&t, name == t.root ? std::nullopt : std::optional(name)};
  }
  [[nodiscard]] const std::string& top_name() const { return stack.back().second; }

  Value::Object fields(const Tree& t, const std::string& name, const char* parent_key, const std::optional<std::string>& parent) const {
    Value::Object f{{"name", Value::text(name)}, {"tree", Value::text(t.name)}};
    if (parent) f.emplace_back(parent_key, Value::text(*parent));
    return f;
  }

  void must(std::string op, Value::Object f) {
    if (auto r = ctx.try_apply(std::move(op), std::move(f)); !r) throw JavaError("java.lang.IllegalArgumentException", r.error().message);
  }

  /// TreeManager.createRootModule: the tree, its root named for the program, and a fragment for
  /// each block in address order (ModuleManager.addMemoryBlock).
  void create(const std::string& wanted) {
    std::string name = wanted;
    for (int k = 1;; ++k) {
      auto r = ctx.try_apply("tree_create", {{"name", Value::text(name)}});
      if (r) break;
      if (!r.error().message.starts_with("Root module named")) throw JavaError("java.lang.IllegalArgumentException", r.error().message);
      name = wanted + "(" + std::to_string(k) + ")";
    }
    Tree t;
    t.name = name;
    t.root = ctx.program_name;
    t.groups[t.root].module = true;
    for (const BlockInfo& b : ctx.sink.blocks()) {
      std::string fragment = b.name;
      if (const Tree::Group* g = t.find(fragment); g == nullptr || g->module) {
        for (int k = 1; t.find(fragment) != nullptr; ++k) fragment = b.name + "." + std::to_string(k);
        t.add(fragment, t.root, false);
      }
      if (b.length > 0) t.paint(b.start.space, b.start.offset, b.start.offset + b.length - 1, fragment);
    }
    current = trees.size();
    trees.push_back(std::move(t));
    stack.emplace_back(current, trees[current].root);
  }

  /// processModule: a module made in the stack's top, or one of that name linked under it.
  void module(const Event& e) {
    const std::string* name = e.attribute("NAME");
    auto [parent_tree, parent] = top();
    try {
      if (name == nullptr) throw npe("Cannot invoke \"String.equals(Object)\" because \"name\" is null");
      Tree& t = *parent_tree;
      if (t.find(*name) == nullptr) {
        must("module_create", fields(t, *name, "parent", parent));
        t.add(*name, top_name(), true);
      } else {
        // DuplicateNameException: listing.getModule(treeName, name), then parent.add(it).
        const Tree::Group* g = trees[current].find(*name);
        if (g == nullptr || !g->module) throw npe("Cannot invoke \"ghidra.program.database.module.ModuleDB.getKey()\" because \"moduleDB\" is null");
        const Tree::Group* p = t.find(top_name());
        if (p != nullptr && std::ranges::find(p->children, *name) != p->children.end()) {
          throw JavaError("ghidra.program.model.listing.DuplicateGroupException", *name + " already exists a child of " + top_name());
        }
        if (t.under(top_name(), *name)) {
          throw JavaError("ghidra.program.model.listing.CircularDependencyException", top_name() + " is already a descendant of " + *name);
        }
        must("group_link", fields(t, *name, "parent", parent));
        t.link(*name, top_name());
      }
      stack.emplace_back(static_cast<std::size_t>(parent_tree - trees.data()), *name);
    } catch (const JavaError& ex) {
      ctx.log.append_exception(ex);
      (void)ctx.parser->discard_subtree(e);
    }
  }

  /// processFragment: a fragment made in the stack's top (or one of that name linked under it),
  /// then its ranges moved into it.
  void fragment(const Event& e) {
    const std::string* name = e.attribute("NAME");
    if (name != nullptr && std::ranges::find(fragment_names, *name) == fragment_names.end()) fragment_names.push_back(*name);
    auto [parent_tree, parent] = top();
    Tree& t = *parent_tree;
    if (name == nullptr) throw npe("Cannot invoke \"String.equals(Object)\" because \"name\" is null");
    if (t.find(*name) == nullptr) {
      must("fragment_create", fields(t, *name, "module", parent));
      t.add(*name, top_name(), false);
    } else {
      // DuplicateNameException: listing.getFragment(treeName, name), then parent.add(it), where
      // its being a child already (DuplicateGroupException) is ignored.
      const Tree::Group* g = trees[current].find(*name);
      if (g == nullptr || g->module) throw npe("Cannot invoke \"ghidra.program.database.module.FragmentDB.getKey()\" because \"frag\" is null");
      const Tree::Group* p = t.find(top_name());
      if (p == nullptr || std::ranges::find(p->children, *name) == p->children.end()) {
        must("group_link", fields(t, *name, "parent", parent));
        t.link(*name, top_name());
      }
    }
    try {
      ranges(t, *name);
    } catch (const JavaError& ex) {
      if (ex.type == "ghidra.util.exception.NotFoundException") {
        ctx.log.append(ex.what());
      } else {
        ctx.log.append_exception(ex);
      }
      (void)ctx.parser->discard_subtree(e);
    }
  }

  /// processFragmentRange: each ADDRESS_RANGE moved into the fragment (ProgramFragment.move).
  void ranges(Tree& t, const std::string& fragment) {
    PullParser& parser = *ctx.parser;
    const Event* e = parser.next();
    while (name_of(e) == "ADDRESS_RANGE") {
      if (e->start) {
        const std::string* start_text = e->attribute("START");
        const std::string* end_text = e->attribute("END");
        const auto start = ctx.addresses.parse(start_text);
        const auto end = ctx.addresses.parse(end_text);
        if (!start || !end) {
          throw JavaError("ghidra.program.model.address.AddressFormatException", "Incompatible Fragment Address Range: [" + (start_text ? *start_text : "null") + "," +
                                                                                       (end_text ? *end_text : "null") + "]");
        }
        move(t, fragment, *start, *end);
      }
      e = parser.next();
    }
  }

  /// ModuleManager.move: the range must be memory's; what other fragments hold of it moves.
  void move(Tree& t, const std::string& fragment, const XmlAddress& first, const XmlAddress& last) {
    if (first.space != last.space) {
      throw JavaError("java.lang.IllegalArgumentException", "Start and end addresses must be in same address space!  Start " + first.str() + "   end = " + last.str());
    }
    if (first.offset > last.offset) {
      throw JavaError("java.lang.IllegalArgumentException", "Start address must be less than or equal to end address:  Start " + first.str() + "   end = " + last.str());
    }
    // Memory.contains: every address in a block.
    std::uint64_t at = first.offset;
    bool covered = false;
    for (bool progress = true; progress;) {
      progress = false;
      for (const BlockInfo& b : ctx.sink.blocks()) {
        if (b.start.space != first.space->name || !b.contains({b.start.space, at})) continue;
        const std::uint64_t end = b.start.offset + b.length - 1;
        if (end >= last.offset) {
          covered = true;
        } else {
          at = end + 1;
          progress = true;
        }
        break;
      }
      if (covered) break;
    }
    if (!covered) {
      throw JavaError("ghidra.util.exception.NotFoundException", "Address range for " + first.str() + ", " + last.str() + " is not contained in memory");
    }
    must("fragment_move_into", {{"name", Value::text(fragment)}, {"address", Value::text(first.item())}, {"end", Value::text(last.item())}, {"tree", Value::text(t.name)}});
    t.paint(first.space->name, first.offset, last.offset, fragment);
  }

  /// removeEmptyFragments: a fragment the XML didn't name goes from each module it's under, unless
  /// it's the last one and it holds something (NotEmptyException's warning).
  void remove_empty(Tree& t, const std::string& module) {
    const Tree::Group* m = t.find(module);
    if (m == nullptr) return;
    const std::vector<std::string> children = m->children;
    for (const std::string& child : children) {
      const Tree::Group* g = t.find(child);
      if (g == nullptr) continue;
      if (g->module) {
        remove_empty(t, child);
        continue;
      }
      if (std::ranges::find(fragment_names, child) != fragment_names.end()) continue;
      if (g->parents.size() == 1 && !t.empty(child)) {
        ctx.log.append("Warning: Extra Program Tree fragment '" + child + "' did not exist in imported XML file");
        continue;
      }
      Value::Object f{{"name", Value::text(child)}, {"tree", Value::text(t.name)}};
      if (module != t.root) f.emplace_back("parent", Value::text(module));
      must("group_remove", std::move(f));
      t.unlink(child, module);
    }
  }

  /// processTree: the tree made, then what's in it, to the first event that's not a folder or a
  /// fragment (its end, consumed); what goes wrong drops the rest of it.
  void tree(const Event& e) {
    const std::string* name = e.attribute("NAME");
    fragment_names.clear();
    try {
      if (name == nullptr) throw npe("Cannot invoke \"String.equals(Object)\" because \"treeName\" is null");
      create(*name);
      PullParser& parser = *ctx.parser;
      const Event* next = parser.next();
      while (true) {
        const std::string& n = name_of(next);
        if (n == "FRAGMENT") {
          if (next->start) fragment(*next);
        } else if (n == "MODULE" || n == "FOLDER") {
          if (next->start) {
            module(*next);
          } else {
            if (stack.empty()) throw JavaError("java.util.EmptyStackException", "");
            stack.pop_back();
          }
        } else {
          break;
        }
        next = parser.next();
      }
      remove_empty(trees[current], trees[current].root);
    } catch (const JavaError& ex) {
      ctx.log.append_exception(ex);
      (void)ctx.parser->discard_subtree(e);
    }
  }
};

}  // namespace

void read_program_trees(Context& ctx) {
  // The default tree a new program has goes (there's none by now on a fresh import).
  if (!ctx.options.add_to) (void)ctx.try_apply("tree_remove", {{"name", Value::text("Program Tree")}});
  PullParser& parser = *ctx.parser;
  const Event& start = parser.start({"PROGRAM_TREES"});
  Trees trees{ctx, {}, {}, 0, {}};
  while (true) {
    const Event* next = parser.peek();
    if (next == nullptr) throw npe("Cannot invoke \"ghidra.xml.XmlElement.isStart()\" because the return value of \"ghidra.xml.XmlPullParser.peek()\" is null");
    if (!next->start) break;
    const Event* e = nullptr;
    try {
      e = parser.next();
      trees.tree(*e);
    } catch (const JavaError& ex) {
      ctx.log.append_exception(ex);
      if (e == nullptr) throw npe("Cannot invoke \"ghidra.xml.XmlElement.isStart()\" because \"element\" is null");
      (void)parser.discard_subtree(*e);
    }
  }
  (void)parser.end(start);
}

}  // namespace geryon::loaders::xml

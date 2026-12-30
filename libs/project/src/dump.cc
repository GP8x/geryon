#include "geryon/project/dump.hh"

#include <functional>

#include "geryon/base/json_line.hh"

namespace geryon::project {

namespace {

void opt_str(JsonLine& l, const std::optional<std::string>& s) {
  if (s) {
    l.str(*s);
  } else {
    l.raw("null");
  }
}

int dump_fs(JsonLine& l, std::string_view name, const LocalFileSystem& lfs) {
  int errors = 0;
  l.raw("{").key("t").str("fs").key("fs").str(name).key("kind").str(fs_kind_name(lfs.kind())).raw("}");
  l.end();
  std::function<void(const std::string&, int)> folder = [&](const std::string& path, int depth) {
    l.raw("{").key("t").str("fsfolder").key("fs").str(name).key("path").str(path).raw("}");
    l.end();
    auto report = [&](const Error& e) {
      ++errors;
      l.raw("{").key("t").str("error").key("fs").str(name).key("message").str(e.message).raw("}");
      l.end();
    };
    auto items = lfs.item_names(path);
    if (!items) return report(items.error());
    for (const auto& item_name : *items) {
      auto it = lfs.item(path, item_name);
      if (!it) {
        if (it.error().code != Errc::NotFound) report(it.error());  // no storage: dropped, as Java does
        continue;
      }
      l.raw("{").key("t").str("item").key("fs").str(name).key("path").str(join_path(path, item_name));
      l.key("kind").str(item_kind_name(it->kind)).key("file_id");
      opt_str(l, it->file_id);
      l.key("content_type").str(it->content_type).key("content_type_version").num(it->content_type_version);
      l.key("read_only").boolean(it->read_only).key("version").num(it->version);
      l.key("checkout_id").num(it->checkout_id).key("checkout_version").num(it->checkout_version);
      l.key("local_checkout_version").num(it->local_checkout_version).key("length").num(it->length);
      if (it->kind == ItemKind::Link) {
        l.key("text");
        opt_str(l, it->text);
      }
      l.raw("}");
      l.end();
    }
    auto subs = lfs.folder_names(path);
    if (!subs) return report(subs.error());
    if (depth > 256) return report(Error{Errc::Parse, "folders nested too deeply"});
    for (const auto& s : *subs) folder(join_path(path, s), depth + 1);
  };
  folder("/", 0);
  return errors;
}

}  // namespace

int dump_jsonl(const Project& project, std::FILE* out) {
  int errors = 0;
  JsonLine l(out);
  l.raw("{").key("t").str("project").key("name").str(project.locator().name).raw("}");
  l.end();
  for (const char* name : {"idata", "versioned", "user"}) {
    if (const LocalFileSystem* lfs = project.file_system(name)) errors += dump_fs(l, name, *lfs);
  }
  auto r = project.walk([&](std::string_view folder, const std::vector<FileEntry>& files) {
    l.raw("{").key("t").str("folder").key("path").str(folder).raw("}");
    l.end();
    for (const FileEntry& f : files) {
      l.raw("{").key("t").str("file").key("path").str(f.path).key("content_type").str(f.item.content_type);
      l.key("file_id");
      opt_str(l, f.item.file_id);
      l.key("read_only").boolean(f.item.read_only).key("versioned").boolean(f.versioned);
      l.key("version").num(f.item.version).key("latest_version").num(f.latest_version);
      l.key("checked_out").boolean(f.item.checkout_id != -1).key("length").num(f.item.length);
      if (f.link) {
        l.key("link").raw("{").key("path").str(f.link->path).key("folder").boolean(f.link->folder);
        l.key("external").boolean(f.link->external).raw("}");
      }
      l.raw("}");
      l.end();
    }
  });
  if (!r) {
    ++errors;
    l.raw("{").key("t").str("error").key("message").str(r.error().message).raw("}");
    l.end();
  }
  return errors;
}

}  // namespace geryon::project

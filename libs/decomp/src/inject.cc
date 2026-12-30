#include "geryon/decomp/inject.hh"

#include <algorithm>

#include "geryon/decomp/computed.hh"

#include "geryon/lang/language.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/program.hh"

namespace geryon::decomp {

namespace {

constexpr std::uint64_t kInjectOffset = 0x200;  // UniqueLayout.INJECT

using lang::XmlNode;
using Inject = Queries::Inject;

const XmlNode* child(const XmlNode& node, std::string_view name) {
  auto it = std::ranges::find_if(node.children, [&](const XmlNode& c) { return c.name == name; });
  return it != node.children.end() ? &*it : nullptr;
}

/// SpecXmlUtils.decodeInt, of a number that's there or 0.
int number(const XmlNode& node, std::string_view key) {
  const std::string* text = node.attr(key);
  return text != nullptr ? static_cast<int>(std::strtol(text->c_str(), nullptr, 0)) : 0;
}

std::string trimmed(std::string_view text) {
  const auto first = text.find_first_not_of(" \t\r\n");
  if (first == std::string_view::npos) return {};
  return std::string(text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1));
}

}  // namespace

Result<InjectLibrary> InjectLibrary::load(const program::Program& program, const lang::SleighDisassembler& sleigh) {
  InjectLibrary out;
  std::uint64_t unique = sleigh.unique_base() + kInjectOffset;
  out.computed_unique_base_ = unique;
  unique += ComputedPayloads::unique_span(program);
  // InjectPayloadSleigh.restoreXml, then registerInject.
  const auto add = [&](Inject kind, std::string name, const XmlNode& pcode) {
    Payload payload;
    payload.param_shift = number(pcode, "paramshift");
    std::vector<std::string> operands;
    const XmlNode* body = nullptr;
    for (const XmlNode& c : pcode.children) {
      if (c.name == "body") {
        body = &c;
        break;
      }
      (c.name == "input" ? payload.inputs : payload.outputs).push_back({c.attr("name") != nullptr ? *c.attr("name") : std::string(), number(c, "size")});
    }
    for (const Parameter& p : payload.inputs) operands.push_back(p.name);
    for (const Parameter& p : payload.outputs) operands.push_back(p.name);
    const std::string text = body != nullptr ? trimmed(body->text) : std::string();
    if (!text.empty()) {
      auto compiled = sleigh.compile_snippet(text, operands, unique);
      if (compiled) {
        payload.snippet = *compiled;
        payload.falls_through = sleigh.snippet_falls_through(*compiled);
      } else {
        payload.error = compiled.error().message;
      }
    }
    out.payloads_.insert_or_assign({kind, std::move(name)}, std::move(payload));
  };
  const auto segment = [&](const XmlNode& section) {
    const std::string* op = section.attr("userop");
    if (const XmlNode* pcode = child(section, "pcode")) add(Inject::Executable, (op != nullptr ? *op : std::string("segment")) + "_pcode", *pcode);
  };
  // Those of the language first (SleighLanguage.getAdditionalInject): segments and jump assists.
  auto pspec = lang::read_xml(program.language().processor_spec);
  if (!pspec) return std::unexpected(pspec.error());
  for (const XmlNode& section : pspec->children) {
    if (section.name == "segmentop") segment(section);
    if (section.name != "jumpassist") continue;
    const std::string base = section.attr("name") != nullptr ? *section.attr("name") : std::string();
    for (const XmlNode& pcode : section.children) {
      const char first = pcode.name.empty() ? 'd' : pcode.name.front();
      add(Inject::Executable, base + (first == 'c' ? "_index2case" : first == 'a' ? "_index2addr" : first == 's' ? "_calcsize" : "_defaultaddr"), pcode);
    }
  }
  const auto& specs = program.language().compiler_specs;
  const auto spec = std::ranges::find_if(specs, [&](const lang::CompilerSpecRef& c) { return c.id == program.compiler_spec_id(); });
  if (spec == specs.end()) return fail(Errc::NotFound, "no compiler spec " + program.compiler_spec_id());
  auto cspec = lang::read_xml(spec->spec_file);
  if (!cspec) return std::unexpected(cspec.error());
  const auto named = [](const XmlNode& node, std::string_view key) { return node.attr(key) != nullptr ? *node.attr(key) : std::string(); };
  const auto prototype = [&](const XmlNode& proto) {
    for (const XmlNode& c : proto.children) {
      if (c.name != "pcode") continue;
      const bool entry = named(c, "inject") == "uponentry";
      add(Inject::CallMechanism, named(proto, "name") + (entry ? "@@inject_uponentry" : "@@inject_uponreturn"), c);
    }
  };
  std::vector<XmlNode> sections = std::move(cspec->children);
  for (XmlNode& extension : program.compiler_spec_extensions()) sections.push_back(std::move(extension));  // registerProgramInject
  for (const XmlNode& section : sections) {
    if (section.name == "callfixup") {
      if (const XmlNode* pcode = child(section, "pcode")) add(Inject::CallFixup, named(section, "name"), *pcode);
      for (const XmlNode& target : section.children) {
        if (target.name == "target") out.call_fixup_targets_[named(target, "name")] = named(section, "name");
      }
    } else if (section.name == "callotherfixup") {
      if (const XmlNode* pcode = child(section, "pcode")) add(Inject::CallOtherFixup, named(section, "targetop"), *pcode);
    } else if (section.name == "segmentop") {
      segment(section);
    } else if (section.name == "default_proto") {
      for (const XmlNode& proto : section.children) prototype(proto);
    } else if (section.name == "prototype") {
      prototype(section);
    }
  }
  return out;
}

const InjectLibrary::Payload* InjectLibrary::find(Inject kind, const std::string& name) const {
  auto it = payloads_.find({kind, name});
  return it != payloads_.end() ? &it->second : nullptr;
}

}  // namespace geryon::decomp

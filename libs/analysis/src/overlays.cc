#include "geryon/analysis/overlays.hh"

#include <algorithm>
#include <cmath>

#include "geryon/program/functions.hh"

namespace geryon::analysis::overlays {

using program::Address;

double Layer::scale() const {
  if (max_value > 0) return max_value;
  if (!scale_) {
    double most = 0;
    for (const auto& [first, value] : values) most = std::max(most, value.second);
    for (const auto& [entry, value] : function_values) most = std::max(most, value);
    scale_ = most;
  }
  return *scale_;
}

double Layer::strength_of(double value) const {
  const double top = scale();
  if (!(value > 0) || !(top > 0)) return 0;
  const double share = log_scale ? std::log1p(value) / std::log1p(top) : value / top;
  return std::clamp(share, 0.0, 1.0);
}

double Layer::strength(Address first, Address last) const {
  if (!addresses.empty() && addresses.intersects(first, last)) return 1;
  if (values.empty()) return 0;
  // The range before `first` may reach into it, then those starting in [first, last].
  double best = 0;
  auto it = values.upper_bound(first);
  if (it != values.begin()) {
    const auto before = std::prev(it);
    if (before->first.space == first.space && !(before->second.first < first)) best = strength_of(before->second.second);
  }
  for (; it != values.end() && !(last < it->first); ++it) best = std::max(best, strength_of(it->second.second));
  return best;
}

double Layer::function_strength(const program::Function& f) const {
  if (const auto it = function_values.find(f.entry); it != function_values.end()) return strength_of(it->second);
  double best = 0;
  for (const auto& [first, last] : f.body) best = std::max(best, strength(first, last));
  return best;
}

std::optional<double> Layer::value_at(Address a) const {
  auto it = values.upper_bound(a);
  if (it == values.begin()) return std::nullopt;
  --it;
  if (it->first.space != a.space || it->second.first < a) return std::nullopt;
  return it->second.second;
}

Layer& Stack::put(Layer layer) {
  ++generation_;
  layer.scale_.reset();
  for (Layer& l : layers_) {
    if (l.id == layer.id) {
      layer.revision = std::max(layer.revision, l.revision + 1);
      l = std::move(layer);
      return l;
    }
  }
  layers_.push_back(std::move(layer));
  return layers_.back();
}

bool Stack::remove(std::string_view id) {
  const auto it = std::ranges::find(layers_, id, &Layer::id);
  if (it == layers_.end()) return false;
  layers_.erase(it);
  ++generation_;
  return true;
}

Layer* Stack::find(std::string_view id) {
  const auto it = std::ranges::find(layers_, id, &Layer::id);
  return it == layers_.end() ? nullptr : &*it;
}

const Layer* Stack::find(std::string_view id) const { return const_cast<Stack*>(this)->find(id); }

void Stack::touched(Layer& layer) {
  layer.scale_.reset();
  ++layer.revision;
  ++generation_;
}

std::vector<const Layer*> Stack::ordered(bool all) const {
  std::vector<const Layer*> out;
  for (const Layer& l : layers_) {
    if (all || l.on) out.push_back(&l);
  }
  std::ranges::stable_sort(out, {}, &Layer::order);
  return out;
}

std::vector<Stack::Mark> Stack::marks(Address first, Address last, const std::vector<std::string>& skip) const {
  std::vector<Mark> out;
  for (const Layer* l : ordered()) {
    if (std::ranges::find(skip, l->id) != skip.end()) continue;
    if (const double s = l->strength(first, last); s > 0) out.push_back({l, s});
  }
  return out;
}

std::vector<Stack::Mark> Stack::function_marks(const program::Function& f, const std::vector<std::string>& skip) const {
  std::vector<Mark> out;
  for (const Layer* l : ordered()) {
    if (std::ranges::find(skip, l->id) != skip.end()) continue;
    if (const double s = l->function_strength(f); s > 0) out.push_back({l, s});
  }
  return out;
}

bool Stack::move(std::string_view id, int by) {
  std::vector<const Layer*> all = ordered(true);
  const auto it = std::ranges::find(all, id, &Layer::id);
  if (it == all.end() || by == 0) return false;
  const auto from = it - all.begin();
  const auto to = std::clamp<std::ptrdiff_t>(from + by, 0, static_cast<std::ptrdiff_t>(all.size()) - 1);
  if (to == from) return false;
  const Layer* moving = all[static_cast<std::size_t>(from)];
  all.erase(all.begin() + from);
  all.insert(all.begin() + to, moving);
  for (std::size_t i = 0; i < all.size(); ++i) const_cast<Layer*>(all[i])->order = static_cast<int>(10 * (i + 1));
  ++generation_;
  return true;
}

}  // namespace geryon::analysis::overlays

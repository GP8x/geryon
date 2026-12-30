#include "geryon/ui/view_rows.hh"

#include <algorithm>
#include <cmath>
#include <utility>

namespace geryon::ui {

int zone_rows(const Zone& zone, double line_height) {
  if (zone.rows > 0) return zone.rows;
  if (zone.widget == nullptr || line_height <= 0) return 1;
  const int need = std::max({zone.widget->sizeHint().height(), zone.widget->minimumSizeHint().height(), zone.widget->minimumHeight()});
  return std::max(1, static_cast<int>(std::ceil(need / line_height)));
}

void ViewRows::hide(int id, int first, int last, QString summary) {
  if (last < first) std::swap(first, last);
  runs_[id] = Run{first, last, std::move(summary)};
}

bool ViewRows::show(int id) { return runs_.erase(id) > 0; }

void ViewRows::add_zone(int id, int after, Zone zone) {
  if (zones_.contains(id)) std::erase(order_, id);
  zones_[id] = Placed{after, std::move(zone)};
  order_.push_back(id);
}

bool ViewRows::remove_zone(int id, QPointer<QWidget>* widget) {
  const auto it = zones_.find(id);
  if (it == zones_.end()) return false;
  if (widget != nullptr) *widget = it->second.zone.widget;
  zones_.erase(it);
  std::erase(order_, id);
  return true;
}

void ViewRows::move_lines(const std::function<int(int)>& first, const std::function<int(int)>& last) {
  for (auto& [id, run] : runs_) {
    run.first = first(run.first);
    run.last = last(run.last);
  }
  for (auto& [id, placed] : zones_) {
    if (placed.after >= 0) placed.after = last(placed.after);
  }
}

bool ViewRows::set_zone_rows(int id, int rows) {
  const auto it = zones_.find(id);
  if (it == zones_.end()) return false;
  it->second.zone.rows = rows;
  return true;
}

const Zone* ViewRows::zone(int id) const {
  const auto it = zones_.find(id);
  return it != zones_.end() ? &it->second.zone : nullptr;
}

std::vector<int> ViewRows::hiding(int line) const {
  std::vector<std::pair<std::pair<int, int>, int>> found;  // (first, -length), id
  for (const auto& [id, run] : runs_) {
    if (line >= run.first && line <= run.last) found.push_back({{run.first, run.first - run.last}, id});
  }
  std::ranges::sort(found);
  std::vector<int> out;
  for (const auto& f : found) out.push_back(f.second);
  return out;
}

std::vector<ViewRow> ViewRows::rows(int lines, const std::function<int(const Zone&)>& rows_of) const {
  std::vector<ViewRow> out;
  if (lines <= 0 && zones_.empty()) return out;
  out.reserve(static_cast<std::size_t>(std::max(0, lines)) + zones_.size());
  // Each line's run: the one whose stretch it is in, by where stretches start.
  std::vector<std::pair<std::pair<int, int>, int>> starts;  // (first, -last), id: the longest first
  for (const auto& [id, run] : runs_) {
    if (run.first < lines) starts.push_back({{run.first, -run.last}, id});
  }
  std::ranges::sort(starts);
  // The zones by the line they follow, in the order added.
  std::map<int, std::vector<int>> after;
  for (const int id : order_) {
    const Placed& z = zones_.at(id);
    after[std::clamp(z.after, -1, std::max(-1, lines - 1))].push_back(id);
  }
  const auto zones_after = [&](int line) {
    const auto it = after.find(line);
    if (it == after.end()) return;
    for (const int id : it->second) {
      const Zone& z = zones_.at(id).zone;
      int n = z.rows;
      if (n <= 0) n = rows_of ? rows_of(z) : 1;
      n = std::max(1, n);
      for (int part = 0; part < n; ++part) out.push_back(ViewRow{ViewRow::Kind::Zone, line, id, part});
    }
  };
  zones_after(-1);
  std::size_t next = 0;
  int line = 0;
  while (line < lines) {
    while (next < starts.size() && starts[next].first.first < line) ++next;  // started inside a stretch
    if (next < starts.size() && starts[next].first.first == line) {
      // A stretch: this run and every run that starts or reaches into it before it ends.
      const int id = starts[next].second;
      int end = runs_.at(id).last;
      for (std::size_t k = next; k < starts.size() && starts[k].first.first <= end; ++k) end = std::max(end, -starts[k].first.second);
      end = std::min(end, lines - 1);
      if (!runs_.at(id).summary.isEmpty()) out.push_back(ViewRow{ViewRow::Kind::Summary, line, id, 0});
      for (int l = line; l <= end; ++l) zones_after(l);
      line = end + 1;
      continue;
    }
    out.push_back(ViewRow{ViewRow::Kind::Line, line, 0, 0});
    zones_after(line);
    ++line;
  }
  return out;
}

void RowIndex::build(std::vector<ViewRow> shown, int lines) {
  rows = std::move(shown);
  row_of_line.assign(static_cast<std::size_t>(std::max(0, lines)), -1);
  hidden.assign(static_cast<std::size_t>(std::max(0, lines)), true);
  // Lines from `pending` have no row yet: a stretch's lines take the row it leaves, if it left one,
  // else the next row.
  int pending = 0, leave = -1;
  const auto fill = [&](int to, int row) {
    for (int l = pending; l < std::min(to, lines); ++l) row_of_line[static_cast<std::size_t>(l)] = leave >= 0 ? leave : row;
  };
  for (int r = 0; r < static_cast<int>(rows.size()); ++r) {
    const ViewRow& row = rows[static_cast<std::size_t>(r)];
    if (row.kind == ViewRow::Kind::Line && row.line < lines) {
      fill(row.line, r);
      row_of_line[static_cast<std::size_t>(row.line)] = r;
      hidden[static_cast<std::size_t>(row.line)] = false;
      pending = row.line + 1;
      leave = -1;
    } else if (row.kind == ViewRow::Kind::Summary && row.line < lines) {
      fill(row.line, r);
      pending = row.line;
      leave = r;
    }
  }
  fill(lines, std::max(0, static_cast<int>(rows.size()) - 1));
}

int RowIndex::row_of(int line) const {
  if (row_of_line.empty()) return 0;
  return row_of_line[static_cast<std::size_t>(std::clamp(line, 0, static_cast<int>(row_of_line.size()) - 1))];
}

}  // namespace geryon::ui

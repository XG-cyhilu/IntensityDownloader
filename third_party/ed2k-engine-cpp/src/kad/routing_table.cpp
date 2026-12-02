#include "ed2k/kad/routing_table.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace ed2k::kad {
namespace {
std::vector<Contact>::iterator find_by_id(std::vector<Contact>& contacts, const KadID& id) noexcept {
  return std::find_if(contacts.begin(), contacts.end(), [&](const Contact& current) {
    return current.id == id;
  });
}

// 用一次新的观测更新一条已有记录: 线上字段照抄新值, 但**已验证不会退回未验证**, 也不会丢掉
// 之前学到的 udp_key(新包没带 key 时保留旧的)。一次成功的往返把 fail_count 清零。
void merge_contact(Contact& target, Contact update) {
  const bool confirmed = target.confirmed || update.confirmed;
  const auto udp_key = update.udp_key != 0 ? update.udp_key : target.udp_key;
  const auto udp_key_ip = update.udp_key != 0 ? update.udp_key_ip : target.udp_key_ip;
  const auto fail_count = update.confirmed ? std::uint16_t{0} : target.fail_count;
  target = std::move(update);
  target.confirmed = confirmed;
  target.udp_key = udp_key;
  target.udp_key_ip = udp_key_ip;
  target.fail_count = fail_count;
  target.last_seen = std::chrono::steady_clock::now();
}
} // namespace

bool KBucket::add_or_update(Contact contact) {
  const auto existing = find_by_id(contacts_, contact.id);
  if (existing != contacts_.end()) {
    Contact merged = *existing;
    merge_contact(merged, std::move(contact));
    contacts_.erase(existing);
    contacts_.push_back(std::move(merged));
    return true;
  }

  const auto spare = find_by_id(replacements_, contact.id);
  if (spare != replacements_.end()) {
    Contact merged = *spare;
    merge_contact(merged, std::move(contact));
    // 替换位里的联系人一旦被验证, 且 live 有空位, 立刻转正: 替换缓存的意义就是给 live 桶补位,
    // 已经验证过的联系人没有理由继续待在替补席上。
    if (merged.confirmed && !full()) {
      replacements_.erase(spare);
      contacts_.push_back(std::move(merged));
      return true;
    }
    *spare = std::move(merged);
    return false;
  }

  contact.last_seen = std::chrono::steady_clock::now();
  if (!full()) {
    contacts_.push_back(std::move(contact));
    return true;
  }

  // K2: bucket 满时旧实现直接丢弃新联系人, 于是一份陈旧 nodes.dat 灌满某个 bucket 之后, 该
  // bucket 永远无法接纳活节点。改成进替换位: live 里有节点被判死时立刻顶上去。
  if (replacements_.size() >= capacity) {
    const auto oldest = std::min_element(replacements_.begin(), replacements_.end(),
                                         [](const Contact& lhs, const Contact& rhs) {
                                           return lhs.last_seen < rhs.last_seen;
                                         });
    replacements_.erase(oldest);
  }
  replacements_.push_back(std::move(contact));
  return false;
}

bool KBucket::remove(const KadID& id) noexcept {
  const auto existing = find_by_id(contacts_, id);
  if (existing == contacts_.end()) {
    return false;
  }
  contacts_.erase(existing);
  // live 空出一格就把最新的替补顶上来, 否则 bucket 会慢慢饿死。
  if (!replacements_.empty()) {
    contacts_.push_back(std::move(replacements_.back()));
    replacements_.pop_back();
  }
  return true;
}

void KBucket::node_failed(const KadID& id) noexcept {
  const auto live = find_by_id(contacts_, id);
  if (live != contacts_.end()) {
    if (!live->confirmed) {
      contacts_.erase(live);
      return;
    }
    ++live->fail_count;
    if (!replacements_.empty()) {
      *live = std::move(replacements_.front());
      replacements_.erase(replacements_.begin());
      return;
    }
    if (live->fail_count >= max_fail_count) {
      contacts_.erase(live);
    }
    return;
  }

  const auto spare = find_by_id(replacements_, id);
  if (spare != replacements_.end()) {
    replacements_.erase(spare);
  }
}

bool KBucket::verify(const KadID& id, IPv4 ip) noexcept {
  const auto live = find_by_id(contacts_, id);
  if (live != contacts_.end()) {
    if (live->ip != ip) {
      return false;
    }
    live->confirmed = true;
    live->fail_count = 0;
    return true;
  }

  const auto spare = find_by_id(replacements_, id);
  if (spare == replacements_.end() || spare->ip != ip) {
    return false;
  }
  spare->confirmed = true;
  spare->fail_count = 0;
  if (!full()) {
    contacts_.push_back(std::move(*spare));
    replacements_.erase(spare);
  }
  return true;
}

const Contact* KBucket::find(const KadID& id) const noexcept {
  const auto existing = std::find_if(contacts_.begin(), contacts_.end(), [&](const Contact& current) {
    return current.id == id;
  });
  return existing == contacts_.end() ? nullptr : &*existing;
}

bool KBucket::known(const KadID& id) const noexcept {
  if (find(id) != nullptr) {
    return true;
  }
  return std::any_of(replacements_.begin(), replacements_.end(), [&](const Contact& current) {
    return current.id == id;
  });
}

std::vector<Contact> KBucket::take_contacts() {
  std::vector<Contact> out;
  out.swap(contacts_);
  return out;
}

std::vector<Contact> KBucket::take_replacements() {
  std::vector<Contact> out;
  out.swap(replacements_);
  return out;
}

struct RoutingZone::Node {
  explicit Node(std::size_t depth_in, bool contains_self_in)
      : depth(depth_in), contains_self(contains_self_in) {}

  bool leaf() const noexcept { return !children[0] && !children[1]; }

  std::size_t depth = 0;
  bool contains_self = false;
  KBucket bucket;
  std::array<std::unique_ptr<Node>, 2> children{};
};

namespace {
void split_node(RoutingZone::Node& node, const KadID& self_id) {
  node.children[0] = std::make_unique<RoutingZone::Node>(
      node.depth + 1, node.contains_self && self_id.bit(node.depth) == 0);
  node.children[1] = std::make_unique<RoutingZone::Node>(
      node.depth + 1, node.contains_self && self_id.bit(node.depth) == 1);

  auto contacts = node.bucket.take_contacts();
  for (auto& contact : contacts) {
    const auto side = contact.id.bit(node.depth);
    node.children[side]->bucket.add_or_update(std::move(contact));
  }
  // 替换位也要跟着分裂: 丢掉它们等于把攒下来的候补白扔。
  auto replacements = node.bucket.take_replacements();
  for (auto& contact : replacements) {
    const auto side = contact.id.bit(node.depth);
    node.children[side]->bucket.add_or_update(std::move(contact));
  }
}

bool add_to_node(RoutingZone::Node& node, const KadID& self_id, Contact contact) {
  if (!node.leaf()) {
    return add_to_node(*node.children[contact.id.bit(node.depth)], self_id, std::move(contact));
  }

  if (node.bucket.known(contact.id) || !node.bucket.full()) {
    return node.bucket.add_or_update(std::move(contact));
  }

  if (node.contains_self && node.depth < KadID::size * 8) {
    split_node(node, self_id);
    return add_to_node(*node.children[contact.id.bit(node.depth)], self_id, std::move(contact));
  }

  // 满了也不再直接丢: KBucket::add_or_update 会把它收进替换位并返回 false。
  return node.bucket.add_or_update(std::move(contact));
}

std::size_t node_size(const RoutingZone::Node& node) noexcept {
  if (node.leaf()) {
    return node.bucket.size();
  }
  return node_size(*node.children[0]) + node_size(*node.children[1]);
}

std::size_t count_leaves(const RoutingZone::Node& node) noexcept {
  if (node.leaf()) {
    return 1;
  }
  return count_leaves(*node.children[0]) + count_leaves(*node.children[1]);
}

void collect_contacts(const RoutingZone::Node& node, std::vector<Contact>& out) {
  if (node.leaf()) {
    out.insert(out.end(), node.bucket.contacts().begin(), node.bucket.contacts().end());
    return;
  }
  collect_contacts(*node.children[0], out);
  collect_contacts(*node.children[1], out);
}

void consolidate_node(RoutingZone::Node& node) {
  if (node.leaf()) {
    return;
  }

  if (!node.children[0]->leaf() || !node.children[1]->leaf()) {
    return;
  }

  const auto combined_size = node.children[0]->bucket.size() + node.children[1]->bucket.size();
  if (combined_size > KBucket::capacity / 2) {
    return;
  }

  std::vector<Contact> merged;
  collect_contacts(*node.children[0], merged);
  collect_contacts(*node.children[1], merged);
  node.children[0].reset();
  node.children[1].reset();
  for (auto& contact : merged) {
    node.bucket.add_or_update(std::move(contact));
  }
}

bool remove_from_node(RoutingZone::Node& node, const KadID& id) {
  if (node.leaf()) {
    return node.bucket.remove(id);
  }

  const auto removed = remove_from_node(*node.children[id.bit(node.depth)], id);
  if (removed) {
    consolidate_node(*node.children[0]);
    consolidate_node(*node.children[1]);
    consolidate_node(node);
  }
  return removed;
}

void node_failed_in_node(RoutingZone::Node& node, const KadID& id) {
  if (node.leaf()) {
    node.bucket.node_failed(id);
    return;
  }

  node_failed_in_node(*node.children[id.bit(node.depth)], id);
  // 淘汰可能让某一侧空到可以并回来, 与 remove 路径同构。
  consolidate_node(*node.children[0]);
  consolidate_node(*node.children[1]);
  consolidate_node(node);
}

bool verify_in_node(RoutingZone::Node& node, const KadID& id, IPv4 ip) {
  if (node.leaf()) {
    return node.bucket.verify(id, ip);
  }
  return verify_in_node(*node.children[id.bit(node.depth)], id, ip);
}

const Contact* find_in_node(const RoutingZone::Node& node, const KadID& id) noexcept {
  if (node.leaf()) {
    return node.bucket.find(id);
  }
  return find_in_node(*node.children[id.bit(node.depth)], id);
}
} // namespace

RoutingZone::RoutingZone(KadID self_id)
    : self_id_(self_id), root_(std::make_unique<Node>(0, true)) {}

RoutingZone::~RoutingZone() = default;
RoutingZone::RoutingZone(RoutingZone&&) noexcept = default;
RoutingZone& RoutingZone::operator=(RoutingZone&&) noexcept = default;

bool RoutingZone::add_or_update(Contact contact, bool confirmed) {
  if (contact.id == self_id_) {
    return false;
  }
  contact.confirmed = contact.confirmed || confirmed;
  return add_to_node(*root_, self_id_, std::move(contact));
}

bool RoutingZone::remove(const KadID& id) {
  return remove_from_node(*root_, id);
}

void RoutingZone::node_failed(const KadID& id) {
  if (id == self_id_) {
    return;
  }
  node_failed_in_node(*root_, id);
}

bool RoutingZone::verify_contact(const KadID& id, IPv4 ip) {
  if (id == self_id_) {
    return false;
  }
  return verify_in_node(*root_, id, ip);
}

const Contact* RoutingZone::find(const KadID& id) const noexcept {
  return find_in_node(*root_, id);
}

std::size_t RoutingZone::size() const noexcept {
  return node_size(*root_);
}

std::size_t RoutingZone::leaf_count() const noexcept {
  return count_leaves(*root_);
}

std::vector<Contact> RoutingZone::all_contacts() const {
  std::vector<Contact> out;
  out.reserve(size());
  collect_contacts(*root_, out);
  return out;
}

RoutingTable::RoutingTable(KadID self_id) : zone_(self_id) {}

bool RoutingTable::add_or_update(Contact contact, bool confirmed) {
  return zone_.add_or_update(std::move(contact), confirmed);
}

bool RoutingTable::remove(const KadID& id) {
  return zone_.remove(id);
}

void RoutingTable::node_failed(const KadID& id) {
  zone_.node_failed(id);
}

bool RoutingTable::verify_contact(const KadID& id, IPv4 ip) {
  return zone_.verify_contact(id, ip);
}

const Contact* RoutingTable::find(const KadID& id) const noexcept {
  return zone_.find(id);
}

std::size_t RoutingTable::size() const noexcept {
  return zone_.size();
}

std::size_t RoutingTable::leaf_count() const noexcept {
  return zone_.leaf_count();
}

std::vector<Contact> RoutingTable::all_contacts() const {
  return zone_.all_contacts();
}

std::vector<Contact> RoutingTable::closest_to(const KadID& target, std::size_t max_results,
                                              bool include_unconfirmed) const {
  auto contacts = all_contacts();
  if (!include_unconfirmed) {
    contacts.erase(std::remove_if(contacts.begin(), contacts.end(),
                                  [](const Contact& contact) { return !contact.confirmed; }),
                   contacts.end());
  }
  std::sort(contacts.begin(), contacts.end(), [&](const Contact& lhs, const Contact& rhs) {
    const auto lhs_distance = xor_distance(lhs.id, target);
    const auto rhs_distance = xor_distance(rhs.id, target);
    if (lhs_distance == rhs_distance) {
      return lhs.id < rhs.id;
    }
    return lhs_distance < rhs_distance;
  });
  if (contacts.size() > max_results) {
    contacts.resize(max_results);
  }
  return contacts;
}

const KadID& RoutingTable::self_id() const noexcept {
  return zone_.self_id();
}

} // namespace ed2k::kad

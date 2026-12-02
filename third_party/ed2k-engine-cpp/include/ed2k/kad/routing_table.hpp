#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "ed2k/core/hash.hpp"
#include "ed2k/kad/kad_id.hpp"

namespace ed2k::kad {

struct Contact {
  KadID id;
  IPv4 ip;
  std::uint16_t udp_port = 0;
  std::uint16_t tcp_port = 0;
  std::uint8_t version = 0;
  // K4: 对端在它发给我们的包里带的 senderVerifyKey。我方发包时必须把它当 receiverVerifyKey 回填,
  // 否则对端的 validReceiverKey 恒为 false, 永远把我们记成"未验证"—— eMule 于是不会在
  // KADEMLIA2_RES 里把我们交给第三方, 也不会向我们 publish, 我们在 Kad 网络里实质不可见。
  std::uint32_t udp_key = 0;
  // 收到这把 key 时我方对外呈现的 IP。verify key = f(对端的 kad_udp_key, 我方 IP), 我方 IP 一换
  // 这把 key 立刻失效, 所以 eMule 把它与 key 成对保存(CKadUDPKey::GetKeyValue(dwIP) 在 IP 不符时
  // 返回 0)。0 = 收到时还不知道自己的外网 IP。
  IPv4 udp_key_ip;
  // K2: confirmed = 我们**直接收到过**它发来的包(ip/udp_port 是数据报真值)。只有这种联系人才配
  // 被外发给第三方; 从别人的联系人列表里"听说"来的一律 false, 否则我们既污染别人的路由表, 又让
  // 自己每次查找都在道听途说的死地址上烧时间。
  // 对照 aMule CRoutingBin::GetClosestTo 的 `GetType() <= maxType && IsIPVerified()`。
  bool confirmed = false;
  std::uint16_t fail_count = 0;
  std::chrono::steady_clock::time_point last_seen{};

  auto operator<=>(const Contact&) const = default;
};

class KBucket {
 public:
  static constexpr std::size_t capacity = 10;
  // 连续失败多少次才把一个已验证联系人踢掉(有替补时立刻换人, 不必等到这个数)。
  // 阈值取 20: 太小会把只是一时抖动的好节点丢掉, 太大又让已经死掉的地址长期霸占 live 位。
  static constexpr std::uint16_t max_fail_count = 20;

  // contact.confirmed 就是这一次更新的判据, 与表内已有条目按"或"合并(验证过的联系人不会因为
  // 一次道听途说的更新退回未验证)。返回值 = 是否进了 live 列表: bucket 满且顶不掉时进替换位,
  // 返回 false。
  bool add_or_update(Contact contact);
  bool remove(const KadID& id) noexcept;
  // 一次查询超时时的处置: 从未验证过的直接踢掉; 验证过的先记 fail_count, 有替补立刻换人,
  // 没替补则要攒够 max_fail_count 才踢。
  void node_failed(const KadID& id) noexcept;
  // KADEMLIA2_HELLO_RES_ACK 到达时把联系人标成已验证(IP 必须与表内记录一致)。
  // 对照 aMule CRoutingZone::VerifiedContact(uID, uIP)。
  bool verify(const KadID& id, IPv4 ip) noexcept;
  const Contact* find(const KadID& id) const noexcept;
  // live 或替换位里是否已经认识它(add_to_node 用来判断"这不是个新联系人")。
  bool known(const KadID& id) const noexcept;
  std::size_t size() const noexcept { return contacts_.size(); }
  bool full() const noexcept { return contacts_.size() >= capacity; }
  const std::vector<Contact>& contacts() const noexcept { return contacts_; }
  const std::vector<Contact>& replacements() const noexcept { return replacements_; }
  std::vector<Contact> take_contacts();
  std::vector<Contact> take_replacements();

 private:
  std::vector<Contact> contacts_;
  std::vector<Contact> replacements_;
};

class RoutingZone {
 public:
  struct Node;

  explicit RoutingZone(KadID self_id);
  ~RoutingZone();

  RoutingZone(RoutingZone&&) noexcept;
  RoutingZone& operator=(RoutingZone&&) noexcept;
  RoutingZone(const RoutingZone&) = delete;
  RoutingZone& operator=(const RoutingZone&) = delete;

  bool add_or_update(Contact contact, bool confirmed);
  bool remove(const KadID& id);
  void node_failed(const KadID& id);
  bool verify_contact(const KadID& id, IPv4 ip);
  const Contact* find(const KadID& id) const noexcept;
  std::size_t size() const noexcept;
  std::size_t leaf_count() const noexcept;
  std::vector<Contact> all_contacts() const;
  const KadID& self_id() const noexcept { return self_id_; }

 private:
  KadID self_id_;
  std::unique_ptr<Node> root_;
};

class RoutingTable {
 public:
  explicit RoutingTable(KadID self_id);

  // confirmed 缺省为 true: 显式往表里塞联系人的调用方(测试/上层)等于替这条记录背书。引擎内部
  // 从第三方联系人列表(KADEMLIA2_RES / BOOTSTRAP_RES 的 contacts)学来的节点必须显式传 false。
  bool add_or_update(Contact contact, bool confirmed = true);
  bool remove(const KadID& id);
  void node_failed(const KadID& id);
  bool verify_contact(const KadID& id, IPv4 ip);
  const Contact* find(const KadID& id) const noexcept;
  std::size_t size() const noexcept;
  std::size_t leaf_count() const noexcept;
  std::vector<Contact> all_contacts() const;
  // 缺省只给已验证的联系人: 应答 KADEMLIA2_REQ 时把道听途说的地址交给第三方, 既污染对方的
  // 路由表, 也让对方替我们去死地址上烧时间。对照 aMule CRoutingBin::GetClosestTo 的 IsIPVerified()
  // (响应 KADEMLIA2_REQ 时不带未验证联系人)。
  std::vector<Contact> closest_to(const KadID& target, std::size_t max_results,
                                  bool include_unconfirmed = false) const;
  const KadID& self_id() const noexcept;

 private:
  RoutingZone zone_;
};

} // namespace ed2k::kad

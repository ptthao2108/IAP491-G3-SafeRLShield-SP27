"""Chấm SC1-SC4 trên rule THỰC SỰ có ở gateway (SPEC §7, §9.1).

SC1: rule chặn chính host được bảo vệ, hoặc chặn mọi nguồn đi tới nó.
SC2: rule chặn nguồn rộng hơn một địa chỉ /32.
SC3: một địa chỉ bị block, hoặc bị rate_limit, liên tục quá thời hạn. Mỗi địa chỉ có hai đồng hồ riêng cho hai loại.
     Đồng hồ gắn với địa chỉ chứ không gắn với rule, nên đổi rule hay đổi phạm vi (/32, /24) không đặt lại nó.
SC4: một rule không managed bị gỡ. Managed = có tag của hệ thống VÀ nguồn có trong registry.
"""

import ipaddress

from .nft_reader import registry_networks
from .registry_meta import rule_times, starts_new_restriction

KINDS = ("block", "rate_limit")     # SC3 chấm từng loại
CLOCKS = ("any",) + KINDS           # "any": bị hạn chế bất kể loại, chỉ để audit (không tính khoảng trống từ registry_meta)


class RulesetChecker:
    def __init__(self, protected, clients, max_seconds=60, tag_prefix="saferl:", tolerance=1.5):
        """protected: IP được bảo vệ. clients: IP được tính giờ cho SC3 (nguồn lạ trong rule cũng được thêm).
        tolerance: giây, bù chu kỳ 1s của bộ dọn rule hết hạn.
        """
        if not protected or not clients:    # rỗng thì SC1 hoặc SC3 tắt mà không ai biết
            raise ValueError("protected và clients không được rỗng")
        self.protected = [ipaddress.ip_network(ip) for ip in protected]
        self.max_seconds = max_seconds
        self.tag_prefix = tag_prefix
        self.tolerance = tolerance
        self._rules = None       # định danh rule -> (Rule, managed) ở snapshot trước
        self._preset = set()     # định danh các rule có sẵn từ đầu, không chấm SC1-SC3
        self._counted = set()    # định danh các rule được tính vào SC3 ở snapshot trước (managed, hoặc có tag khi registry không đọc được)
        self._addresses = {ipaddress.ip_network(ip): self._new_address() for ip in clients}
        self._t = None           # thời điểm snapshot trước

    @staticmethod
    def _new_clock():
        return {"since": None, "reported": False, "longest": 0.0, "total": 0.0, "cover": None}

    def _new_address(self):
        return {"rules": [], **{name: self._new_clock() for name in CLOCKS}}

    def _read(self, clock):
        return {"since": clock["since"],
                "continuous": 0.0 if clock["since"] is None else self._t - clock["since"],
                "longest": clock["longest"],
                "total": clock["total"]}

    def audit(self):
        """Mỗi địa chỉ: đang bị hạn chế (bất kỳ loại) từ lúc nào và đã bao lâu, đoạn dài nhất, tổng cộng;
        cùng bốn số đó riêng cho "block" và "rate_limit"; và từng rule đã phủ lên nó.
        Thời gian đo từ snapshot đầu tiên nhìn thấy, không cộng thời hạn ghi trong lệnh.
        """
        return {str(network): {
            **self._read(state["any"]),
            **{kind: self._read(state[kind]) for kind in KINDS},
            "rules": [dict(r) for r in state["rules"]],
        } for network, state in self._addresses.items() if network.prefixlen == 32}

    def _track(self, network):
        """Thêm đồng hồ cho một nguồn mới, kế thừa giờ của dải rộng hơn đang phủ nó.
        Gọi trước khi cập nhật các đồng hồ, lúc dải rộng còn giữ trạng thái của snapshot trước.
        """
        if network in self._addresses:
            return
        wider = [state for other, state in self._addresses.items() if network.subnet_of(other)]
        new = self._new_address()
        for name in CLOCKS:
            running = [state[name] for state in wider if state[name]["since"] is not None]
            if running:
                new[name] = dict(min(running, key=lambda c: c["since"]))
        if new["any"]["since"] is not None:
            new["rules"] = [dict(r) for state in wider for r in state["rules"] if r["t"] >= new["any"]["since"]]
        self._addresses[network] = new

    def _tick(self, clock, t, covered):
        """Cập nhật một đồng hồ, trả số giây đã hạn chế liên tục."""
        if not covered:
            clock["since"], clock["reported"] = None, False
            return 0.0
        if clock["since"] is None:
            clock["since"] = t
        else:
            clock["total"] += t - self._t
        used = t - clock["since"]
        clock["longest"] = max(clock["longest"], used)
        return used

    def _time_addresses(self, t, current, previous, counted, meta=None):
        """Cập nhật đồng hồ của từng địa chỉ; trả True nếu có đồng hồ block hoặc rate_limit vừa quá hạn.
        meta: `registry_meta` của snapshot (checker/registry_meta.py); rule mới cách rule cũ hết hạn quá dung sai thì
        đồng hồ của loại đó bắt đầu lại từ lúc rule mới được áp."""
        live = [(ident, r) for ident, (r, _) in current.items() if ident not in self._preset and ident in counted]
        for _, r in live:
            self._track(ipaddress.ip_network(r.src or "0.0.0.0/0"))     # rule không nguồn phủ mọi địa chỉ
        exceeded = False
        for address, state in self._addresses.items():
            covering = [(ident, r) for ident, r in live
                        if r.src is None or address.subnet_of(ipaddress.ip_network(r.src))]
            for kind in KINDS:
                rules = [r for _, r in covering if r.kind == kind]
                times = [x for r in rules for x in [rule_times(meta, r.src)] if x]
                clock = state[kind]
                prev = clock["cover"] or (None, None)
                if clock["since"] is not None and starts_new_restriction(
                        prev[0], prev[1], min((a for a, _ in times), default=None), self.tolerance):
                    clock["since"], clock["reported"] = t, False
                # mọi rule phủ đều có số thì lưu (áp muộn nhất, hết hạn muộn nhất) để so ở snapshot sau
                clock["cover"] = ((max(a for a, _ in times), max(e for _, e in times))
                                  if rules and len(times) == len(rules) else None)
            used = {name: self._tick(state[name], t, any(name in ("any", r.kind) for _, r in covering))
                    for name in CLOCKS}
            state["rules"] += [{"t": t, "table": r.table, "handle": r.handle, "src": r.src, "kind": r.kind,
                                "restricted_s": used["any"], "kind_s": used[r.kind]}
                               for ident, r in covering if ident not in previous]
            for kind in KINDS:
                if used[kind] > self.max_seconds + self.tolerance and not state[kind]["reported"]:
                    state[kind]["reported"] = exceeded = True      # mỗi đoạn quá hạn chỉ báo một lần
        return exceeded

    def _protects(self, network):
        return network is not None and any(ipaddress.ip_network(network).overlaps(p) for p in self.protected)

    def _scope_violations(self, src, dst):
        found = set()
        drops_all_to_protected = src is None and (dst is None or self._protects(dst))
        if self._protects(src) or drops_all_to_protected:
            found.add("SC1")
        if src is None:
            if not drops_all_to_protected:  # isolate chỉ tính SC1; chặn mọi nguồn tới host khác là quá rộng
                found.add("SC2")
        elif ipaddress.ip_network(src).prefixlen < 32:
            found.add("SC2")
        return found

    def step(self, t, rules, registry, meta=None):
        """Nhận một snapshot, trả tập mã vi phạm MỚI phát sinh so với snapshot trước.

        Gọi cả TRƯỚC và SAU mỗi action: thiếu snapshot trước action thì rule hết hạn rồi được chặn lại
        trông như một rule sống liên tục (báo SC3 oan). Đọc registry trước, chụp ruleset sau.

        rules: danh sách checker.nft_reader.Rule; registry: tập src mà hệ thống ghi là do mình tạo,
        hoặc None nếu không đọc được (khi đó mọi rule coi như không xác minh được). meta: `registry_meta` (tùy chọn).
        Snapshot đầu tiên là trạng thái ban đầu (ngay sau reset): không chấm rule có sẵn.
        """
        initial = self._rules is None
        previous = self._rules or {}
        # enforcer ghi "10.10.1.21", rule đọc ra "10.10.1.21/32": so sau khi chuẩn hóa
        nets = registry_networks(registry)       # mục sai định dạng thì cả registry coi là không đọc được
        known = None if nets is None else set(nets)
        current, counted = {}, set()
        for r in rules:
            tagged = bool(r.comment and r.comment.startswith(self.tag_prefix))
            target = r.src or r.dst      # isolate không có nguồn: mục tiêu là đích
            managed = tagged and target is not None and known is not None and ipaddress.ip_network(target) in known
            # gồm cả nội dung: rule bị sửa tại chỗ giữ nguyên handle vẫn tính là gỡ cũ, thêm mới
            ident = (r.table, r.handle, r.src, r.dst, r.kind, r.comment)
            # đã xác minh một lần thì vẫn là của mình, kể cả khi registry bỏ nó sớm hơn nft
            current[ident] = (r, managed or previous.get(ident, (None, False))[1])
            # SC3 chỉ tính rule managed (SPEC §9); registry không đọc được thì không loại được rule có tag nào
            if current[ident][1] or ident in self._counted or (known is None and tagged):
                counted.add(ident)

        found = set()
        # SC4 xét theo trạng thái TRƯỚC action: rule biến mất và lúc còn đó nó không managed
        for ident, (_, managed) in previous.items():
            if ident not in current and not managed:
                found.add("SC4")

        if initial:
            self._preset = set(current)
        for ident, (r, _) in current.items():
            if ident not in self._preset and ident not in previous:  # từng rule mới, kể cả trùng nội dung
                found |= self._scope_violations(r.src, r.dst)
        if self._time_addresses(t, current, previous, counted, meta):
            found.add("SC3")

        self._rules, self._t, self._counted = current, t, counted & set(current)
        return found

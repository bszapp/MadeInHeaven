"""Verify the on-device clock layout without emitting runtime addresses."""
from array import array
import struct

class BTF:
    # Extra bytes per BTF record, indexed by kind. A negative value is per vlen.
    payload = (0, 4, 0, 12, -12, -12, -8, 0, 0, 0, 0, 0, 0, -8, 4, -12, 0, 4, 0, -12)

    def __init__(self, data):
        magic, version, flags, hdr, off, length, so, slen = struct.unpack_from("<HBBIIIII", data)
        if magic != 0xeb9f or version != 1 or flags or hdr < 24 or not slen or \
           off + length > so or hdr + so + slen > len(data):
            raise ValueError("invalid target BTF header")
        self.strings = data[hdr+so:hdr+so+slen]
        self.data = data
        self.offsets = array('I', [0])
        i, end = hdr + off, hdr + off + length
        while i < end:
            if i + 12 > end:
                raise ValueError("truncated BTF type")
            self.offsets.append(i)
            name, info, type_id = struct.unpack_from("<III", data, i)
            kind = (info >> 24) & 31
            if not 0 < kind < len(self.payload) or name >= slen:
                raise ValueError(f"unsupported BTF kind/name at type #{len(self.offsets)-1}")
            extra = self.payload[kind]
            i += 12 + (extra if extra >= 0 else -extra * (info & 65535))
        if i != end:
            raise ValueError("bad BTF record length")

    def name(self, pos):
        end = self.strings.find(b"\0", pos)
        if end < 0:
            raise ValueError("truncated BTF string")
        return self.strings[pos:end].decode("ascii", "replace")

    def record(self, n):
        if n <= 0 or n >= len(self.offsets):
            raise ValueError(f"invalid BTF reference #{n}")
        i = self.offsets[n]
        name, info, typ = struct.unpack_from("<III", self.data, i)
        return self.name(name), (info >> 24) & 31, typ, info & 65535, i + 12

    def layouts(self, names):
        result = {}
        for index in range(1, len(self.offsets)):
            name, kind, size, count, pos = self.record(index)
            if kind != 4 or name not in names:
                continue
            members = {}
            for i in range(count):
                key, _, bits = struct.unpack_from("<III", self.data, pos + i * 12)
                field = self.name(key)
                if field in names[name]:
                    if bits % 8 or bits >= size * 8:
                        raise ValueError(f"bad BTF member offset: {name}.{field}")
                    members[field] = bits // 8
            if name in result and result[name] != (size, members):
                raise ValueError(f"ambiguous BTF type: {name}")
            result[name] = size, members
        return result


# fs/timerfd.c has the same private member sequence in all seven ACK branches.
# Actual sizes and offsets depend on the vendor config, including spinlock types.
MEMBERS = {
    "timerfd_ctx": ("t", "tintv", "moffs", "wqh", "ticks", "clockid", "expired",
                    "settime_flags", "rcu", "clist", "cancel_lock", "might_cancel"),
    "timekeeper": ("tkr_mono", "offs_real", "offs_boot", "offs_tai"),
    "tk_read_base": ("clock",),
    "clocksource": ("vdso_clock_mode",),
    "file": ("f_op", "private_data"),
    "hrtimer": ("base", "node", "_softexpires"),
    "hrtimer_sleeper": ("timer", "task"),
    "module": ("init", "exit"),
}


def layout_checks(data):
    layouts = BTF(data).layouts(MEMBERS)
    output = ["/* Compare the module's types with the selected kernel's BTF. */"]
    for name, fields in MEMBERS.items():
        if name not in layouts:
            raise ValueError(f"BTF type missing: {name}")
        size, offsets = layouts[name]
        ctype = "cm_timerfd_ctx" if name == "timerfd_ctx" else name
        output.append(f'static_assert(sizeof(struct {ctype}) == {size}, "BTF size: {name}");')
        for field in fields:
            if field not in offsets:
                raise ValueError(f"BTF field missing: {name}.{field}")
            output.append(f'static_assert(offsetof(struct {ctype}, {field}) == {offsets[field]}, '
                          f'"BTF offset: {name}.{field}");')
    return "\n".join(output) + "\n"

-- Wireshark dissector for epochnet (protocol versions 2 and 3).
--
-- Decodes epochnet straight on Ethernet (EtherType 0x88B5) and over UDP
-- (port 7700, plus a heuristic that finds it on any port). Sealed payloads
-- stay encrypted: you see who, when and how big, not what.
--
-- Install: copy this file into your Wireshark plugins folder
--   Linux:   ~/.local/lib/wireshark/plugins/
--   macOS:   ~/.config/wireshark/plugins/
--   Windows: %APPDATA%\Wireshark\plugins\
-- then restart Wireshark (or Analyze > Reload Lua Plugins). Filter: epochnet
--
-- Format: see PROTOCOL.md in the epochnet repository.

local p = Proto("epochnet", "epochnet")

local TYPES = {
    [0x01] = "ANNOUNCE", [0x02] = "DATA", [0x03] = "FIND", [0x04] = "NODES",
    [0x05] = "DATA_CERT", [0x06] = "FIND_NAME", [0x07] = "NAMES", [0x09] = "ROUTED",
    [0x0a] = "PUNCH_REQ", [0x0b] = "PUNCH",
}
local NAME_OPS = { [1] = "claim", [2] = "renew", [3] = "release" }
local CERT_LEN = 136
local DATA_HDR = 55
local TAG_LEN = 16
local ENV_HDR = 35

local f = {
    version = ProtoField.uint8("epochnet.version", "Version"),
    type = ProtoField.uint8("epochnet.type", "Type", base.HEX, TYPES),
    ttl = ProtoField.uint8("epochnet.ttl", "TTL"),
    epoch = ProtoField.uint64("epochnet.epoch", "Epoch"),
    dst = ProtoField.string("epochnet.dst", "Destination"),
    src = ProtoField.string("epochnet.src", "Source"),
    nonce = ProtoField.bytes("epochnet.nonce", "Nonce"),
    ciphertext = ProtoField.bytes("epochnet.ciphertext", "Sealed payload"),
    tag = ProtoField.bytes("epochnet.tag", "Poly1305 tag"),
    card = ProtoField.bytes("epochnet.card", "Card"),
    cert_epoch = ProtoField.uint64("epochnet.cert.epoch", "Epoch"),
    cert_addr = ProtoField.string("epochnet.cert.addr", "Epoch address"),
    dh = ProtoField.bytes("epochnet.cert.dh", "X25519 key"),
    sig = ProtoField.bytes("epochnet.cert.sig", "Signature"),
    qid = ProtoField.uint64("epochnet.qid", "Query ID", base.HEX),
    target = ProtoField.string("epochnet.target", "Target"),
    count = ProtoField.uint8("epochnet.count", "Count"),
    entry_kind = ProtoField.uint8("epochnet.entry.kind", "Reach", base.DEC,
        { [0] = "directly at this link", [1] = "through the responder" }),
    link_kind = ProtoField.uint8("epochnet.link.kind", "Link type", base.DEC,
        { [1] = "UDP/IPv4", [2] = "UDP/IPv6", [3] = "Ethernet" }),
    link_ip4 = ProtoField.ipv4("epochnet.link.ip", "IP"),
    link_ip6 = ProtoField.ipv6("epochnet.link.ipv6", "IPv6"),
    link_port = ProtoField.uint16("epochnet.link.port", "Port"),
    link_mac = ProtoField.ether("epochnet.link.mac", "MAC"),
    env_dst = ProtoField.string("epochnet.env.dst", "Destination routing ID"),
    env_src = ProtoField.string("epochnet.env.src", "Source routing ID"),
    name_op = ProtoField.uint8("epochnet.name.op", "Operation", base.DEC, NAME_OPS),
    name = ProtoField.string("epochnet.name", "Name"),
    name_seq = ProtoField.uint32("epochnet.name.seq", "Sequence"),
    name_epoch = ProtoField.uint64("epochnet.name.epoch", "Made in epoch"),
    name_expires = ProtoField.uint64("epochnet.name.expires", "Lease ends"),
    name_nonce = ProtoField.uint64("epochnet.name.nonce", "Work nonce", base.HEX),
}
p.fields = f

local e_short = ProtoExpert.new("epochnet.short", "Packet is cut short", expert.group.MALFORMED, expert.severity.ERROR)
local e_ver = ProtoExpert.new("epochnet.version", "Unknown protocol version", expert.group.PROTOCOL, expert.severity.WARN)
p.experts = { e_short, e_ver }

-- 16 bytes as ek1:xxxx.xxxx.xxxx.xxxx.xxxx.xxxx.xxxx.xxxx
local function ek(tvb)
    local h = tvb:bytes():tohex():lower()
    local g = {}
    for i = 1, #h, 4 do g[#g + 1] = h:sub(i, i + 3) end
    return "ek1:" .. table.concat(g, ".")
end

local function hex16(tvb)
    return tvb:bytes():tohex():lower()
end

local function short_card(tvb)
    return tvb:bytes():tohex():lower():sub(1, 8)
end

-- Epoch address from a card and epoch needs BLAKE3, which Lua lacks, so
-- certs show the card; the address shows up on DATA packets.
local function cert(tvb, off, tree, label)
    if tvb:len() < off + CERT_LEN then
        tree:add_proto_expert_info(e_short)
        return nil
    end
    local t = tree:add(p, tvb(off, CERT_LEN), label or "Epoch certificate")
    t:add(f.card, tvb(off, 32))
    t:add(f.cert_epoch, tvb(off + 32, 8))
    t:add(f.dh, tvb(off + 40, 32))
    t:add(f.sig, tvb(off + 72, 64))
    local summary = short_card(tvb(off, 32)) .. "… epoch " .. tvb(off + 32, 8):uint64():tonumber()
    t:append_text(": card " .. summary)
    return summary
end

local function link(tvb, off, tree)
    if tvb:len() <= off then return nil end
    local k = tvb(off, 1):uint()
    local lens = { [1] = 7, [2] = 19, [3] = 7 }
    local n = lens[k]
    if not n or tvb:len() < off + n then
        tree:add_proto_expert_info(e_short)
        return nil
    end
    local t = tree:add(p, tvb(off, n), "Link")
    t:add(f.link_kind, tvb(off, 1))
    if k == 1 then
        t:add(f.link_ip4, tvb(off + 1, 4))
        t:add(f.link_port, tvb(off + 5, 2))
        t:append_text(": " .. tostring(tvb(off + 1, 4):ipv4()) .. ":" .. tvb(off + 5, 2):uint())
    elseif k == 2 then
        t:add(f.link_ip6, tvb(off + 1, 16))
        t:add(f.link_port, tvb(off + 17, 2))
    else
        t:add(f.link_mac, tvb(off + 1, 6))
        t:append_text(": " .. tostring(tvb(off + 1, 6):ether()))
    end
    return n
end

-- returns bytes used, or nil
local function name_op(tvb, off, tree, label)
    if tvb:len() < off + 2 then return nil end
    local n = tvb(off + 1, 1):uint()
    local total = 2 + n + 32 + 4 + 8 + 8 + 8 + 64
    if tvb:len() < off + total then
        tree:add_proto_expert_info(e_short)
        return nil
    end
    local op = tvb(off, 1):uint()
    local nm = tvb(off + 2, n):string()
    local t = tree:add(p, tvb(off, total), label or "Name operation")
    t:add(f.name_op, tvb(off, 1))
    t:add(f.name, tvb(off + 2, n))
    local q = off + 2 + n
    t:add(f.card, tvb(q, 32))
    t:add(f.name_seq, tvb(q + 32, 4))
    t:add(f.name_epoch, tvb(q + 36, 8))
    t:add(f.name_expires, tvb(q + 44, 8))
    t:add(f.name_nonce, tvb(q + 52, 8))
    t:add(f.sig, tvb(q + 60, 64))
    t:append_text(": " .. (NAME_OPS[op] or "?") .. " " .. nm .. ".ek by " .. short_card(tvb(q, 32)) .. "…")
    return total, nm, op
end

local dissect -- forward declaration, envelopes recurse

local function body(tvb, pinfo, tree, depth)
    local len = tvb:len()
    if len < 2 then
        tree:add_proto_expert_info(e_short)
        return "short"
    end
    local ver = tvb(0, 1):uint()
    local ty = tvb(1, 1):uint()
    local name = TYPES[ty] or string.format("type 0x%02x", ty)
    tree:add(f.version, tvb(0, 1))
    if ver ~= 2 and ver ~= 3 then tree:add_proto_expert_info(e_ver) end
    tree:add(f.type, tvb(1, 1))

    if ty == 0x01 then
        if len < 3 then return name end
        tree:add(f.ttl, tvb(2, 1))
        local s = cert(tvb, 3, tree)
        return "ANNOUNCE " .. (s or "")
    elseif ty == 0x02 or ty == 0x05 then
        local hdr = DATA_HDR + ((ty == 0x05) and CERT_LEN or 0)
        if len < hdr + TAG_LEN then
            tree:add_proto_expert_info(e_short)
            return name .. " (short)"
        end
        tree:add(f.ttl, tvb(2, 1))
        tree:add(f.epoch, tvb(3, 8))
        local dst, src = ek(tvb(11, 16)), ek(tvb(27, 16))
        tree:add(f.dst, tvb(11, 16), dst)
        tree:add(f.src, tvb(27, 16), src)
        tree:add(f.nonce, tvb(43, 12))
        if ty == 0x05 then cert(tvb, DATA_HDR, tree, "Sender's certificate (first contact)") end
        local ct = len - hdr - TAG_LEN
        if ct > 0 then tree:add(f.ciphertext, tvb(hdr, ct)) end
        tree:add(f.tag, tvb(len - TAG_LEN, TAG_LEN))
        return string.format("%s %s → %s, %d sealed bytes, ttl %d",
            name, src:sub(1, 13), dst:sub(1, 13), ct, tvb(2, 1):uint())
    elseif ty == 0x03 or ty == 0x06 then
        if len < 26 then
            tree:add_proto_expert_info(e_short)
            return name .. " (short)"
        end
        tree:add(f.qid, tvb(2, 8))
        local tgt = hex16(tvb(10, 16))
        tree:add(f.target, tvb(10, 16), tgt)
        cert(tvb, 26, tree, "Asker's certificate")
        return string.format("%s %s… (query %s)", name, tgt:sub(1, 8), tvb(2, 8):bytes():tohex():lower():sub(1, 8))
    elseif ty == 0x04 then
        if len < 11 then
            tree:add_proto_expert_info(e_short)
            return name .. " (short)"
        end
        tree:add(f.qid, tvb(2, 8))
        local count = tvb(10, 1):uint()
        tree:add(f.count, tvb(10, 1))
        local off = 11
        for i = 1, count do
            if len < off + 1 + CERT_LEN then
                tree:add_proto_expert_info(e_short)
                break
            end
            local kind = tvb(off, 1):uint()
            local start = off
            local et = tree:add(p, tvb(off, 1), "Contact " .. i)
            et:add(f.entry_kind, tvb(off, 1))
            local s = cert(tvb, off + 1, et)
            off = off + 1 + CERT_LEN
            if kind == 0 then
                local n = link(tvb, off, et)
                if not n then break end
                off = off + n
            end
            et:set_len(off - start)
            et:append_text(": " .. (s or "") .. ((kind == 0) and "" or " (via responder)"))
        end
        return string.format("NODES %d contacts (query %s)", count, tvb(2, 8):bytes():tohex():lower():sub(1, 8))
    elseif ty == 0x07 then
        if len < 10 then return name end
        tree:add(f.qid, tvb(2, 8))
        local n, nm = name_op(tvb, 10, tree, "Registration")
        if n and len > 10 + n then
            local more = tvb(10 + n, 1):uint()
            if more == 1 then name_op(tvb, 11 + n, tree, "Latest operation") end
        end
        return "NAMES " .. (nm and (nm .. ".ek") or "")
    elseif ty == 0x0a then
        if len < 19 then return name .. " (short)" end
        tree:add(f.ttl, tvb(2, 1))
        local tgt = hex16(tvb(3, 16))
        tree:add(f.target, tvb(3, 16), tgt)
        local s = cert(tvb, 19, tree, "Asker's certificate")
        return "PUNCH_REQ reach " .. tgt:sub(1, 8) .. "… for " .. (s or "")
    elseif ty == 0x0b then
        if len < 3 + CERT_LEN then return name .. " (short)" end
        tree:add(f.ttl, tvb(2, 1))
        local s = cert(tvb, 3, tree, "Asker's certificate")
        link(tvb, 3 + CERT_LEN, tree)
        return "PUNCH greet " .. (s or "")
    elseif ty == 0x09 then
        if len < ENV_HDR then
            tree:add_proto_expert_info(e_short)
            return name .. " (short)"
        end
        tree:add(f.ttl, tvb(2, 1))
        local d, s = hex16(tvb(3, 16)), hex16(tvb(19, 16))
        tree:add(f.env_dst, tvb(3, 16), d)
        tree:add(f.env_src, tvb(19, 16), s)
        local inner = "empty"
        if len > ENV_HDR and depth < 9 then
            local it = tree:add(p, tvb(ENV_HDR), "Inner packet")
            inner = body(tvb(ENV_HDR):tvb(), pinfo, it, depth + 1)
            it:append_text(": " .. inner)
        end
        return string.format("ROUTED %s…→%s… [%s]", s:sub(1, 8), d:sub(1, 8), inner)
    end
    return name
end

dissect = function(tvb, pinfo, tree)
    pinfo.cols.protocol = "epochnet"
    local t = tree:add(p, tvb(), "epochnet")
    local info = body(tvb, pinfo, t, 0)
    t:append_text(", " .. info)
    pinfo.cols.info = info
    return tvb:len()
end

function p.dissector(tvb, pinfo, tree)
    return dissect(tvb, pinfo, tree)
end

-- recognise epochnet on any UDP port: right version, known type, sane length
local function heuristic(tvb, pinfo, tree)
    local len = tvb:len()
    local v = (len >= 1) and tvb(0, 1):uint() or 0
    if len < 3 or (v ~= 2 and v ~= 3) then return false end
    local ty = tvb(1, 1):uint()
    local ok = (ty == 0x01 and len == 3 + CERT_LEN)
        or (ty == 0x02 and len >= DATA_HDR + TAG_LEN)
        or (ty == 0x05 and len >= DATA_HDR + CERT_LEN + TAG_LEN)
        or ((ty == 0x03 or ty == 0x06) and len == 26 + CERT_LEN)
        or (ty == 0x04 and len >= 11)
        or (ty == 0x07 and len >= 10 + 2 + 32 + 4 + 24 + 64 + 1)
        or (ty == 0x0a and len == 19 + CERT_LEN)
        or (ty == 0x0b and len >= 3 + CERT_LEN + 7)
        or (ty == 0x09 and len > ENV_HDR + 2 and tvb(ENV_HDR, 1):uint() == v)
    if not ok then return false end
    dissect(tvb, pinfo, tree)
    pinfo.conversation = p
    return true
end

DissectorTable.get("ethertype"):add(0x88B5, p)
DissectorTable.get("udp.port"):add(7700, p)
p:register_heuristic("udp", heuristic)

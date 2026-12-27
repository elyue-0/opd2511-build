"""Read the fixed Canoe interconnect topology and cross-check the archived qnoc module."""
from collections import defaultdict, deque
import re
from struct import iter_unpack, unpack_from

from board_timing.check import need, one
from board_timing.rpmh import symbol, u


def field(text, key):
    return one(re.findall(r"\."+key+r"\s*=\s*(\w+)", text), "ICC field "+key)


def fields(text, key):
    values = re.findall(r"\."+key+r"\s*=\s*\{([^}]+)\}", text)
    return re.findall(r"\w+", one(values, "ICC list "+key)) if values else []


def declarations(text, kind):
    rows = re.findall(r"(?ms)^static struct qcom_icc_"+kind+r" (\w+) = \{(.*?)^\};", text)
    need(rows and len(dict(rows)) == len(rows), "duplicate ICC "+kind)
    return dict(rows)


def array(text, name):
    return one(re.findall(r"(?ms)^static [^\n]+\*"+name+r"\[\] = \{(.*?)^\};", text), "ICC array "+name)


def pointers(module):
    """Read static ABS64 references by section and offset, without loading the module."""
    refs = {}
    for i, h in enumerate(module.headers):
        if h[1] != 4:
            continue
        for off, info, addend in iter_unpack("<QQq", module.section(i)):
            if info & 0xffffffff == 257:
                destination, base = module.symbols[info >> 32]
                need((h[7], off) not in refs, "duplicate ICC relocation")
                refs[h[7], off] = (destination, base+addend)
    return refs


class Fabric:
    """Binder for this revision's OF table slots, links, bus clock managers and voters."""
    def __init__(self, graph, files, module):
        self.graph = graph
        self.module = module
        self.refs = pointers(module)
        self.data = files["canoe.c"]
        self.providers, self.routes, self.outputs, self.regions = {}, {}, {}, {}
        self.voters, self.bcms, self.labels = {}, {}, {}
        self.members = defaultdict(set)
        self.handles = {n.scalar("phandle"): n for n in graph.nodes.values() if "phandle" in n.properties}
        self.objects = declarations(self.data, "node")
        self.ids = {k: v for k, v in graph.defines.items() if k.startswith(("MASTER_", "SLAVE_"))}
        need(len(self.ids) == len(self.objects) == len(set(self.ids.values())), "duplicate ICC node ID")
        enum = one(re.findall(r"(?s)enum \{\s*(VOTER_IDX_[^}]+)\};", self.data), "voter enum")
        self.enum = re.findall(r"\bVOTER_IDX_\w+", enum)
        self.validate_api(files)
        for desc, block in declarations(self.data, "desc").items():
            self.provider(desc, block)
        need(self.ids.keys() == self.routes.keys() and all(v in self.routes for links in self.routes.values()
                                                            for v in links), "disconnected ICC definition")
        for name, block in declarations(self.data, "bcm").items():
            self.bcm(name, block)
        need(self.voters.keys() == self.bcms.keys(), "unresolved BCM")
        need(all(len(names) <= 3 for names in self.members.values()), "BCM fan-in")
        self.attach_voters()

    @staticmethod
    def validate_api(files):
        header = files["icc-rpmh.h"]
        need(re.search(r"#define MAX_LINKS\s+128\b", header) and
             re.search(r"#define MAX_BCM_PER_NODE\s+3\b", header) and
             re.search(r"#define QCOM_ICC_NUM_BUCKETS\s+5\b", files["qcom,icc.h"]), "ICC structure layout")
        need("icc_link_create(node, qn->links[j]);" in files["icc-rpmh.c"] and
             "of_bcm_voter_get(qp->dev, desc->voters[i])" in files["icc-rpmh.c"] and
             'of_property_match_string(np, "qcom,bcm-voter-names", name)' in files["bcm-voter.c"] and
             'of_parse_phandle(np, "qcom,bcm-voters", idx)' in files["bcm-voter.c"] and
             "path = path_find(dev, src_data->node, dst_data->node);" in files["core.c"] and
             "list_add_tail(&tmp->search_list, &edge_list);" in files["core.c"], "ICC provider API")

    def string(self, table, index):
        group, start, length = self.module.location(table)
        need(0 <= index*8 < length, "ICC name slot")
        section, offset = self.refs[group, start+8*index]
        data = self.module.section(section)
        return data[offset:data.index(b"\0", offset)].decode()

    def provider(self, desc, block):
        base = desc.removeprefix("canoe_")
        compat = "qcom,canoe-"+base
        n = one((v for v in self.graph.nodes.values() if v.strings("compatible") == [compat]
                 and v.enabled()), "ICC provider "+compat)
        need(re.search(r'\.compatible = "'+compat+r'",\s*\.data = &'+desc+r"\}", self.data)
             and "alias=of:N*T*C"+compat in self.module.info and n.scalar("#interconnect-cells") == 1,
             "ICC provider match")
        tables = {k: field(block, k) for k in ("nodes", "bcms", "voters")}
        for key, table in tables.items():
            need(table == base+"_"+key and ".num_"+key+" = ARRAY_SIZE("+table+")" in block, "ICC table")
            if table in self.module.objects:
                self.module.references(desc, table)
        pairs = re.findall(r"\[(\w+)\] = &(\w+)", array(self.data, tables["nodes"]))
        slots = {self.ids[k]: (k, v) for k, v in pairs}
        need(len(slots) == len(pairs), "duplicate ICC slot")
        self.module.slots(tables["nodes"], slots, exact=True)
        self.providers[u.path(n)] = base
        for idx, (tag, name) in slots.items():
            self.node(base, idx, tag, name)
        entries = re.findall(r'\[(VOTER_IDX_\w+)\] = "(\w+)"', array(self.data, tables["voters"]))
        dt_names, values = n.strings("qcom,bcm-voter-names"), n.cells("qcom,bcm-voters")
        need(len(dt_names) == len(set(dt_names)) == len(values) == len(entries)
             and set(dt_names) == {v for _, v in entries}, "voter names")
        tags = {}
        for key, label in entries:
            # Linux uses the voter name for the DT lookup. Its C array can be sparse.
            index = self.enum.index(key)
            need(self.string(tables["voters"], index) == label, "compiled voter name")
            target = self.handles.get(values[dt_names.index(label)])
            need(target and target.enabled() and target.strings("compatible") == ["qcom,bcm-voter"],
                 "disabled BCM voter")
            need(self.labels.setdefault(label, target) is target, "inconsistent BCM voter")
            tags[key] = label
        bcms = re.findall(r"&(\w+)", array(self.data, tables["bcms"]))
        if bcms:
            self.module.slots(tables["bcms"], {i: (v, v) for i, v in enumerate(bcms)}, exact=True)
        for item in bcms:
            self.voters.setdefault(item, {})[base] = tags

    def node(self, provider, idx, tag, name):
        block = self.objects[name]
        links = fields(block, "links")
        q = self.module.value(name)
        need(len(q) == 448 and field(block, "id") == tag and tag not in self.routes
             and self.string(name, 0) == name, "ICC node identity")
        # Check the fixed 128 u16 link slots and four adjacent u16 fields in ELF64.
        need(unpack_from("<128H", q, 8) == tuple(self.ids[x] for x in links)+(0,)*(128-len(links))
             and unpack_from("<4H", q, 264) == (idx, len(links), int(field(block, "channels")),
                                                int(field(block, "buswidth"))), "compiled ICC links "+tag)
        need((not links and ".num_links" not in block) or int(field(block, "num_links")) == len(links),
             "ICC link count")
        self.outputs[provider, idx] = tag
        self.routes[tag] = links
        self.regions[tag] = provider

    def bcm(self, name, block):
        voter = field(block, "voter_idx")
        labels = {tags[voter] for tags in self.voters[name].values()}
        label = one(labels, "BCM voter mismatch")
        resource = one(re.findall(r'\.name = "(\w+)"', block), "BCM resource")
        members = fields(block, "nodes")
        keep = ".keepalive = true" in block
        section, start, length = self.module.location(name)
        q = self.module.value(name)
        need(self.string(name, 0) == resource and length == 176+len(members)*8 and
             len(members) == int(field(block, "num_nodes")) == unpack_from("<Q", q, 168)[0] and
             unpack_from("<I", q, 160)[0] == self.enum.index(voter) and q[113] == keep,
             "compiled BCM "+name)
        for i, key in enumerate(members):
            need(self.refs[section, start+176+8*i] == self.module.location(key)[:2], "compiled BCM member")
            self.members[field(self.objects[key], "id")].add(name)
        self.bcms[name] = dict(resource=resource, voter=label, keepalive=keep, providers=sorted(self.voters[name]))

    def attach_voters(self):
        g = self.graph
        apps = symbol(g, "apps_bcm_voter")
        need(self.labels["hlos"] is apps and apps.parent is symbol(g, "apps_rsc_drv2"), "HLOS voter")
        crm = symbol(g, "disp_crm")
        block = u.block(g.base, "disp_crm")
        u.names(crm, block, "label")
        u.names(crm, block, "compatible")
        self.crm = {}
        for mode, ids in (("hw", list(range(9))), ("sw", [1])):
            need(g.numbers(crm, block, "qcom,"+mode+"-drv-ids") == ids, "display CRM drivers")
            for i, drv in enumerate(ids):
                key = f"disp_crm_{mode}_{i}"
                label = key+"_bcm_voter"
                n = symbol(g, label)
                source = u.block(g.base, label)
                need(self.labels[key] is n and u.names(n, source, "qcom,crm-name") == ["disp_crm"] and
                     g.numbers(n, source, "qcom,crm-client-idx") == [drv] and
                     g.numbers(n, source, "qcom,crm-pwr-states") == [2 if mode == "hw" else 1]
                     and ("qcom,crm-sw-client" in n.properties) == (mode == "sw"), "display CRM voter")
                self.crm[key] = dict(mode=mode, driver_id=drv, states=n.scalar("qcom,crm-pwr-states"))

    def endpoint(self, handle, index):
        n = self.handles.get(handle)
        need(n and n.enabled() and u.path(n) in self.providers and n.scalar("#interconnect-cells") == 1,
             "unknown interconnect")
        key = self.providers[u.path(n)], index
        need(key in self.outputs, "ICC selector outside provider")
        return self.outputs[key]

    def path(self, source, destination):
        queue = deque([[source]])
        seen = {source}
        while queue:
            path = queue.popleft()
            if path[-1] == destination:
                bcms = sorted(set().union(*(self.members[k] for k in path)))
                voters = {self.bcms[b]["voter"] for b in bcms}
                return dict(nodes=path, providers=[self.regions[k] for k in path],
                            selectors=[self.ids[k] for k in path], bcm_objects=bcms, voter=one(voters, "ICC voter"))
            for target in self.routes[path[-1]]:
                if target not in seen:
                    seen.add(target)
                    queue.append(path + [target])
        raise ValueError("no directed ICC route")

    def paths(self, n):
        names, cells = n.strings("interconnect-names"), n.cells("interconnects")
        need(names and len(set(names)) == len(names) and len(cells) == 4*len(names), "ICC path width")
        return {key: self.path(self.endpoint(*cells[i:i+2]), self.endpoint(*cells[i+2:i+4]))
                for key, i in zip(names, range(0, len(cells), 4), strict=True)}

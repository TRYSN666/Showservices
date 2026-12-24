#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""showservices - 服务器业务服务面板 (TUI + CLI).

用法:
    showservices                      # TUI 面板: 项目大类 → 详细业务
    showservices table                # 终端表格 (非交互场景)
    showservices --json               # JSON 输出

扫描范围(只列用户自行部署的业务,不列系统自带):
  * systemd: unit 文件位于 /etc/systemd/system/ 下,或 ExecStart /
    WorkingDirectory 等引用 /root、/opt、/srv、/home/<user> 等用户目录。
  * docker:  主机上的全部容器(docker 引擎本身是包安装的系统服务,不列)。
  * process: 用户目录下的独立程序/脚本，同项目合并并排除已归属服务/容器的进程。
  * 配置归属: 解析 unit 路径软链；wg-quick 实例通过接口配置文件识别。

状态语义:
  * active   正在工作(systemd ActiveState=active,oneshot 守卫类跑完退出也算;
            容器 running)。
  * inactive 曾经工作过但现在关闭:有运行历史(journal / ExecMainStartTimestamp)
            或 UnitFileState=enabled,或容器曾运行后退出。

端口归属: 按进程 cgroup 匹配 ss 监听套接字,子进程端口一并计入所属 unit;
docker 查询发布映射、host 网络监听和容器内部实际监听；另列 Unix socket。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import unicodedata
from pathlib import Path

try:
    import curses
except ImportError:  # 无 curses 的环境 (如 Windows) 自动退化为表格输出
    curses = None

HERE = Path(__file__).resolve().parent
_scan_warnings = []


def scan_warning(message):
    if message not in _scan_warnings:
        _scan_warnings.append(message)

# ---------------------------------------------------------------- helpers

def run(cmd, timeout=25):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if p.returncode and cmd[0] in ("systemctl", "docker", "ss", "nsenter"):
            scan_warning("%s 查询失败，部分结果可能不完整" % cmd[0])
        return p.stdout
    except (subprocess.TimeoutExpired, OSError):
        if cmd[0] in ("systemctl", "docker", "ss", "nsenter"):
            scan_warning("%s 不可用或查询超时，部分结果可能不完整" % cmd[0])
        return ""


# ------------------------------------------------------------- systemd 侧

SHOW_PROPS = [
    "Id", "LoadState", "ActiveState", "SubState", "UnitFileState",
    "FragmentPath", "ControlGroup", "MainPID", "ExecMainStartTimestamp",
    "Description", "ExecStart", "ExecStartPre", "ExecStartPost",
    "ExecStop", "ExecStopPost", "ExecReload", "WorkingDirectory",
    "EnvironmentFile", "EnvironmentFiles", "ConfigurationDirectory",
    "DropInPaths", "Listen", "Triggers", "TriggeredBy",
]

USER_PATH_ROOTS = (
    "/root", "/opt", "/srv", "/data", "/home",
    "/usr/local/lib/gw67-dual", "/usr/local/bin", "/usr/local/sbin",
)

INFRA_SUFFIXES = (".target", ".mount", ".swap", ".slice", ".path", ".socket",
                  ".device", ".automount", ".scope")

SYSTEM_DENY_PREFIXES = (
    "systemd-", "user@", "getty", "dbus", "ssh", "sshd", "docker",
    "containerd", "cron", "crond", "rsyslog", "syslog", "auditd",
    "apparmor", "snapd", "snap.", "apt", "man-db", "e2scrub", "fstrim",
    "lightdm", "polkit", "packagekit", "fwupd", "thermald", "smartd",
    "acpid", "lvm2", "lxcfs", "open-iscsi", "blk-availability", "networkd",
    "resolved", "boot-", "import-state", "firstboot", "hwclock", "hw-clock",
    "kmod-", "udisks2", "upower", "colord", "rtkit", "switcheroo",
    "ModemManager", "accounts-daemon", "networking", "network-online",
    "ifquery", "ifup", "ifdown", "chrony", "ntp", "session-", "umount.",
    "dev-", "sys-", "proc-", "tmp.", "var-", "run.", "local-fs", "remote-fs",
    "emergency", "rescue", "shutdown", "halt", "poweroff", "reboot",
    "final-", "graphical", "multi-user", "basic.target", "paths.target",
    "sockets.target", "timers.target", "slices", "sys-module", "sys-kernel",
    "sys-subsystem", "sys-devices", "sysroot.", "usr-merge", "nftables",
    "smbd", "nmbd",
)

ABS_PATH_RE = re.compile(r"/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*")
TEMPLATE_RE = re.compile(r"@\.")
_XESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")


def unescape_unit(name):
    """仅用于可读显示；systemctl 查询须保留原始单元名的转义。"""
    if "\\" not in name:
        return name
    return _XESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), name)


def systemctl_show(names):
    props = {}
    for i in range(0, len(names), 100):
        chunk = names[i:i + 100]
        cmd = ["systemctl", "show", "--no-pager"]
        for prop in SHOW_PROPS:
            cmd += ["-p", prop]
        cmd += chunk
        text = run(cmd, timeout=40)
        # systemctl show 以空行分隔单元块; 块内属性按字母序输出,
        # Id= 位于块中部, 因此必须整块收集后再取 Id。
        cur = {}
        for line in text.splitlines() + [""]:
            if not line.strip():
                name = ""
                if cur:
                    name = cur.get("Id") or ""
                    if not name:
                        parts = (cur.get("Names") or "").split()
                        name = parts[0] if parts else ""
                if name:
                    props[name] = cur
                cur = {}
                continue
            if "=" in line:
                k, _, v = line.partition("=")
                if k and k not in cur:
                    cur[k] = v
    return props


def _json_items(out, *wrapped_keys):
    """systemctl --output=json 在不同版本下可能是裸数组或 {"units": [...]}."""
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in wrapped_keys:
            if isinstance(data.get(key), list):
                return data[key]
    return []


def list_unit_names():
    names = set()
    out = run(["systemctl", "list-unit-files", "--output=json", "--no-pager"])
    for u in _json_items(out, "unit_files"):
        n = u.get("unit_file") or u.get("name")
        if n:
            names.add(n)
    out = run(["systemctl", "list-units", "--all", "--output=json", "--no-pager"])
    for u in _json_items(out, "units"):
        n = u.get("unit") or u.get("name")
        if n:
            names.add(n)
    return names


def deny_hit(name):
    stem = name.rsplit(".", 1)[0] if "." in name else name
    for pref in SYSTEM_DENY_PREFIXES:
        # 只有显式带分隔符的条目表示整个命名空间，其余按完整名称匹配。
        if pref.endswith(("-", ".", "@")):
            hit = stem.startswith(pref)
        else:
            hit = stem.split("@", 1)[0] == pref
        if hit:
            return True
    return False


def unit_is_user(name, props):
    if name.endswith(INFRA_SUFFIXES):
        return False
    if TEMPLATE_RE.search(name):
        return False
    if props.get("LoadState") == "not-found":
        return False
    frag = props.get("FragmentPath", "")
    user_ref = bool(extract_path(props) or unit_config_path(name))
    local_override = "/etc/systemd/system/" in props.get("DropInPaths", "")
    if frag.startswith("/etc/systemd/system/"):
        return not deny_hit(name)
    if frag:
        return user_ref or (local_override and not deny_hit(name))
    return False


def unit_journal_history(name):
    out = run(["journalctl", "-u", name, "-n", "1", "-q", "--no-pager", "-o", "cat"],
              timeout=12)
    return bool(out.strip())


# --------------------------------------------------------------- 路径提取

LEAF_NAMES = {
    "dist", "bin", "lib", "lib64", "sbin", "src", "var", "run", "log",
    "logs", "data", "config", "conf", "etc", "deploy", "scripts", "public",
    "assets", "build",
}


def project_root(p):
    p = p.rstrip("/")
    if not p.startswith("/"):
        return ""
    p = os.path.realpath(p)
    if p.startswith("/root/software/"):
        business = p[len("/root/software/"):].split("/", 1)[0]
        return "/root/software/" + business
    if p == "/usr/local/lib/gw67-dual" or p.startswith("/usr/local/lib/gw67-dual/"):
        return "/usr/local/lib/gw67-dual"
    parts = p.strip("/").split("/")
    if len(parts) >= 3 and parts[0] in ("root", "opt", "srv", "data") \
            and parts[1] not in LEAF_NAMES:
        return "/" + parts[0] + "/" + parts[1]
    if len(parts) >= 3 and parts[0] == "home" and parts[2] not in LEAF_NAMES:
        return "/home/" + parts[1] + "/" + parts[2]
    while len(parts) > 2 and parts[-1] in LEAF_NAMES:
        parts.pop()
    return "/" + "/".join(parts)


def extract_path(props):
    order = ("WorkingDirectory", "ExecStart", "ExecStartPre", "ExecStartPost",
             "ExecStop", "ExecStopPost", "ExecReload", "EnvironmentFile", "EnvironmentFiles")
    found = []
    for rank, key in enumerate(order):
        v = props.get(key) or ""
        for m in ABS_PATH_RE.finditer(v):
            p = os.path.realpath(m.group(0).rstrip(".,;:"))
            for root in USER_PATH_ROOTS:
                if p == root or p.startswith(root + "/"):
                    found.append((rank, p))
                    break
    for directory in (props.get("ConfigurationDirectory") or "").split():
        p = os.path.realpath(os.path.join("/etc", directory))
        if any(p == root or p.startswith(root + "/") for root in USER_PATH_ROOTS):
            found.append((len(order), p))
    if not found:
        return ""
    found.sort()
    return project_root(found[0][1])


WIREGUARD_CONFIG_DIR = Path("/etc/wireguard")
WIREGUARD_UNIT_RE = re.compile(r"wg-quick@([A-Za-z0-9_=+.-]{1,15})\.service")


def unit_config_path(name):
    """包提供的 wg-quick unit，其实例配置才是用户部署的依据；不读取密钥。"""
    match = WIREGUARD_UNIT_RE.fullmatch(name)
    if not match:
        return ""
    config = WIREGUARD_CONFIG_DIR / (match[1] + ".conf")
    if not config.is_file():
        return ""
    return project_root(str(config.resolve().parent))


def wireguard_ports(name):
    match = WIREGUARD_UNIT_RE.fullmatch(name)
    if not match or not shutil.which("wg"):
        return []
    value = run(["wg", "show", match[1], "listen-port"]).strip()
    return [(int(value), "udp")] if value.isdecimal() and 0 < int(value) <= 65535 else []


def wireguard_rows(rows):
    """wg-quick 以外创建的内核接口没有进程 PID，也需要展示实际监听。"""
    if not shutil.which("wg"):
        return []
    covered = {match[1] for row in rows
               if (match := WIREGUARD_UNIT_RE.fullmatch(row["name"]))}
    result = []
    for line in run(["wg", "show", "all", "listen-port"]).splitlines():
        fields = line.split()
        if len(fields) != 2 or fields[0] in covered or not fields[1].isdecimal():
            continue
        interface, port = fields[0], int(fields[1])
        if not 0 < port <= 65535:
            continue
        result.append(dict(name="wireguard:" + interface, kind="wireguard",
                           status="active", substate="up", ports=[(port, "udp")],
                           path=unit_config_path("wg-quick@%s.service" % interface),
                           pid=0, cgroup="", fragment="",
                           description="WireGuard 内核接口 " + interface))
    return result


# --------------------------------------------------------------- 端口归属

_cgroup_cache = {}


def proc_cgroup(pid):
    if pid in _cgroup_cache:
        return _cgroup_cache[pid]
    lines = []
    try:
        with open("/proc/%d/cgroup" % pid, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.strip().split(":", 2)
                if len(parts) == 3:
                    lines.append(parts[2])
    except OSError:
        pass
    _cgroup_cache[pid] = lines
    return lines


def parse_inet_sockets(text):
    """兼容 ss 单协议/多协议格式；只收集 TCP LISTEN 和未连接 UDP。"""
    socks = {}
    for line in text.splitlines():
        cols = line.split()
        if not cols:
            continue
        if cols[0] in ("tcp", "udp"):
            proto, cols = cols[0], cols[1:]
        else:
            proto = "tcp" if cols[0] == "LISTEN" else "udp"
        if len(cols) < 5 or cols[0] not in ("LISTEN", "UNCONN"):
            continue
        local = cols[3]
        try:
            port = int(local.rsplit(":", 1)[1])
        except (ValueError, IndexError):
            continue
        for pid in re.findall(r"pid=(\d+)", line):
            socks.setdefault(int(pid), []).append((proto, port, local))
    for pid, entries in list(socks.items()):
        seen = set()
        dedup = []
        for e in entries:
            key = (e[0], e[1])
            if key not in seen:
                seen.add(key)
                dedup.append(e)
        socks[pid] = dedup
    return socks


def listen_sockets():
    if not shutil.which("ss"):
        scan_warning("缺少 ss，无法查询监听端口")
        return {}
    return parse_inet_sockets(run(["ss", "-H", "-tulnp"]))


def unix_sockets():
    sockets = {}
    if not shutil.which("ss"):
        return sockets
    for line in run(["ss", "-H", "-xlnp"]).splitlines():
        cols = line.split()
        if len(cols) < 8 or cols[0] not in ("u_str", "u_seq") or cols[1] != "LISTEN":
            continue
        address = cols[4]
        if address == "*":
            continue
        for pid in re.findall(r"pid=(\d+)", line):
            sockets.setdefault(int(pid), set()).add(address)
    return sockets


def ports_for_cgroup(cg, socks):
    if not cg or not socks:
        return []
    cg = cg.rstrip("/")
    out = set()
    for pid, entries in socks.items():
        for cgl in proc_cgroup(pid):
            if cgl == cg or cgl.startswith(cg + "/"):
                for proto, port, _bind in entries:
                    out.add((port, proto))
                break
    return sorted(out)


# ------------------------------------------------------------- docker 侧

def docker_rows(socks=None):
    rows = []
    if not shutil.which("docker"):
        return rows
    socks = socks if socks is not None else listen_sockets()
    ids = run(["docker", "ps", "-aq", "--no-trunc"], timeout=45).split()
    containers = []
    for i in range(0, len(ids), 100):
        containers.extend(_json_items(run(["docker", "inspect"] + ids[i:i + 100], timeout=45)))
    for c in containers:
        name = (c.get("Name") or "").lstrip("/")
        if not name:
            continue
        state = c.get("State") or {}
        config = c.get("Config") or {}
        network = c.get("NetworkSettings") or {}
        mode = (c.get("HostConfig") or {}).get("NetworkMode", "")
        pid = int(state.get("Pid") or 0)
        active = state.get("Running", False)
        published = set()
        mappings = []
        for destination, bindings in (network.get("Ports") or {}).items():
            try:
                internal, proto = destination.split("/")
                for binding in bindings or []:
                    host = int(binding["HostPort"])
                    published.add((host, proto))
                    mappings.append("%s:%d → %s" % (binding.get("HostIp", "*"), host, destination))
            except (ValueError, KeyError, TypeError):
                continue
        # host 模式没有 PortBindings，按进程 cgroup 匹配宿主机监听。
        cg = proc_cgroup(pid) if pid else []
        container_id = c.get("Id", "")
        bases = [base for base in cg if base != "/" and container_id and container_id in base]
        listeners = set()
        for owner, entries in socks.items():
            if owner == pid or any(
                    current == base or current.startswith(base + "/")
                    for current in proc_cgroup(owner) for base in bases):
                listeners.update((port, proto) for proto, port, _ in entries)
        internal_ports = set()
        if active and pid and mode not in ("host", "none"):
            if shutil.which("nsenter"):
                observed = parse_inet_sockets(run(
                    ["nsenter", "-t", str(pid), "-n", "ss", "-H", "-tulnp"], timeout=8))
                for owner, entries in observed.items():
                    # 排除 Docker 内置 DNS 等宿主机进程。
                    if owner == pid or any(
                            current == base or current.startswith(base + "/")
                            for current in proc_cgroup(owner) for base in bases):
                        internal_ports.update((port, proto) for proto, port, _ in entries)
            else:
                scan_warning("缺少 nsenter，无法查询 Docker 容器内部实际监听端口")
        labels = config.get("Labels") or {}
        workdir = labels.get("com.docker.compose.project.working_dir", "")
        if not workdir:
            sources = [m.get("Source", "") for m in c.get("Mounts", []) if m.get("Type") == "bind"]
            workdir = next((source for source in sources
                            if any(os.path.realpath(source).startswith(root + "/") for root in USER_PATH_ROOTS)), "")
        ports = published | (listeners if mode == "host" else set())
        scope = "host" if mode == "host" else ("published" if published else "container")
        if not ports and active and mode != "host":
            ports = internal_ports
        rows.append(dict(
            name=name, kind="docker", status="active" if active else "inactive",
            substate=state.get("Status", ""), ports=sorted(ports), path=project_root(workdir) if workdir else "",
            pid=pid, cgroup=" · ".join(cg), fragment="", description=config.get("Image", ""),
            network_mode=mode, port_scope=scope, published_ports=sorted(published),
            container_ports=sorted(listeners if mode == "host" else internal_ports),
            declared_ports=sorted((config.get("ExposedPorts") or {}).keys()),
            port_mappings=mappings, container_id=container_id,
        ))
    return rows


# ------------------------------------------------------------------- 扫描

def read_processes(proc_root=Path("/proc")):
    """只在内存中检查命令参数用于定位脚本，不把参数（可能含凭据）输出。"""
    processes = {}
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return processes
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == os.getpid():
            continue
        try:
            stat = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            if stat[0] in ("Z", "X"):
                continue
            processes[pid] = dict(
                ppid=int(stat[1]), exe=os.readlink(entry / "exe").removesuffix(" (deleted)"),
                cwd=os.readlink(entry / "cwd"),
                args=[os.fsdecode(a) for a in (entry / "cmdline").read_bytes().split(b"\0") if a],
                comm=(entry / "comm").read_text().strip(), cgroups=proc_cgroup(pid),
            )
        except (OSError, ValueError, IndexError):
            # 扫描期间退出的进程和无权访问的 /proc 条目不影响其他业务。
            continue
    return processes


def process_project(process):
    def business(path):
        resolved = os.path.realpath(path)
        if not any(resolved.startswith(root + "/") for root in USER_PATH_ROOTS):
            return ""
        root = project_root(resolved)
        # 直接放在用户主目录/bin 下的脚本或程序没有额外项目目录。
        if root == resolved and os.path.isfile(resolved):
            root = str(Path(resolved).parent)
        if root in USER_PATH_ROOTS or root == "/root/software":
            return ""
        return root

    exe = process["exe"]
    name = Path(exe).name
    runtime = bool(re.fullmatch(r"python[\d.]*|node(?:js)?|ruby[\d.]*|perl|php[\d.]*|bash|sh|dash|zsh|deno|bun", name))
    if not runtime:
        return "" if deny_hit(name) else business(exe)
    # shell/python -c 等临时命令不能只因 cwd 在业务目录就被当作独立业务。
    for arg in process["args"][1:]:
        if arg == "-m" and process.get("listening"):
            return business(process["cwd"])
        if arg in ("-c", "-e", "-m", "--eval", "--print"):
            return ""
        if arg.startswith("-"):
            continue
        script = os.path.join(process["cwd"], arg)
        if os.path.realpath(script) == str(HERE / "showservices.py"):
            return ""
        return business(script) if os.path.exists(script) else ""
    return ""


def process_rows(services, socks):
    processes = read_processes()
    for pid, process in processes.items():
        process["listening"] = bool(socks.get(pid))
    represented_cgroups = [s["cgroup"].rstrip("/") for s in services
                           if s["kind"] == "systemd" and s.get("cgroup")]
    owned = {s["pid"] for s in services if s.get("pid")}
    owned.add(os.getpid())
    for pid, p in processes.items():
        for cg in p["cgroups"]:
            container = re.search(r"/(?:docker/|docker-[0-9a-f]+\.scope(?:/|$))", cg)
            if container or any(cg == base or cg.startswith(base + "/") for base in represented_cgroups):
                owned.add(pid)
                break

    def is_owned(pid):
        seen = set()
        current = pid
        while current in processes and current not in seen and current not in owned:
            seen.add(current)
            current = processes[current]["ppid"]
        if current in owned:
            owned.update(seen)
            return True
        return False

    candidates = {}
    for pid, p in processes.items():
        if is_owned(pid):
            continue
        path = process_project(p)
        # 监听业务可能通过系统包安装，没有落在用户目录；按实际监听兜底。
        name = Path(p["exe"]).name
        if not path and pid != 1 and socks.get(pid) and not deny_hit(name) and name not in (
                "systemd", "docker-proxy", "bash", "sh", "dash", "zsh"):
            path = "process:" + p["comm"]
        candidates[pid] = path
    groups = {}
    for pid in candidates:
        current, seen = pid, set()
        while current in candidates and current not in seen:
            seen.add(current)
            path = candidates[current]
            if path:
                groups.setdefault(path, []).append(pid)
                break
            current = processes[current]["ppid"]
    rows = []
    for path, pids in sorted(groups.items()):
        pids.sort()
        members = set(pids)
        pid = next((p for p in pids if processes[p]["ppid"] not in members), pids[0])
        p = processes[pid]
        ports = sorted({(port, proto) for member in pids
                        for proto, port, _ in socks.get(member, [])})
        anonymous = path.startswith("process:")
        rows.append(dict(name=path[8:] if anonymous else Path(path).name, kind="process", status="active",
                         substate="running", path="" if anonymous else path, pid=pid, pids=pids,
                         ports=ports, cgroup=" · ".join(p["cgroups"]), fragment="",
                         description="独立进程 · %d 个进程 · %s" % (
                             len(pids), ", ".join(sorted({processes[n]["comm"] for n in pids})))))
    return rows


def socket_unit_ports(props):
    if props.get("ActiveState") != "active":
        return []
    ports = set()
    for address, kind in re.findall(r"(\S+) \((Stream|Datagram)\)", props.get("Listen", "")):
        if address.startswith(("/", "@")):
            continue
        value = address.rsplit(":", 1)[-1]
        if value.isdecimal() and 0 < int(value) <= 65535:
            ports.add((int(value), "tcp" if kind == "Stream" else "udp"))
    return sorted(ports)


def attach_unix_sockets(rows, sockets):
    for row in rows:
        pids = set(row.get("pids", [])) | {row.get("pid", 0)}
        cg = row.get("cgroup", "")
        if row["kind"] == "systemd" and cg:
            pids.update(pid for pid in sockets for current in proc_cgroup(pid)
                        if current == cg or current.startswith(cg + "/"))
        row["unix_sockets"] = sorted({path for pid in pids for path in sockets.get(pid, [])})

def scan():
    t0 = time.time()
    _scan_warnings.clear()
    if os.geteuid() != 0:
        scan_warning("当前不是 root，部分进程及端口归属可能不可见")
    # 缓存只在本轮扫描内复用；刷新时 PID 可能已被其他进程复用。
    _cgroup_cache.clear()
    # 基础设施形态单元(device/slice/target 等)与模板单元本身(@.service)
    # 必被 unit_is_user 拒绝,提前剔除; 模板名还会让 systemctl show 整体中止。
    names = {n for n in list_unit_names()
             if (not n.endswith(INFRA_SUFFIXES) or n.endswith(".socket")) and not TEMPLATE_RE.search(n)}
    props = systemctl_show(sorted(names))
    socks = listen_sockets()
    unix = unix_sockets()
    sockets_by_service = {}
    for name, p in props.items():
        if name.endswith(".socket"):
            for target in (p.get("Triggers") or name[:-7] + ".service").split():
                sockets_by_service.setdefault(target, []).append(p)
    svcs = []
    for name in sorted(names):
        p = props.get(name) or {}
        if name.endswith(".socket"):
            continue
        active = p.get("ActiveState") == "active"
        linked_sockets = sockets_by_service.get(name, [])
        ports = set(ports_for_cgroup(p.get("ControlGroup", ""), socks))
        for socket in linked_sockets:
            ports.update(socket_unit_ports(socket))
        local_socket = any("/etc/systemd/system/" in socket.get("DropInPaths", "")
                           or socket.get("FragmentPath", "").startswith("/etc/systemd/system/")
                           for socket in linked_sockets)
        # 包安装的业务监听者也需展示；基础设施黑名单继续排除。
        if not (unit_is_user(name, p) or (not deny_hit(name) and
                (local_socket or ((active or any(socket_unit_ports(v) for v in linked_sockets)) and ports)))):
            continue
        if not active:
            ran_before = bool(p.get("ExecMainStartTimestamp")) \
                and p.get("ExecMainStartTimestamp") != "n/a"
            deployed = p.get("UnitFileState") == "enabled"
            if not (ran_before or deployed or any(socket_unit_ports(v) for v in linked_sockets) or unit_journal_history(name)):
                continue
        svcs.append({
            "name": name,
            "kind": "systemd",
            "status": "active" if active else "inactive",
            "substate": p.get("SubState") or "",
            "ports": sorted(ports | set(wireguard_ports(name) if active else [])),
            "path": unit_config_path(name) or extract_path(p),
            "pid": int(p.get("MainPID") or 0),
            "cgroup": p.get("ControlGroup", ""),
            "description": (p.get("Description") or "")[:140],
            "fragment": p.get("FragmentPath", ""),
        })
    selected = {row["name"] for row in svcs}
    for name, p in props.items():
        if not name.endswith(".socket") or deny_hit(name) or not socket_unit_ports(p):
            continue
        targets = (p.get("Triggers") or name[:-7] + ".service").split()
        if selected.intersection(targets):
            continue
        svcs.append(dict(name=name, kind="systemd", status="active",
                         substate=p.get("SubState", ""), ports=socket_unit_ports(p),
                         path=extract_path(p), pid=0, cgroup=p.get("ControlGroup", ""),
                         description=p.get("Description", ""), fragment=p.get("FragmentPath", "")))
    rows = svcs + docker_rows(socks)
    rows += process_rows(rows, socks)
    rows += wireguard_rows(rows)
    attach_unix_sockets(rows, unix)
    rows.sort(key=lambda s: (0 if s["status"] == "active" else 1, s["name"].lower()))
    return {
        "scanned_at": time.time(),
        "scan_ms": int((time.time() - t0) * 1000),
        "services": rows,
        "warnings": list(_scan_warnings),
    }


# ------------------------------------------------------------------- CLI

ANSI = {"green": "32", "dim": "2", "bold": "1", "cyan": "36"}


def paint(text, *styles):
    if not sys.stdout.isatty():
        return text
    code = ";".join(ANSI[s] for s in styles if s in ANSI)
    if not code:
        return text
    return "\033[%sm%s\033[0m" % (code, text)


def render_table(data):
    svcs = data["services"]
    n_act = sum(1 for s in svcs if s["status"] == "active")
    n_in = len(svcs) - n_act
    ts = time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(data["scanned_at"]))
    headers = ["NAME", "KIND", "STATUS", "PORTS", "PATH"]
    rows = []
    for s in svcs:
        ports = service_endpoints(s)
        rows.append([s["name"], s["kind"], s["status"], ports, s["path"] or "-"])
    widths = [max(len(headers[i]), max((len(r[i]) for r in rows), default=0))
              for i in range(len(headers))]

    def cell(text, width, style=None):
        padded = text.ljust(width)
        return paint(padded, style) if style else padded

    out = []
    out.append("showservices · %s · %d 个业务服务: %d active / %d inactive"
               % (ts, len(svcs), n_act, n_in))
    out.append("")
    for warning in data.get("warnings", []):
        out.append("提示: " + warning)
    out.append("  ".join(cell(h, widths[i], "dim") for i, h in enumerate(headers)).rstrip())
    out.append(paint("-" * (sum(widths) + 2 * (len(headers) - 1)), "dim"))
    for r in rows:
        style = None
        if r[2] == "active":
            style = "green"
        elif r[2] == "inactive":
            style = "dim"
        cells = [
            cell(r[0], widths[0]),
            cell(r[1], widths[1], "cyan"),
            cell(r[2], widths[2], style),
            cell(r[3], widths[3], "dim"),
            cell(r[4], widths[4], "dim"),
        ]
        out.append("  ".join(cells).rstrip())
    return "\n".join(out)


# ------------------------------------------------------------------- 项目归类

def _merge_ports(svcs):
    out = set()
    for s in svcs:
        for port, proto in s["ports"]:
            out.add((port, proto))
    return out


def build_projects(services):
    """业务路径相同(或开放端口集合相同)的服务归为同一项目大类."""
    by_name = {s["name"]: s for s in services}

    def key_of(s):
        path = s.get("path")
        if path:
            return ("path", os.path.normpath(path))
        if s["name"].endswith(".timer"):
            comp = by_name.get(s["name"][: -len(".timer")] + ".service")
            if comp and comp.get("path"):
                return ("path", os.path.normpath(comp["path"]))
        head = re.split(r"[-@.]", s["name"])[0]
        return ("prefix", head or s["name"])

    groups = {}
    for s in services:
        groups.setdefault(key_of(s), []).append(s)
    projects = [{"name": k[1].rsplit("/", 1)[-1] or k[1], "services": v}
                for k, v in groups.items()]

    # 用户规则: 开放端口集合完全相同的项目视为同一项目
    by_ports = {}
    for p in projects:
        # 容器内部端口可在各个网络空间重复，不能作为项目合并依据。
        if any(s.get("port_scope") == "container" for s in p["services"]):
            continue
        key = frozenset(_merge_ports(p["services"]))
        if key:
            by_ports.setdefault(key, []).append(p)
    absorbed = set()
    for group in by_ports.values():
        if len(group) < 2:
            continue
        group.sort(key=lambda p: -len(p["services"]))
        base = group[0]
        for other in group[1:]:
            absorbed.add(id(other))
            base["services"].extend(other["services"])
    projects = [p for p in projects if id(p) not in absorbed]

    for p in projects:
        svcs = p["services"]
        p["active"] = sum(1 for s in svcs if s["status"] == "active")
        p["ports"] = sorted(_merge_ports(svcs))
        p["paths"] = sorted({s["path"] for s in svcs if s.get("path")})
        p["unix_sockets"] = sorted({path for s in svcs for path in s.get("unix_sockets", [])})
    # 同名目录仍是不同项目；出现重名时展示完整路径以便区分。
    labels = [p["name"] for p in projects]
    for p in projects:
        if labels.count(p["name"]) > 1:
            p["name"] = " · ".join(p["paths"]) if p["paths"] else p["name"] + " (无路径)"
    projects.sort(key=lambda p: (-len(p["services"]), p["name"]))
    return projects


# ------------------------------------------------------------------------ TUI

def dw(text):
    """终端显示宽度, CJK 全角按 2 计."""
    n = 0
    for ch in text:
        n += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return n


def fit_width(text, width):
    if width <= 0:
        return ""
    if dw(text) <= width:
        return text
    out = ""
    for ch in text:
        if dw(out) + dw(ch) > width - 1:
            break
        out += ch
    return out + "…"


def _wrap(text, width):
    out, cur = [], ""
    for ch in text:
        if cur and dw(cur) + dw(ch) > width:
            out.append(cur)
            cur = ch
        else:
            cur += ch
    if cur:
        out.append(cur)
    return out or ["-"]


def fmt_ports(ports):
    return " ".join("%d/%s" % (port, proto) for port, proto in ports) or "-"


def service_endpoints(service):
    text = fmt_ports(service["ports"])
    if service.get("port_scope") == "container" and service["ports"]:
        text += " (容器内)"
    if service.get("unix_sockets"):
        text = (text + " + unix") if service["ports"] else "unix"
    return text


def _ports_cell(ports, limit):
    txt = fmt_ports(ports)
    if dw(txt) <= limit:
        return txt
    parts = []
    used = 0
    for port, proto in ports:
        item = "%d/%s" % (port, proto)
        if used + dw(item) + 1 > limit - 5:
            break
        parts.append(item)
        used += dw(item) + 1
    if not parts:
        return fit_width(txt, limit)
    return " ".join(parts) + " +%d" % (len(ports) - len(parts))


_C = {"hdr": 0, "text": 0, "act": 0, "inactive": 0, "dim": 0,
      "port": 0, "sel": 0}


def _init_colors():
    global _C
    if curses is None or not curses.has_colors():
        return
    try:
        curses.start_color()
        try:
            curses.use_default_colors()
            background = -1
        except curses.error:
            background = curses.COLOR_BLACK
        # 蓝/绿/紫分别表示正文、运行状态、端口及停止状态。
        # 保留终端底色，选中行单独使用固定的蓝底黄字。
        curses.init_pair(1, curses.COLOR_BLUE, background)
        curses.init_pair(2, curses.COLOR_GREEN, background)
        curses.init_pair(3, curses.COLOR_MAGENTA, background)
        curses.init_pair(4, curses.COLOR_YELLOW, curses.COLOR_BLUE)
        _C = {
            "hdr": curses.color_pair(1) | curses.A_BOLD,
            "text": curses.color_pair(1) | curses.A_BOLD,
            "act": curses.color_pair(2),
            "inactive": curses.color_pair(3),
            "dim": curses.color_pair(1),
            "port": curses.color_pair(3) | curses.A_BOLD,
            "sel": curses.color_pair(4) | curses.A_BOLD,
        }
    except curses.error:
        pass


def _put(win, y, x, text, attr=0, limit=None):
    if attr == 0:
        attr = _C["text"]
    h, w = win.getmaxyx()
    if y < 0 or y >= h or x < 0 or x >= w:
        return
    avail = w - x - 1 if limit is None else min(limit, w - x - 1)
    text = fit_width(text, avail)
    try:
        win.addnstr(y, x, text, len(text), attr)
    except curses.error:
        pass


class _Tui:
    def __init__(self, data):
        self.data = data
        self.projects = build_projects(data["services"])
        self.view = "projects"
        self.pi = 0
        self.si = 0
        self.di = 0
        self.detail_message = ""
        self.off = {"projects": 0, "services": 0}

    @property
    def proj(self):
        return self.projects[self.pi]

    @property
    def svcs(self):
        return self.proj["services"] if self.projects else []

    def rescan(self):
        self.data = scan()
        self.projects = build_projects(self.data["services"])
        self.pi = max(0, min(self.pi, len(self.projects) - 1))
        self.si = max(0, min(self.si, len(self.svcs) - 1))
        if not self.projects:
            self.view = "projects"
            self.off = {"projects": 0, "services": 0}

    def move(self, delta):
        if self.view == "projects":
            self.pi = max(0, min(self.pi + delta, len(self.projects) - 1))
        elif self.view == "detail":
            self.di = max(0, min(self.di + delta, len(_detail_actions(self.svcs[self.si])) - 1))
            self.detail_message = ""
        else:
            self.si = max(0, min(self.si + delta, len(self.svcs) - 1))

    def fit(self, body):
        key = "projects" if self.view == "projects" else "services"
        count = len(self.projects) if key == "projects" else len(self.svcs)
        idx = self.pi if key == "projects" else self.si
        off = self.off[key]
        if idx < off:
            off = idx
        elif idx >= off + body:
            off = idx - body + 1
        self.off[key] = max(0, min(off, max(0, count - body)))


def _chrome(stdscr, app, title, right):
    h, w = stdscr.getmaxyx()
    _put(stdscr, 0, 1, title, _C["hdr"], w - 2)
    if right:
        _put(stdscr, 0, max(dw(title) + 3, w - dw(right) - 2), right,
            _C["dim"], w - 2)
    _put(stdscr, 1, 0, "─" * w, _C["dim"], w)


def _footer(stdscr, app, keys):
    h, w = stdscr.getmaxyx()
    _put(stdscr, h - 2, 0, "─" * w, _C["dim"], w)
    if app.data.get("warnings"):
        keys = app.data["warnings"][0]
    _put(stdscr, h - 1, 1, keys, _C["dim"], max(10, w - 34))
    rt = "扫描于 %s · %dms" % (
        time.strftime("%H:%M:%S", time.localtime(app.data["scanned_at"])),
        app.data["scan_ms"])
    _put(stdscr, h - 1, max(2, w - dw(rt) - 1), rt, _C["dim"], 32)


def _draw_projects(stdscr, app):
    h, w = stdscr.getmaxyx()
    projs = app.projects
    svcs = app.data["services"]
    nact = sum(1 for s in svcs if s["status"] == "active")
    _chrome(stdscr, app, "showservices · 服务器业务服务面板",
            "%d 项 · %d 项目 · %d active / %d inactive"
            % (len(svcs), len(projs), nact, len(svcs) - nact))
    name_w = min(max([dw(p["name"]) for p in projs] + [6]) + 4, max(16, w // 3))
    x_cnt = 2 + name_w + 2
    x_st = x_cnt + 10
    pt_cap = 30 if w >= 118 else (18 if w >= 96 else 12)
    x_pt = x_st + 24
    x_pa = x_pt + pt_cap + 2
    _put(stdscr, 2, 2, "项目", _C["dim"])
    _put(stdscr, 2, x_cnt, "服务", _C["dim"])
    _put(stdscr, 2, x_st, "状态", _C["dim"])
    _put(stdscr, 2, x_pt, "端口", _C["dim"])
    if x_pa < w - 6:
        _put(stdscr, 2, x_pa, "业务路径", _C["dim"])
    body = max(3, h - 5)
    off = app.off["projects"]
    for i in range(off, min(off + body, len(projs))):
        p = projs[i]
        y = 3 + i - off
        n = len(p["services"])
        st = "%d active / %d inactive" % (p["active"], n - p["active"])
        pt = _ports_cell(p["ports"], pt_cap) if p["ports"] else ("unix" if p["unix_sockets"] else "-")
        pa = " ".join(p["paths"]) if p["paths"] else "-"
        if len(p["paths"]) > 1:
            pa += " 等"
        if i == app.pi:
            a = _C["sel"]
            _put(stdscr, y, 0, " " * (w - 1), a)
            _put(stdscr, y, 2, "▸ " + p["name"], a, name_w)
            _put(stdscr, y, x_cnt, "%d 项" % n, a, 9)
            _put(stdscr, y, x_st, st, a, 23)
            _put(stdscr, y, x_pt, pt, a, pt_cap)
            _put(stdscr, y, x_pa, pa, a, w - x_pa - 2)
        else:
            _put(stdscr, y, 2, p["name"], 0, name_w)
            _put(stdscr, y, x_cnt, "%d 项" % n, _C["dim"], 9)
            sa = (_C["act"] if p["active"] == n
                  else (_C["inactive"] if p["active"] == 0 else _C["text"]))
            _put(stdscr, y, x_st, st, sa, 23)
            _put(stdscr, y, x_pt, pt, _C["port"], pt_cap)
            _put(stdscr, y, x_pa, pa, _C["dim"], w - x_pa - 2)
    _footer(stdscr, app, " ↑↓/jk 选择   Enter 进入项目   r 重新扫描   q 退出")


def _draw_services(stdscr, app):
    h, w = stdscr.getmaxyx()
    p = app.proj
    svcs = app.svcs
    nact = sum(1 for s in svcs if s["status"] == "active")
    right = "%d 项 · %d active / %d inactive" % (len(svcs), nact, len(svcs) - nact)
    if p["paths"]:
        right += "  ·  " + p["paths"][0]
    _chrome(stdscr, app, "showservices · " + p["name"], right)
    name_w = min(max([dw(s["name"]) for s in svcs] + [6]) + 4, max(18, w // 3))
    x_st = 2 + name_w + 2
    pt_cap = 30 if w >= 118 else (18 if w >= 96 else 12)
    x_pt = x_st + 18
    x_pa = x_pt + pt_cap + 2
    pa_w = min(21, w - x_pa - 2)
    show_kind = pa_w >= 10 and x_pa + pa_w + 2 <= w - 9
    x_ki = x_pa + pa_w + 2
    _put(stdscr, 2, 2, "服务名", _C["dim"])
    _put(stdscr, 2, x_st, "状态", _C["dim"])
    _put(stdscr, 2, x_pt, "开放端口", _C["dim"])
    if pa_w >= 10:
        _put(stdscr, 2, x_pa, "业务路径", _C["dim"])
    if show_kind:
        _put(stdscr, 2, x_ki, "类型", _C["dim"])
    body = max(3, h - 5)
    off = app.off["services"]
    for i in range(off, min(off + body, len(svcs))):
        s = svcs[i]
        y = 3 + i - off
        st = "%s · %s" % (s["status"], s.get("substate") or "-")
        if s.get("port_scope") == "container" and s["ports"]:
            pt = "内:" + _ports_cell(s["ports"], pt_cap - 3)
        else:
            pt = _ports_cell(s["ports"], pt_cap) if s["ports"] else ("unix" if s.get("unix_sockets") else "-")
        pa = s.get("path") or "-"
        if i == app.si:
            a = _C["sel"]
            _put(stdscr, y, 0, " " * (w - 1), a)
            _put(stdscr, y, 2, "▸ " + s["name"], a, name_w)
            _put(stdscr, y, x_st, st, a, 17)
            _put(stdscr, y, x_pt, pt, a, pt_cap)
            _put(stdscr, y, x_pa, pa, a, pa_w)
            _put(stdscr, y, x_ki, s["kind"], a, 9)
        else:
            _put(stdscr, y, 2, s["name"], 0, name_w)
            _put(stdscr, y, x_st, st,
                 _C["act"] if s["status"] == "active" else _C["inactive"], 17)
            _put(stdscr, y, x_pt, pt, _C["port"], pt_cap)
            _put(stdscr, y, x_pa, pa, _C["dim"], pa_w)
            _put(stdscr, y, x_ki, s["kind"], _C["dim"], 9)
    if app.view == "detail":
        keys = app.detail_message or " ↑↓/jk 选择   Enter 打开目录/编辑文件   q/Esc 返回"
    else:
        keys = " ↑↓/jk 选择   Enter 详情   r 重新扫描   q/Esc 返回"
    _footer(stdscr, app, keys)


def _detail_actions(s):
    actions = []
    if os.path.isabs(s.get("path") or ""):
        actions.append(("业务路径", "shell", s["path"]))
    if s.get("pid", 0) > 0:
        actions.append(("PID", "shell", "/proc/%d" % s["pid"]))
    if s["kind"] == "systemd" and os.path.isabs(s.get("fragment") or ""):
        actions.append(("unit 文件", "nano", s["fragment"]))
    return actions


def _open_detail(stdscr, app):
    actions = _detail_actions(app.svcs[app.si])
    if not actions:
        app.detail_message = "没有可打开的目录或文件"
        return
    label, action, target = actions[app.di]
    app.detail_message = ""
    if action == "shell":
        if not os.path.isdir(target):
            app.detail_message = "目录不存在或进程已退出: " + target
            return
        cmd = [os.environ.get("SHELL") or "/bin/bash", "-i"]
        cwd = target
    else:
        if not os.path.isfile(target):
            app.detail_message = "unit 文件不存在: " + target
            return
        nano = shutil.which("nano")
        if not nano:
            app.detail_message = "未安装 nano，请先安装 nano"
            return
        cmd, cwd = [nano, "--", target], None
    # 目录跳转用 shell 替换 TUI 进程；nano 则作为子进程，退出后恢复详情。
    previous_cwd = os.getcwd()
    curses.def_prog_mode()
    curses.endwin()
    try:
        if action == "shell":
            os.chdir(cwd)
            os.execvpe(cmd[0], cmd, os.environ)
        else:
            result = subprocess.call(cmd, cwd=cwd)
            if result:
                app.detail_message = "%s 退出，状态码 %d" % (cmd[0], result)
    except OSError as exc:
        app.detail_message = "无法打开: " + str(exc)
    except KeyboardInterrupt:
        app.detail_message = "已返回详情"
    finally:
        # exec 成功时不会执行这里；只有 nano 退出或启动失败才恢复面板。
        os.chdir(previous_cwd)
        curses.reset_prog_mode()
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        stdscr.keypad(True)
        stdscr.clearok(True)


def _draw_detail(stdscr, app):
    h, w = stdscr.getmaxyx()
    s = app.svcs[app.si]
    box_w = min(w - 2, 96)
    label_w = 11
    val_w = box_w - label_w - 5
    rows = [
        ("服务", s["name"]),
        ("类型", {"docker": "docker 容器", "systemd": "systemd 服务",
                  "process": "独立进程", "wireguard": "WireGuard 接口"}.get(s["kind"], s["kind"])),
        ("状态", "%s · %s" % (s["status"], s.get("substate") or "-")),
        ("描述", s.get("description") or "-"),
        ("端口", service_endpoints(s)),
        ("业务路径", s.get("path") or "-"),
        ("PID", str(s["pid"]) if s.get("pid") else "-"),
        ("cgroup", s.get("cgroup") or "-"),
        ("unit 文件", s.get("fragment") or "-"),
    ]
    extra = []
    if s.get("unix_sockets"):
        extra.append(("Unix socket", " · ".join(s["unix_sockets"])))
    if s["kind"] == "docker":
        extra.extend([("网络模式", s.get("network_mode", "-")),
                      ("容器内监听", fmt_ports(s.get("container_ports", []))),
                      ("端口映射", " · ".join(s.get("port_mappings", [])) or "无发布映射"),
                      ("声明端口", " ".join(s.get("declared_ports", [])) or "-")])
    rows[5:5] = extra
    if s.get("pids"):
        rows.insert(7, ("全部 PID", ", ".join(map(str, s["pids"]))))
    lines = [(label, _wrap(val, val_w)) for label, val in rows]
    actions = _detail_actions(s)
    selected = actions[app.di][0] if actions else None
    total = sum(len(parts) for _, parts in lines)
    win_h = min(h - 1, total + 2)
    win_w = min(box_w, w)
    y0 = max(0, (h - win_h) // 2)
    x0 = max(0, (w - win_w) // 2)
    win = curses.newwin(win_h, win_w, y0, x0)
    win.bkgd(" ", _C["dim"])
    try:
        win.box()
    except curses.error:
        pass
    # 按显示行滚动，确保长描述或小窗口下当前选择仍可见。
    flat = [(label, part, i == 0) for label, parts in lines
            for i, part in enumerate(parts)]
    visible = max(1, win_h - 2)
    selected_rows = [i for i, (label, _, _) in enumerate(flat) if label == selected]
    start = max(0, selected_rows[0] - visible + 1) if selected_rows else 0
    y = 1
    for label, part, first in flat[start:start + visible]:
        if y >= win_h - 1:
            break
        attr = _C["text"]
        if label == "状态":
            attr = _C["act"] if s["status"] == "active" else _C["inactive"]
        elif label == "端口":
            attr = _C["port"]
        if label == selected:
            attr = _C["sel"]
            _put(win, y, 1, " " * (win_w - 2), attr, win_w - 2)
        _put(win, y, 2, label if first else "", attr if label == selected else _C["dim"])
        _put(win, y, 2 + label_w, part, attr, val_w)
        y += 1
    win.refresh()


def _draw(stdscr, app):
    stdscr.erase()
    if app.view == "projects":
        _draw_projects(stdscr, app)
    else:
        _draw_services(stdscr, app)
    stdscr.refresh()
    if app.view == "detail":
        _draw_detail(stdscr, app)


def run_tui():
    if curses is None:
        print(render_table(scan()))
        return
    priv = HERE / "terminfo"
    if priv.is_dir():
        # cud1=\n 时 ncurses 对向下移动会合成参数错误的 VPR 相对移动,
        # 首屏(自上而下)整屏错位; 私有 terminfo 目录里打了 cud1=\E[B 补丁。
        os.environ["TERMINFO"] = str(priv)
    curses.wrapper(_tui_loop, scan())


def _tui_loop(stdscr, data):
    app = _Tui(data)
    stdscr.keypad(True)
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    _init_colors()
    stdscr.bkgd(" ", _C["dim"])
    enter_key = getattr(curses, "KEY_ENTER", -2)
    back_key = getattr(curses, "KEY_BACKSPACE", 127)
    down, up = curses.KEY_DOWN, curses.KEY_UP
    while True:
        h, _w = stdscr.getmaxyx()
        if app.view != "detail":
            app.fit(max(3, h - 5))
        _draw(stdscr, app)
        ch = stdscr.getch()
        if ch == curses.KEY_RESIZE:
            stdscr.erase()
            continue
        if ch == -1:
            continue
        if app.view == "projects":
            if ch in (ord("j"), down):
                app.move(1)
            elif ch in (ord("k"), up):
                app.move(-1)
            elif ch in (10, 13, enter_key, ord("l")):
                if app.projects:
                    app.view = "services"
                    app.si = 0
                    app.off["services"] = 0
            elif ch in (ord("r"), ord("R")):
                app.rescan()
            elif ch in (ord("q"), ord("Q"), 27):
                return
        elif app.view == "services":
            if ch in (ord("j"), down):
                app.move(1)
            elif ch in (ord("k"), up):
                app.move(-1)
            elif ch in (10, 13, enter_key, ord("l")):
                if app.svcs:
                    app.view = "detail"
                    app.di = 0
                    app.detail_message = ""
            elif ch in (ord("r"), ord("R")):
                app.rescan()
            elif ch in (ord("q"), ord("Q"), 27, back_key, 127):
                app.view = "projects"
        else:  # detail
            if ch in (ord("j"), down):
                app.move(1)
            elif ch in (ord("k"), up):
                app.move(-1)
            elif ch in (10, 13, enter_key, ord("l")):
                _open_detail(stdscr, app)
            elif ch in (ord("q"), ord("Q"), 27, ord(" "), back_key, 127):
                app.view = "services"


# ------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(
        prog="showservices",
        description="服务器业务服务面板 (TUI): 项目大类 → 详细业务; "
                    "服务名 / 开放端口 / 业务路径",
    )
    ap.add_argument("mode", nargs="?", default="tui", choices=("tui", "table"))
    ap.add_argument("--json", action="store_true", help="JSON 输出")
    args = ap.parse_args()
    if args.json:
        print(json.dumps(scan(), ensure_ascii=False, indent=2))
        return
    if args.mode == "table" or curses is None \
            or not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(render_table(scan()))
        return
    run_tui()


if __name__ == "__main__":
    main()

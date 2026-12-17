"""听稿 3.1 Beta 1 · 首次授权。仅查询 ZeroNews 隧道清单，不创建隧道或启动代理。"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

base = Path.home() / "Library/Application Support"
root = base / "app.tinggao.zeronews-preview"
desktop = base / "app.tinggao.desktop"
client = root / "client"
binary = root / "bin/zeronews"
desc = root / "endpoint.json"
grant = root / "personal-access.json"


def require(ok, reason):
    if not ok:
        raise SystemExit(reason)


def check(path, folder=False):
    info = path.lstat()
    kind = stat.S_ISDIR(info.st_mode) if folder else (
        stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    require(kind and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "请核对文件类型、所有者及私有权限：" + path.name)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    require(os.getuid() != 0, "请用运行听稿的 Mac 账户操作，勿使用 sudo。")
    os.umask(0o077)
    for p in (desc, grant):
        require(not os.path.lexists(p), "已有连接配置，停止以免覆盖。")
    live = desktop / "Library"
    for folder in (root, root / "bin", client, client / "logs", desktop, live):
        check(folder, True)
    logs = client / "logs"
    require(not logs.stat().st_mode & 0o222 and not any(logs.iterdir()),
            "首次安装需要空的只读 logs 目录。")
    for p in (binary, client / "config.yml", desktop / "library.lock",
              live / "workspace.id", live / "library.sqlite3", live / "studio.sqlite3"):
        check(p)
    wid = (live / "workspace.id").read_text()
    ids = [line.split(":", 1)[1].strip().strip('"') for line in
           (client / "config.yml").read_text().splitlines() if line.startswith("client_id:")]
    require(len(ids) == 1, "请核对专用客户端登录。")
    cid = ids[0]
    hexid = re.compile("[0-9a-fA-F]{32}").fullmatch
    require(hexid(cid) and hexid(wid), "资料库或客户端标识格式不符。")
    result = subprocess.run([str(binary), "--workdir", str(client), "show", "tunnels",
                             "--size=200", "--json"], cwd=root, capture_output=True,
                            stdin=subprocess.DEVNULL, timeout=20)
    require(result.returncode == 0, "无法查询隧道，请检查客户端版本、登录和网络。")
    data = json.loads(result.stdout)
    require(data["total"] == len(data["items"]), "清单不完整，停止授权。")
    matches = []
    for t in data["items"]:
        for route in t["route_rules"]:
            for rule in route["forward_rules"]:
                ends = rule["load_balance_policy"]["backend_endpoints"]
                for e in ends:
                    if e.get("client_id") == cid:
                        matches.append((t, route, ends, e))
    require(len(matches) == 1, "专用客户端必须恰好对应一个后端。")
    t, route, ends, e = matches[0]
    domain = t["subdomain"] + "." + t["root_domain"]["domain"]
    require(len(t["route_rules"]) == len(route["forward_rules"]) == len(ends) == 1
            and t["type"] == "https" and t["mode"] == "standard" and t["feature"] == "raw"
            and t["enabled"] is True and t["route_enabled"] is False
            and t["pub_port"] == 443 and t["bw"] == 2 and e["enabled"] is True
            and e["local_ip"] == "127.0.0.1" and e["local_port"] == 38643
            and hexid(t["id"]) and domain.endswith(".takin.cc") and len(domain) <= 253
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                    for part in domain.split(".")), "隧道不符合 3.1 条件，请对照配置表。")
    sha = digest(binary.read_bytes())
    print("客户端 SHA-256", sha)
    print("授权范围为当前 Mac 用户的听稿资料库。确认后仍需在 Mac 上批准手机。")
    require(input("请输入自己在控制台核对过的完整域名（不含 https://）并回车授权，直接回车取消：").strip()
            == domain, "未授权，未写入。")
    require((live / "workspace.id").read_text() == wid and digest(binary.read_bytes()) == sha,
            "资料库或客户端发生变化，停止授权。")
    payload = json.dumps(dict(domain=domain, client_id=cid, tunnel_id=t["id"], sha256=sha)).encode()
    with desc.open("xb") as f:
        f.write(payload)
    with grant.open("x") as f:
        json.dump(dict(workspace=wid, endpoint=digest(payload)), f)
    print("授权文件已建立。打开听稿 → 手机 → 绑定安卓手机。")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, AttributeError, EOFError, subprocess.SubprocessError) as exc:
        sys.exit("配置未完成，请检查安装步骤与文件权限。错误类型 " + type(exc).__name__)

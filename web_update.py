"""面板内在线升级：下载正式 Release 源码包、校验、备份、替换、重启。

只处理 Python 源码部署；Docker 部署由 compose 镜像更新，不走这里。
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

import update_check

UPDATE_FILES = [
    "VERSION",
    "README.md",
    "LICENSE",
    "install.sh",
    "vpngate_manager.py",
    "vpn_utils.py",
    "proxy_server.py",
    "snapshot_utils.py",
    "auth_store.py",
    "release_utils.py",
    "panel_access.py",
    "update_check.py",
    "web_update.py",
]
MIRROR_DIR = "mirror"
SERVICE_NAME = "aimilivpn"
ML_PATH = "/usr/bin/ml"
ML_MARKER = "cat > /usr/bin/ml <<'EOF'\n"
ML_EOF = "\nEOF\n"
ML_INSTALL_DIR = 'INSTALL_DIR = "/opt/aimilivpn"'


class UpdateError(Exception):
    pass


def _safe_members(archive: tarfile.TarFile, dest: Path) -> list[tarfile.TarInfo]:
    dest_resolved = dest.resolve()
    members = []
    for member in archive.getmembers():
        name = member.name.replace("\\", "/")
        if name.startswith("/") or ".." in Path(name).parts:
            raise UpdateError("安装包内含非法路径，已中止升级")
        target = (dest_resolved / name).resolve()
        if dest_resolved not in target.parents and target != dest_resolved:
            raise UpdateError("安装包内含非法路径，已中止升级")
        if member.issym() or member.islnk():
            raise UpdateError("安装包内含链接文件，已中止升级")
        members.append(member)
    return members


def extract_archive(archive: Path, dest: Path) -> Path:
    """解压源码包并返回包根目录（含 vpngate_manager.py 的一层）。"""
    dest.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(archive, "r:gz") as handle:
            members = _safe_members(handle, dest)
            handle.extractall(dest, members=members)
    except UpdateError:
        raise
    except Exception as exc:
        raise UpdateError(f"解压安装包失败：{exc}") from exc

    candidates = [dest] + [p for p in dest.iterdir() if p.is_dir()]
    for candidate in candidates:
        if (candidate / "vpngate_manager.py").is_file() and (candidate / "VERSION").is_file():
            return candidate
    raise UpdateError("安装包结构异常：找不到主程序")


def compile_check(package_root: Path) -> None:
    targets = [package_root / name for name in UPDATE_FILES if name.endswith(".py")]
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "py_compile", *[str(path) for path in targets]],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
    except Exception as exc:
        raise UpdateError(f"新版本语法检查未通过：{exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or b"").decode("utf-8", "replace").strip()[:300]
        raise UpdateError(f"新版本语法检查未通过：{detail}")


def backup_current(root: Path, data_dir: Path, version: str) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    target = data_dir / "update_backup" / f"v{version}-{stamp}"
    target.mkdir(parents=True, exist_ok=True)
    for name in UPDATE_FILES:
        source = root / name
        if source.is_file():
            shutil.copy2(source, target / name)
    mirror = root / MIRROR_DIR
    if mirror.is_dir():
        shutil.copytree(mirror, target / MIRROR_DIR, dirs_exist_ok=True)
    return target


def apply_files(package_root: Path, root: Path) -> list[str]:
    copied = []
    for name in UPDATE_FILES:
        source = package_root / name
        if not source.is_file():
            raise UpdateError(f"安装包缺少 {name}，已中止升级")
        shutil.copy2(source, root / name)
        copied.append(name)
    package_mirror = package_root / MIRROR_DIR
    if package_mirror.is_dir():
        shutil.copytree(package_mirror, root / MIRROR_DIR, dirs_exist_ok=True)
    return copied


def refresh_menu(root: Path, target: str | None = None) -> str:
    """用刚落地的新安装器重新生成 ml 菜单脚本；失败只返回说明，不影响升级主体。"""
    path = Path(target or ML_PATH)
    try:
        text = (root / "install.sh").read_text(encoding="utf-8")
    except OSError as exc:
        return f"跳过菜单同步：读取 install.sh 失败（{exc}）"
    try:
        start = text.index(ML_MARKER) + len(ML_MARKER)
        end = text.index(ML_EOF, start)
    except ValueError:
        return "跳过菜单同步：install.sh 中未找到 ml 脚本段"
    body = text[start:end] + "\n"
    if "def main()" not in body or ML_INSTALL_DIR not in body:
        return "跳过菜单同步：提取到的 ml 脚本不完整"
    temp = path.with_name(f".{path.name}.tmp")
    try:
        temp.write_text(body, encoding="utf-8", newline="\n")
        os.chmod(temp, 0o755)
        os.replace(temp, path)
    except OSError as exc:
        try:
            temp.unlink()
        except OSError:
            pass
        return f"跳过菜单同步：写入 {path} 失败（{exc}）"
    return f"菜单已同步：{path}（{body.count(chr(10))} 行）"


def restart_service(delay: int = 2) -> str:
    """脱离当前进程重启服务，避免 systemctl 把自己所在 cgroup 一起杀掉。"""
    command = f"sleep {int(delay)}; systemctl restart {SERVICE_NAME}"
    systemd_run = shutil.which("systemd-run")
    if systemd_run:
        unit = f"{SERVICE_NAME}-selfupdate-{int(time.time())}"
        completed = subprocess.run(
            [systemd_run, "--unit", unit, "--collect", "--no-block", "/bin/sh", "-c", command],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if completed.returncode == 0:
            return "systemd-run"
    try:
        subprocess.Popen(
            ["/bin/sh", "-c", command],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        return "detached"
    except Exception as exc:
        raise UpdateError(f"无法调度重启：{exc}（请手动执行 systemctl restart {SERVICE_NAME}）") from exc


def install_release(
    repo: str,
    root: Path,
    data_dir: Path,
    expected_version: str = "",
    on_phase=None,
) -> dict[str, object]:
    """完整走一遍升级；失败抛 UpdateError（此时线上文件未被改动）。"""
    def phase(name: str, message: str) -> None:
        if on_phase:
            on_phase(name, message)

    phase("check", "正在获取 Release 资产清单…")
    listing = update_check.list_release_assets(repo)
    if not listing.get("ok"):
        raise UpdateError(str(listing.get("error") or "无法获取 Release 信息"))
    version = str(listing.get("version") or "")
    if expected_version and version and version != expected_version:
        raise UpdateError(f"最新版本已变为 V{version}，请重新检查更新")
    assets = {str(item["name"]): item for item in listing.get("assets") or []}
    archive_name = next((name for name in assets if name.endswith(update_check.SOURCE_ASSET_SUFFIX)), "")
    if not archive_name:
        raise UpdateError("该版本没有 Linux 源码包，无法在面板内升级")
    if update_check.CHECKSUMS_ASSET not in assets:
        raise UpdateError("该版本缺少 sha256sums.txt，出于安全考虑不在面板内升级")

    with tempfile.TemporaryDirectory(prefix="aimilivpn-update-") as temp_name:
        temp = Path(temp_name)
        archive_path = temp / archive_name
        phase("download", f"正在下载 {archive_name}…")
        ok, error = update_check.download_asset(str(assets[archive_name]["url"]), archive_path)
        if not ok:
            raise UpdateError(error)

        phase("verify", "正在校验安装包完整性…")
        checksums_path = temp / update_check.CHECKSUMS_ASSET
        ok, error = update_check.download_asset(str(assets[update_check.CHECKSUMS_ASSET]["url"]), checksums_path)
        if not ok:
            raise UpdateError(error)
        ok, error = update_check.verify_checksums(checksums_path, archive_name, update_check.sha256_file(archive_path))
        if not ok:
            raise UpdateError(error)

        phase("extract", "正在解压并检查新版本…")
        package_root = extract_archive(archive_path, temp / "src")
        compile_check(package_root)
        new_version = (package_root / "VERSION").read_text(encoding="utf-8").strip()

        phase("backup", "正在备份当前版本…")
        old_version = ""
        try:
            old_version = (root / "VERSION").read_text(encoding="utf-8").strip()
        except OSError:
            pass
        backup_path = backup_current(root, data_dir, old_version or "unknown")

        phase("apply", f"正在替换程序文件（V{old_version} → V{new_version}）…")
        copied = apply_files(package_root, root)
        menu_note = refresh_menu(root)

    phase("restart", "文件已更新，正在重启服务…")
    mode = restart_service()
    return {
        "ok": True,
        "from_version": old_version,
        "to_version": new_version,
        "files": copied,
        "menu": menu_note,
        "backup": str(backup_path),
        "restart": mode,
    }
# coding=utf-8
"""LiteLoaderQQNT Windows 安装器

流程：定位/选择 QQ → 关闭进程 → 清理旧备份 → 修补 PE / 注入入口
→ 下载并安装 LiteLoaderQQNT → 安装插件商店。
"""
import os
import sys
import time
import json
import ctypes
import winreg
import shutil
import urllib
import struct
import msvcrt
import psutil
import requests
import tempfile
import traceback
import subprocess
import tkinter as tk
from tkinter import filedialog
from concurrent.futures import ThreadPoolExecutor, as_completed

# ----------------------------- 常量 -----------------------------
CURRENT_VERSION = "1.18.1"
INPUT_TIMEOUT = 5            # countdown_input 默认等待秒数（静默安装时置 0）
GITHUB_API = "https://api.github.com"

# 反代服务器（每个元素必须是独立字符串，切勿漏写逗号）
PROXY_URLS = [
    "https://ghfast.top",
    "https://gh.ddlc.top",
    "https://slink.ltd",
    "https://cors.isteed.cc",
    "https://hub.gitmirror.com",
    "https://sciproxy.com",
    "https://ghproxy.net",
    "https://gitclone.com",
    "https://hub.incept.pw",
    "https://github.moeyy.xyz",
    "https://dl.ghpig.top",
    "https://gh-proxy.com",
    "https://hub.whtrys.space",
    "https://gh-proxy.ygxz.in",
]

# 仓库 -> release 压缩包文件名（release 与 git 两种下载方式共用）
REPO_FILENAMES = {
    "ltxhhz/LL-plugin-list-viewer": "list-viewer.zip",
    "MrNya907/LiteLoaderQQNT": "LiteLoaderQQNT.zip",
}

# PE 签名与修复字节
SIG_ARM64 = bytes([0x98, 0x01, 0x00, 0x35, 0xB2, 0xED, 0xFF, 0x97])
FIX_ARM64 = bytes([0x98, 0x01, 0x00, 0x35, 0x20, 0x00, 0x80, 0xD2])
SIG_X64 = bytes([0x48, 0x89, 0xCE, 0x48, 0x8B, 0x11, 0x4C, 0x8B, 0x41, 0x08, 0x49, 0x29, 0xD0, 0x48, 0x8B, 0x49, 0x18, 0xE8])
FIX_X64 = bytes([0x48, 0x89, 0xCE, 0x48, 0x8B, 0x11, 0x4C, 0x8B, 0x41, 0x08, 0x49, 0x29, 0xD0, 0x48, 0x8B, 0x49, 0x18, 0xB8, 0x01, 0x00, 0x00, 0x00])
SIG_X86 = bytes([0x89, 0xCE, 0x8B, 0x01, 0x8B, 0x49, 0x04, 0x29, 0xC1, 0x51, 0x50, 0xFF, 0x76, 0x0C, 0xE8])
FIX_X86 = bytes([0x89, 0xCE, 0x8B, 0x01, 0x8B, 0x49, 0x04, 0x29, 0xC1, 0x51, 0x50, 0xFF, 0x76, 0x0C, 0xB8, 0x01, 0x00, 0x00, 0x00])

# 标准输出 UTF-8
sys.stdout.reconfigure(encoding="utf-8")
subprocess.run("chcp 65001", shell=True)


# ----------------------------- PE 修补 -----------------------------
def scan_and_replace(buffer, pattern, replacement):
    index = 0
    while True:
        index = buffer.find(pattern, index)
        if index == -1:
            break
        buffer[index: index + len(replacement)] = replacement
        print(f"Found at 0x{index:08X}")
        index += len(replacement)


def get_pe_arch(pe_file):
    e_lfanew = struct.unpack("<I", pe_file[0x3C:0x40])[0]
    return struct.unpack("<H", pe_file[e_lfanew + 4:e_lfanew + 6])[0]


def patch_pe_file(file_path):
    """修补 QQ 的 PE 文件以绕过文件校验（兼容 32/64/ARM64）。"""
    try:
        backup_path = file_path + ".bak"
        if os.path.exists(backup_path):
            os.remove(backup_path)

        os.rename(file_path, backup_path)
        print(f"已将原版备份在: {backup_path}")

        with open(backup_path, "rb") as f:
            pe_file = bytearray(f.read())

        machine = get_pe_arch(pe_file)
        patch_map = {0x8664: (SIG_X64, FIX_X64), 0x014C: (SIG_X86, FIX_X86), 0xAA64: (SIG_ARM64, FIX_ARM64)}
        if machine in patch_map:
            scan_and_replace(pe_file, *patch_map[machine])

        with open(file_path, "wb") as f:
            f.write(pe_file)

        print("修补成功!")
    except Exception as e:
        print(f"发生错误: {e}")
        input("按 回车键 退出。")


# ----------------------------- 系统 / 注册表 -----------------------------
def read_registry_key(hive, subkey, value_name):
    try:
        key = winreg.OpenKey(hive, subkey)
        value, _ = winreg.QueryValueEx(key, value_name)
        winreg.CloseKey(key)
        return value
    except Exception as e:
        print(f"注册表读取失败: {e}")
        return None


def compare_versions(version1, version2):
    v1 = [int(p) for p in version1.split(".")]
    v2 = [int(p) for p in version2.split(".")]
    for i in range(max(len(v1), len(v2))):
        a = v1[i] if i < len(v1) else 0
        b = v2[i] if i < len(v2) else 0
        if a != b:
            return a > b
    return False  # 相等


def get_qq_exe_path():
    root = tk.Tk()
    root.withdraw()
    return filedialog.askopenfilename(
        title="选择 QQ.exe 文件", filetypes=[("Executable files", "*.exe")]
    )


def get_qq_path():
    try:
        subkey = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\QQ"
        uninstall_string = read_registry_key(winreg.HKEY_LOCAL_MACHINE, subkey, "UninstallString")
        if not uninstall_string or not os.path.exists(uninstall_string):
            raise FileNotFoundError("无法通过注册表读取 QQNT 的安装目录或路径不存在")
        qq_exe_path = uninstall_string.replace("Uninstall.exe", "QQ.exe")
        print(f"QQNT 的安装目录为: {qq_exe_path}")
    except Exception as e:
        print(e)
        print("请手动选择 QQ.exe 文件 ")
        qq_exe_path = get_qq_exe_path()
    return qq_exe_path


def get_document_path() -> str:
    try:
        subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
        path = read_registry_key(winreg.HKEY_CURRENT_USER, subkey, "Personal")
        if path is None:
            path = os.path.expanduser("~/Documents")
        if path.startswith("%USERPROFILE%"):
            path = path.replace("%USERPROFILE%", os.path.expanduser("~"))
    except Exception as e:
        print(f"获取文档路径失败: {e}")
        path = os.path.expanduser("~/Documents")
    return path


def change_folder_permissions(folder_path, user, permissions):
    try:
        subprocess.run(
            ["icacls", folder_path, "/grant", f"{user}:{permissions}", "/t"],
            check=True, stdout=subprocess.DEVNULL,
        )
    except subprocess.CalledProcessError as e:
        print(f"修改文件夹权限时出错: {e}")


def check_and_kill_qq(process_name):
    try:
        for proc in psutil.process_iter():
            if proc.name() == process_name:
                print(f"找到进程 {process_name}，将于3秒后尝试关闭...")
                time.sleep(3)
                proc.kill()
                print(f"进程 {process_name} 已关闭。")
    except Exception as e:
        print(f"关闭进程 {process_name} 时发生: {e}，无影响，继续执行")


# ----------------------------- GitHub / 下载 -----------------------------
def can_connect(url, timeout=2):
    try:
        return 200 <= requests.head(url, timeout=timeout).status_code < 400
    except requests.exceptions.RequestException:
        return False


def check_proxy(proxy):
    try:
        if requests.head(f"{proxy}/https://github.com", timeout=5).ok:
            return proxy
    except requests.exceptions.RequestException:
        pass
    return None


def get_working_proxy():
    with ThreadPoolExecutor(max_workers=len(PROXY_URLS)) as executor:
        futures = {executor.submit(check_proxy, p): p for p in PROXY_URLS}
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                return result
    return None


def get_download_url(url: str) -> str:
    if can_connect(url):
        return url
    proxy = get_working_proxy()
    if not proxy:
        raise ValueError("无可用代理")
    return f"{proxy}/{url}"


def _stream_to_file(url, filepath, timeout):
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        with open(filepath, "wb") as f:
            f.write(resp.read())


def download_file(url_or_path: str, filepath: str, timeout: int = 10):
    # 本地文件直接拷贝
    if os.path.exists(url_or_path):
        print(f"使用本地文件路径: {url_or_path}")
        shutil.copy(url_or_path, filepath)
        return
    if not url_or_path.startswith(("http://", "https://")):
        raise ValueError(f"无效的路径或 URL: {url_or_path}")

    def _try_once():
        dl = get_download_url(url_or_path)
        print(f"当前使用的下载链接: {dl}")
        _stream_to_file(dl, filepath, timeout)

    try:
        try:
            _try_once()
        except urllib.error.URLError as e:
            print(f"下载失败，错误信息: {e}\n尝试再次进行下载")
            _try_once()
    except Exception as e:
        print(f"下载过程中发生错误: {e}")
        _fallback_download(filepath, url_or_path)


def _fallback_download(filepath, original_url):
    """联网与代理均失败时，回退到内嵌版本或让用户手动提供地址。"""
    data_path = get_external_data_path()
    if data_path:
        print("使用内嵌版本")
        name = os.path.splitext(os.path.basename(filepath))[0]
        embedded = next(
            (os.path.join(data_path, f) for f in os.listdir(data_path)
             if f.startswith(f"{name}-") and f.endswith(".zip")),
            None,
        )
        if embedded:
            shutil.copy(embedded, filepath)
            print(f"已将内嵌版本文件复制到: {filepath}")
            return
        raise ValueError("内嵌文件未找到")

    prompt = ("无法访问 GitHub 且无可用代理，请手动输入下载地址或本地文件路径"
              "（如 https://mirror.ghproxy.com/https://github.com/Mzdyl/LiteLoaderQQNT_Install"
              "/archive/master.zip 或 C:\\path\\to\\file.zip ）：")
    url = input(prompt)
    if not url:
        raise ValueError("未提供有效的下载地址或本地文件路径")
    download_file(url, filepath)


def get_external_data_path():
    """兼容 PyInstaller / Nuitka 打包后的资源目录。"""
    if hasattr(sys, "_MEIPASS"):
        return sys._MEIPASS
    base_dir = os.path.dirname(os.path.abspath(__file__))
    if any(f.startswith("LiteLoaderQQNT-") and f.endswith(".zip") for f in os.listdir(base_dir)):
        return base_dir
    return None


def get_latest_tag(repo):
    response = requests.get(f"{GITHUB_API}/repos/{repo}/releases")
    response.raise_for_status()
    releases = response.json()
    return releases[0]["tag_name"] if releases else None


def get_internal_version(filename):
    """从内嵌文件名 {name}-{version}.zip 中提取版本号。"""
    name = os.path.splitext(filename)[0]
    data_path = get_external_data_path()
    if not data_path:
        raise FileNotFoundError("无法找到外部数据路径。")
    for file in os.listdir(data_path):
        if file.startswith(f"{name}-") and file.endswith(".zip"):
            return file.split("-")[-1].replace(".zip", "")
    return None


def download_and_extract_form_release(repos: str):
    """下载并解压指定仓库的最新 release；若与内嵌版本一致则直接用内嵌包。"""
    if repos not in REPO_FILENAMES:
        print("仓库名称无效")
        return

    filename = REPO_FILENAMES[repos]
    name = os.path.splitext(filename)[0]
    temp_dir = tempfile.gettempdir()
    zip_path = os.path.join(temp_dir, filename)
    extract_dir = os.path.join(temp_dir, name)

    try:
        latest = get_latest_tag(repos)
        internal = get_internal_version(filename)
        if latest and latest == internal:
            print(f"内置版本({internal})与最新版本一致，使用内置版本")
            embedded = os.path.join(get_external_data_path(), f"{name}-{internal}.zip")
            shutil.unpack_archive(embedded, extract_dir)
            return
    except Exception as e:
        print(f"从 GitHub 获取版本信息失败: {e}")

    print("下载最新版本")
    url = f"https://github.com/{repos}/releases/latest/download/{filename}"
    download_file(url, zip_path)
    shutil.unpack_archive(zip_path, extract_dir)


# ----------------------------- 安装步骤 -----------------------------
def countdown_input(prompt, default="y"):
    print(prompt)
    start = time.time()
    while time.time() - start < INPUT_TIMEOUT:
        if msvcrt.kbhit():
            return msvcrt.getch().decode("utf-8").strip().lower()
    return default


def _backup_old_ll(src, dst):
    if not os.path.exists(src):
        return
    try:
        os.rename(src, dst)
    except Exception as e:
        print(f"重命名失败，尝试 shutil.move(): {e}")
        time.sleep(1)
        try:
            shutil.move(src, dst)
        except Exception as e2:
            print(f"shutil.move() 备份失败: {e2}")
            return
    print(f"已将旧版备份为: {dst}")


def _move_with_retry(src, dst):
    try:
        shutil.move(src, dst)
    except Exception as e:
        print(f"移动 {src} 失败，尝试再次: {e}")
        time.sleep(1)
        try:
            shutil.move(src, dst)
        except Exception as e2:
            print(f"再次移动失败: {e2}")


def install_liteloader(file_path):
    try:
        temp_dir = tempfile.gettempdir()
        download_and_extract_form_release("MrNya907/LiteLoaderQQNT")
        print("下载完成，开始安装 LiteLoaderQQNT")

        source_dir = os.path.join(file_path, "resources", "app", "LiteLoaderQQNT")
        destination_dir = os.path.join(file_path, "resources", "app", "LiteLoaderQQNT_bak")

        _backup_old_ll(source_dir, destination_dir)
        _move_with_retry(os.path.join(temp_dir, "LiteLoaderQQNT"), source_dir)
    except Exception as e:
        print(f"安装LL过程发生错误: {e}")


def setup_environment_and_move_files(qq_exe_path):
    try:
        lite_loader_profile = os.getenv("LITELOADERQQNT_PROFILE")
        if lite_loader_profile:
            modify_change = countdown_input(f"检测到数据目录为 {lite_loader_profile}，是否修改(y/N): ", "n")
        else:
            modify_change = countdown_input("检测到未设置 LITELOADERQQNT_PROFILE 环境变量，是否设置环境变量？(Y/n): ")

        if modify_change != "y":
            print("已取消修改环境变量操作。")
            return

        print("默认将为你修改为用户目录下 Documents 文件夹内")
        custom_path_choice = countdown_input("是否使用自定义路径？(y/N): ", "n")
        if custom_path_choice == "y":
            root = tk.Tk()
            root.withdraw()
            custom_path = os.path.normpath(filedialog.askdirectory(title="请选择你要设定的 LiteLoaderQQNT 数据文件"))
            command = f'setx LITELOADERQQNT_PROFILE "{custom_path}"'
        else:
            default_path = get_document_path() + "\\LiteloaderQQNT"
            command = f'setx LITELOADERQQNT_PROFILE "{default_path}"'

        os.system(command)
        print("注意，目前版本修改环境变量后需重启电脑 Python 才能检测到")
        print("但不影响 LiteloaderQQNT 正常使用")
        print("接下来尝试检查是否存在旧数据并尝试移动")

        lite_loader_profile = custom_path if custom_path_choice == "y" else default_path
        os.environ["ML_LITELOADERQQNT_TEMP"] = lite_loader_profile

        source_dir = os.path.join(os.path.dirname(qq_exe_path), "resources", "app", "LiteLoaderQQNT")
        folders = ["plugins", "data"]
        if all(os.path.exists(os.path.join(source_dir, f)) for f in folders):
            for folder in folders:
                source_folder = os.path.join(source_dir, folder)
                target_folder = os.path.join(lite_loader_profile, folder)
                if os.path.exists(target_folder):
                    print(f"目标文件夹 {target_folder} 已存在，跳过移动操作。")
                else:
                    shutil.move(source_folder, target_folder)
                    print(f"成功移动 {folder} 文件夹至 {lite_loader_profile}")
        print(f"你的 LiteloaderQQNT 插件数据目录在 {lite_loader_profile}")
    except Exception as e:
        print(f"检测并修改数据目录时发生错误: {e}")


def cleanup_old_bak(qq_exe_path):
    try:
        file_path = os.path.dirname(qq_exe_path)

        # 赋予目录完全控制权，并删除旧备份
        for sub in ("LiteLoaderQQNT_bak", "LiteLoaderQQNT"):
            change_folder_permissions(os.path.join(file_path, "resources", "app", sub), "everyone", "(oi)(ci)(F)")

        bak_file = qq_exe_path + ".bak"
        if os.path.exists(bak_file):
            os.remove(bak_file)
            print(f"已删除备份文件: {bak_file}")

        try:
            shutil.rmtree(os.path.join(file_path, "resources", "app", "LiteLoaderQQNT_bak"), ignore_errors=True)
        except Exception as e:
            print(f"移除旧版备份失败，尝试再次移除: {e}")
            os.system(f'del "{os.path.join(file_path, "resources", "app", "LiteLoaderQQNT_bak")}" /F')
    except Exception as e:
        print(f"移除旧版备份时发生错误: {e}")


def patch_index_js(file_path):
    try:
        app_launcher_path = os.path.join(file_path, "resources", "app", "app_launcher")
        index_path = os.path.join(app_launcher_path, "index.js")
        print("开始修补 index.js…")

        shutil.copyfile(index_path, index_path + ".bak")
        print("已将旧版文件备份为 index.js.bak ")

        ll_path = os.path.join(file_path, "resources", "app", "LiteLoaderQQNT").replace(os.sep, "/")
        with open(index_path, "w", encoding="utf-8") as f:
            f.write(f"require('{ll_path}');\n")
            f.write("require('./launcher.node').load('external_index', module);")
    except Exception as e:
        print(f"修补 index.js 时发生错误: {e}")


def create_launcher_js(file_path, version_path, launcher_name="ml_install.js"):
    try:
        app_launcher_path = os.path.join(version_path, "resources", "app", "app_launcher")
        os.makedirs(app_launcher_path, exist_ok=True)

        launcher_js_path = os.path.join(app_launcher_path, launcher_name)
        print(f"开始创建 {launcher_js_path}...")

        ll_path = os.path.join(file_path, "resources", "app", "LiteLoaderQQNT").replace(os.sep, "/")
        with open(launcher_js_path, "w", encoding="utf-8") as f:
            f.write(f"require(String.raw`{ll_path}`);\n")

        print(f"已创建 {launcher_name} 文件")
        return launcher_js_path
    except Exception as e:
        print(f"创建 launcher 文件时发生错误: {e}")
        return None


def patch_package_json(version_path, launcher_name="ml_install.js"):
    try:
        package_path = os.path.join(version_path, "resources", "app", "package.json")
        print("开始修补 package.json…")

        shutil.copyfile(package_path, package_path + ".bak")
        print("已将旧版文件备份为 package.json.bak ")

        with open(package_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        data["main"] = f"./app_launcher/{launcher_name}"
        with open(package_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, ensure_ascii=False)

        print(f'"main" 字段已修改为: {data["main"]}')
    except Exception as e:
        print(f"修补 package.json 时发生错误: {e}")


def _resolve_plugin_path(file_path):
    """统一解析插件目录：优先环境变量，其次安装器临时变量，最后默认目录。"""
    profile = os.getenv("LITELOADERQQNT_PROFILE")
    temp = os.getenv("ML_LITELOADERQQNT_TEMP")
    if profile:
        return os.path.join(profile, "plugins")
    if temp:
        print("未能检测到LITELOADERQQNT_PROFILE，但检测到安装器临时环境变量，猜测你已设置环境变量，使用安装器临时环境变量")
        return os.path.join(temp, "plugins")
    print("未能检测到LITELOADERQQNT_PROFILE，使用默认路径")
    return os.path.join(file_path, "resources", "app", "LiteLoaderQQNT", "plugins")


def patch(file_path):
    try:
        plugin_path = _resolve_plugin_path(file_path)

        if not os.path.exists(plugin_path):
            os.makedirs(plugin_path)
            print(f"插件目录 {plugin_path} 不存在，已创建。")

        print(f"你的插件路径是 {plugin_path}")
        print("赋予插件目录和插件数据目录完全控制权(解决部分插件权限问题)")
        change_folder_permissions(plugin_path, "everyone", "(oi)(ci)(F)")
        change_folder_permissions(os.path.join(os.path.dirname(plugin_path), "data"), "everyone", "(oi)(ci)(F)")
    except Exception as e:
        print(f"发生错误: {e}")
        print("大概率不影响安装，安装继续")


def install_plugin_store(file_path):
    try:
        plugin_path = _resolve_plugin_path(file_path)
        existing = os.path.join(plugin_path, "list-viewer")
        temp_dir = tempfile.gettempdir()

        has_index = os.path.exists(os.path.join(existing, "main", "index.js"))
        if os.path.exists(existing) and has_index:
            print("检测到已安装插件商店，不再重新安装")
            return

        if not os.path.exists(plugin_path):
            os.makedirs(plugin_path, exist_ok=True)
        elif not has_index:
            print("检测到已安装插件商店可能存在问题，即将重装")
            shutil.rmtree(existing)

        print("更新和安装插件请使用 release 版本")
        print("非 release 版本可能导致 QQ 无法正常启动")

        download_and_extract_form_release("ltxhhz/LL-plugin-list-viewer")
        shutil.move(os.path.join(temp_dir, "list-viewer"), plugin_path)
    except Exception as e:
        print(f"安装插件商店发生错误: {e}\n请尝试手动安装")


def check_for_updates():
    try:
        latest_url = "https://github.com/Mzdyl/LiteLoaderQQNT_Install/releases/latest"
        latest_release = requests.get(latest_url, timeout=2).url.split("/")[-1]

        if not compare_versions(latest_release, CURRENT_VERSION):
            print("当前已是最新版本，开始安装。")
            return

        print(f"发现新版本 {latest_release}！")
        if countdown_input("是否要下载更新？输入 'y' 确认，5 秒内未输入则跳过更新。", "n") == "y":
            url = f"https://github.com/Mzdyl/LiteLoaderQQNT_Install/releases/download/{latest_release}/install_windows.exe"
            download_file(url, f"install_windows-{latest_release}.exe")
            print("版本已更新，请重新运行最新脚本。")
            input("按 回车键 退出")
            sys.exit(0)
        print("跳过更新，继续安装。")
    except Exception as e:
        print(f"检查更新阶段发生错误: {e}")
        print("将跳过检查更新，继续安装")


def get_latest_version(file_path):
    """返回 QQ versions 目录下版本号最大的子目录名。"""
    versions_dir = os.path.join(file_path, "versions")
    if not os.path.isdir(versions_dir):
        raise FileNotFoundError(f"无法找到 versions 目录: {versions_dir}")

    version_names = [d for d in os.listdir(versions_dir) if os.path.isdir(os.path.join(versions_dir, d))]
    if not version_names:
        raise FileNotFoundError("在 versions 目录下未找到任何版本文件夹")

    latest = sorted(version_names, reverse=True)[0]
    print(f"检测到最新版本目录: {latest}")
    return latest


# ----------------------------- 主流程 -----------------------------
def main():
    global INPUT_TIMEOUT
    try:
        if "--silent" in sys.argv:
            INPUT_TIMEOUT = 0

        github_actions = os.getenv("GITHUB_ACTIONS", False)

        if not ctypes.windll.shell32.IsUserAnAdmin():
            print("推荐使用管理员运行")

        qq_exe_path = get_qq_path()
        file_path = os.path.dirname(qq_exe_path)

        if os.path.exists(os.path.join(file_path, "SKIP_UPDATE")):
            print("检测到 SKIP_UPDATE 文件，跳过更新")
        else:
            check_for_updates()

        check_and_kill_qq("QQ.exe")
        if not github_actions:
            setup_environment_and_move_files(qq_exe_path)
        cleanup_old_bak(qq_exe_path)

        qq_size_mb = os.path.getsize(qq_exe_path) / (1024 * 1024)
        if qq_size_mb < 10:
            print("QQ大小小于 10MB，判断为新版")
            latest_version = get_latest_version(file_path)
            version_path = os.path.join(file_path, "versions", latest_version)
            qq_dll_path = os.path.join(version_path, "QQNT.dll")
            create_launcher_js(file_path, version_path)
            patch_package_json(version_path)
        else:
            print("QQ大小大于 10MB，判断为旧版")
            patch_index_js(file_path)
            qq_dll_path = qq_exe_path

        if os.path.exists(os.path.join(file_path, "dbghelp.dll")):
            print("检测到dbghelp.dll，推测你已修补QQ，跳过修补")
        else:
            patch_pe_file(qq_dll_path)

        install_liteloader(file_path)
        patch(file_path)

        print("LiteLoaderQQNT 安装完成！接下来进行插件列表安装")
        install_plugin_store(file_path)

        if not github_actions:
            print("如果安装过程中没有提示发生错误")
            print("但 QQ 设置界面没有 LiteLoaderQQNT")
            print("请检查已安装过的插件")
            print("插件错误会导致 LiteLoaderQQNT 无法正常启动")
            print("按 回车键 退出…")
            input("如有问题请截图安装界面反馈")

    except Exception as e:
        print(f"发生错误: {e}")
        print(traceback.format_exc())
        input("按 回车键 退出。")


if __name__ == "__main__":
    main()

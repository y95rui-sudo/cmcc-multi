#!/usr/bin/env python3
"""PC端入口：双击/直接运行即启动本地Web管理（等价 cmcc_multi.py pc）。

Windows 免安装单文件 exe 由 GitHub Actions 用 PyInstaller 打包本入口
（.github/workflows/build-windows.yml），产物 cmcc-multi-pc.exe，
无需安装 Python、无需管理员权限，数据存用户目录 ~/.cmcc-multi。
"""
import os
import sys

# Windows 控制台默认编码（如 cp1252/gbk）打印中文帮助/日志会 UnicodeEncodeError 崩溃；
# 入口最早处强制 stdout/stderr 为 UTF-8（errors=replace 兜底，绝不因编码崩）。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# 源码运行时能找到同仓库的 cmcc_multi.py；PyInstaller 打包后模块已内置。
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cmcc_multi

if __name__ == "__main__":
    # 无参数（双击 exe）默认进 PC 管理界面；带参数原样透传（如 --port）。
    sys.argv = [sys.argv[0], "pc"] + sys.argv[1:]
    cmcc_multi.main()

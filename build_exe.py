# -*- coding: utf-8 -*-
"""一键打包 AI模型出错诊断.exe（单文件、无控制台窗口）"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "AI模型出错诊断.pyw")
NAME = "AI模型出错诊断"


def main():
    subprocess.check_call([sys.executable, "-m", "pip", "install", "--quiet", "pyinstaller"])
    subprocess.check_call([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--onefile", "--windowed",
        "--name", NAME,
        "--distpath", os.path.join(HERE, "dist"),
        "--workpath", os.path.join(HERE, "build"),
        "--specpath", os.path.join(HERE, "spec"),
        SCRIPT,
    ])
    out = os.path.join(HERE, "dist", NAME + ".exe")
    print("build ok:", out)


if __name__ == "__main__":
    main()

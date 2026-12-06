@echo off
chcp 65001 >nul
cd /d "%~dp0"
py -3.13 -B app.py
if errorlevel 1 (
    echo 启动失败。请确认已安装 Python 3.13.17 和 Tkinter。
    pause
)

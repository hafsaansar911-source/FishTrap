@echo off
cd /d "%~dp0"
echo LAN DEMO MODE: the app will be reachable by devices on your Wi-Fi.
echo Only use this on a trusted private network, and stop it when finished.
echo Find your laptop IP with:  ipconfig   (look for IPv4 Address), then open http://THAT-IP:5000 on the phone.
set PHISHTRAP_LAN=1
call START.bat

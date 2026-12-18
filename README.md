# 使用方法

CachyOS / ArchLinux

## 编译 `dinput8.dll`

```
sudo pacman -S --needed mingw-w64-gcc git
git clone https://github.com/krteke/bf1_dinput8.git --recurse-submodules
cd bf1_dinput8
```

```shell
x86_64-w64-mingw32-gcc -shared -O2 -Wall -o dinput8.dll \
  dinput8.c dinput8.def \
  minhook/src/buffer.c minhook/src/hook.c minhook/src/trampoline.c minhook/src/hde/hde64.c \
  -Iminhook/include \
  -static-libgcc
```

## 复制文件

将原 `dinput8.dll` 重命名为`dinput8_misaka.dll`

把 64 位 `C:\Windows\System32\cabinet.dll` 和刚刚编译的 `dinput8.dll` 拷进游戏目录

## DLL 覆写

`dinput8` -> `n,b`

`cabinet` -> `n,b`

## 中文界面
写注册表

```shell
WINEPREFIX="/path/to/prefix" \
PROTONPATH="/usr/share/steam/compatibilitytools.d/proton-cachyos-slr" \
umu-run reg add 'HKLM\SOFTWARE\EA Games\Battlefield 1' /v Locale /t REG_SZ /d zh_TW /f /reg:64

WINEPREFIX="/path/to/prefix" \
PROTONPATH="/usr/share/steam/compatibilitytools.d/proton-cachyos-slr" \
umu-run reg add 'HKLM\SOFTWARE\EA Games\Battlefield 1' /v Locale /t REG_SZ /d zh_TW /f /reg:32
```
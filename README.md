# Made In Heaven / 天堂制造

一款Android内核时钟加速器

目前且尚不稳定，存在一些可能导致系统崩溃的BUG。

## 适配内核
- android12-5.10 (已测试RedmiNote12TPro)

## 使用
在[Release](https://github.com/bszapp/MadeInHeaven/releases/latest)下载与设备KMI对应的 `<KMI>-builder.sh`，移动到可执行位置（例如/tmp或者/data/adb）并使用任意执行器（例如MT管理器，也可以adb shell）在root权限下运行。构建需要数分钟，成功后会在同目录创建“天堂制造.sh”，直接运行即可。

## 诊断
在脚本启动前运行`catch.sh`，在复现出问题后再次运行，即可导出日志到脚本同目录`log.txt`。

## 已有功能

- 系统全局时间0.01x~20x加速
- 音频变速处理
- 物理屏幕刷新率补偿（低倍补帧高倍不卡）
- 可选的修改系统日期（对于一些游戏可能运行并不关注日期所以可以关闭以显示物理真实时间）
- 使用浮窗配置（可选是否截屏录屏中隐藏）

## 已知适配项

- 整个系统动画
- 录屏时保持系统原速度（也就是说录屏看不出视频有任何变速痕迹）
- native应用（含浏览器、游戏、flutter等）
- 视频加减速（包括视频网站/软件的广告）
- scrcpy工具投屏变速后的手机画面及音频

尚未发现未适配的项目，部分依赖云端时钟（例如部分看广告领金币有云端校验）不可用，直播会不停缓冲（预知不了未来！！）。

## 开发
Linux / WSL：
```sh
./build.sh
```
Windows（PowerShell）：
```powershell
.\build.ps1
```

默认构建全部KMI的builder和`catch.sh`。传入`--target KMI版本`可只构建对应的builder，传入 `--catch-only`可只构建共享的诊断脚本。产物位于`build/outputs/`。

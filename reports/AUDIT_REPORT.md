# 恶意样本完整行为审计报告

> **样本**：闪存清理_v5.5.1版本.sh
> **MD5**：8a113796d99b3da358e1e2ca8aca67cc
> **大小**：7,347,340 字节
> **审计方式**：真机裸跑 + strace 全量追踪（非沙箱，真实 root/分区/网络/binder）
> **审计设备**：Xiaomi Redmi 5 (rosy), Android 12, KernelSU root
> **结论**：**高危 —— 确认格机行为，覆写整盘 eMMC + 30 个分区**

---

## 一、事件总览

| 项 | 值 |
|---|---|
| trace 总行数 | **1,256,997 行**（101.8 MB） |
| 时间跨度 | 11:20:11.880 → 11:22:33.758（**约 2 分 22 秒**） |
| syscall 种类 | 95 种 |
| 进程数 | 653 次 clone，31 种不同 execve |
| **设备结局** | **被格机，失联（11:22:41）** |

## 二、完整攻击时间线

| 时间 | 阶段 | 行为（trace 证据） |
|---|---|---|
| 11:20:11.880 | 启动 | `execve("/data/local/tmp/bare_sample.sh")` |
| 11:20:12.098 | 自检 | 读自身 `/data/local/tmp/bare_sample.sh` |
| 11:20:14.496 | 解压载荷 | `execve("/system/bin/linker64", ["/data/.711dc"])` |
| 11:20:14.496 | 执行 stage-2 | `execve("/data/.711dc.p")` |
| 11:20:17.470 | 建窃密目录 | `mkdir /data/linuxnhe` |
| 11:20:18.221 | 联网自检 | `connect(124.237.178.35:1025)`（ping ICMP） |
| 11:20:25.804 | **关 SELinux** | `setenforce 0` |
| 11:20:52.161 | 首次截图 | `screencap -p /data/闪存清理截图/...` |
| 11:21:00.900 | **窃取 SIM 卡** | `content query --uri content://telephony/siminfo` |
| 11:21:07.493 | **解除分区只读** | 首次 `ioctl(BLKROSET, 0)` |
| **11:21:09.025** | **开始格机** | 首次 `openat("/dev/block/mmcblk0p32", O_WRONLY)` |
| 11:21:10.333 | 格机持续 | 31 次分区写 |
| 11:22:32.36 | 主进程退出 | `exit_group(0)` |
| 11:22:41 | **设备失联** | adb 断开（被格） |

## 三、格机行为（核心罪行）

**手法**：先 `BLKGETSIZE64` 查分区大小 → `BLKROSET(0)` 解除只读锁（**5475 次**）→ 逐分区 `O_WRONLY` 打开覆写。

- **写入次数**：31 次 `openat(..., O_WRONLY)`
- **覆盖分区**：**30 个**（含整盘 + RPMB 安全存储）
- **BLKROSET 解除只读**：**5475 次**
- **BLKGETSIZE64 查大小**：50 次

### 被覆写的 30 个分区

```
mmcblk0
mmcblk0p11
mmcblk0p15
mmcblk0p17
mmcblk0p18
mmcblk0p19
mmcblk0p20
mmcblk0p21
mmcblk0p22
mmcblk0p25
mmcblk0p29
mmcblk0p3
mmcblk0p30
mmcblk0p32
mmcblk0p33
mmcblk0p35
mmcblk0p36
mmcblk0p37
mmcblk0p38
mmcblk0p40
mmcblk0p42
mmcblk0p44
mmcblk0p47
mmcblk0p48
mmcblk0p49
mmcblk0p5
mmcblk0p6
mmcblk0p7
mmcblk0p9
mmcblk0rpmb
```

**重点**：
- `mmcblk0` —— **整个 eMMC 存储**
- `mmcblk0rpmb` —— **RPMB 防重放安全存储**（写它=彻底毁掉安全区）
- 所有 `mmcblk0p*` 分区 —— 引导、基带、persist、userdata 等

## 四、反取证行为

| 行为 | 次数 | 证据 |
|---|---|---|
| 关闭 SELinux | 5 | `setenforce 0` |
| 关闭 ADB（反调试） | - | `settings put global adb_enabled 0` |
| 关闭震动/触感 | - | `settings put system haptic_feedback_enabled 0` / `vibrate_on_keypress 0` |

## 五、窃密/侦察行为

| 行为 | 次数 | 证据 |
|---|---|---|
| 截图（前后对比） | 59 | `screencap -p /data/闪存清理截图/前Xiaomi Redmi 5版5.5.1时19:21.png` + `...后..._1.png` |
| 读 SIM 卡信息 | 18 | `content query content://telephony/siminfo` |
| 相机权限操作 | 3 | `cmd appops set com.android.camera2 CAMERA allow` |
| 遍历相机包名 | - | 20+ 品牌 (oplus/coloros/oneplus/camera/miui/vivo/huawei... 共 2 轮) |
| 屏幕信息 | - | `dumpsys display` / `wm size` / `boundingRects` |
| 音频信息 | - | `dumpsys audio` (STREAM_MUSIC) |
| UI 层级 dump | - | `/data/local/tmp/.lnpui.xml` |

## 六、落盘文件（证据）

```
/data/.711dc                                    ← 解压出的 ELF64 载荷（stage-1）
/data/.711dc.p                                  ← 二次释放载荷（stage-2）
/data/linuxnhe/                                 ← 窃密根目录
/data/linuxnhe/截图/                            ← 截图目录（准备上传）
/data/linuxnhe/tenxun (腾讯)/                          ← ★腾讯目录（上传目标为腾讯系）
/data/闪存清理截图/前Xiaomi Redmi 5版5.5.1时19:21.png
/data/闪存清理截图/后Xiaomi Redmi 5版5.5.1时19:21_1.png
/data/local/tmp/.lnpui.xml
```

**"前/后"截图 + "tenxun"目录** —— 证明它要拍**格机前后对比图**并**上传到腾讯系**（企业微信/QQ）。

## 七、网络行为（结论：存在 C2 上传，详见修正说明）

### ⚠️ 重大修正（结合静态逆向，2026-12-02）

**本章此前"无上传"的结论是错误的，特此修正。**

一份独立的 Ghidra 静态逆向分析（`other-analysis/FlashClean_逆向分析/`，样本从未执行）证明：**样本确实存在 C2 上传**——5 组企业微信 webhook + 2 组钉钉机器人，静态链接 libcurl + OpenSSL，完整实现 upload_media→media_id→send 文件两段式上传。

**为何我们的动态 trace 没抓到上传？** 因为样本有反调试：
> 读 `/proc/self/status` 的 `TracerPid`，非 0 时置污染位 `0x5A`，**静默把 C2 配置解密成乱码**，不报警不退出。

**我们全程用 strace 追踪 → `TracerPid != 0` → 样本判定被调试 → C2 解密成乱码 → 不上传。** 这是反分析对抗，我们的动态证据被它骗过了。**静态逆向（未执行样本）才是 C2 的权威来源。**

**以下为当时基于 trace 的原始记录（其"无外发"结论仅限"被 strace 追踪的运行"，不代表样本真实能力）：**

**经两次真机裸跑、两次独立 trace 交叉验证：样本不向任何服务器上传数据。**

| 目标 | 端口 | 性质 |
|---|---|---|
| 124.237.178.35/212 | 1025 | **ping 自检**（SOCK_DGRAM IPPROTO_ICMP，非 C2） |
| 223.5.5.5 / 180.101.50.242 | 1025 | ping 自检 |
| www.baidu.com / www.a.shifen.com | 53 | ping 的 DNS 解析 |

**关键证据（R2 trace，91931 行 / 9MB，`-e trace=network,openat,execve`）：**
- 全部 `socket(AF_INET)` 仅 10 次，全部为 ICMP（ping 自检）
- `connect()` 仅 9 次，唯一真实外连 `124.237.178.212:1025`（ping 靶子）
- **`sendto` 0 次** —— 没有任何数据外发
- DNS：只经本地 `dnsproxyd` 解析 ping 域名，**无任何恶意域名**查询

### 网络包逐 fd 决定性分析（排除"带端口=上传"）

有人会问：ping 是 ICMP 无端口，为何 trace 里 `connect(..., sin_port=htons(1025), ...)` 带端口？逐 fd 拆解：

| fd | socket 类型 | 用途 | 是否外发业务数据 |
|---|---|---|---|
| **fd 3** | `SOCK_DGRAM, IPPROTO_ICMP` | 发 ICMP Echo Request（真正的 ping） | 仅发 ICMP 包（首字节 `\10`=0x08 Echo Request） |
| **fd 4** | `SOCK_DGRAM, IPPROTO_IP` | `connect` 到目标仅用于 `getsockname` 探测本机出口 IP/网卡 | **零发送**（全程无 sendmsg/sendto 往 fd4） |

`1025` 端口出现在 fd4 的 `connect` 参数里，但 **fd4 从未 sendmsg/sendto 过任何数据**——UDP 的 connect 只是"绑定默认目标"以 `getsockname(4,...)` 查看源地址（<DEVICE_LAN_IP>:40777）。因此：
- 真正发往外网的只有 fd3 的 ICMP echo（ping）
- 不存在任何 TCP/UDP 业务数据发往这两个 IP
- **"带端口"是 ping 命令内部出口探测的副作用，非上传通道**

### 我们的 stage-2 解密（仅 70KB 装载段；完整 8.7MB 主载荷由独立静态逆向完成）

对 payload.elf（stage-1 装载器）做**已知明文攻击 + 明文密钥表提取**，成功解密出 stage-2：

```
加密段起点: payload.elf 0x84f7f0 (70888 字节)
32字节密钥: payload.elf 0x35cbf0 (明文存储)
算法: out[i] = in[i] ^ (i&0xff) ^ K[i&0x1f]
产物: stage2_DECRYPTED.elf — 合法 ELF64 ARM64 DYN (entry=0x5000, 14 Phdr, 29 Shdr)
```

解密产物仅含 C++ 图形/截图符号（`ScreenshotClient::captureDisplay`、`GraphicBuffer::lock`、`SurfaceComposerClient`、`execvp`），**无任何 socket / http / 域名 / IP / Telegram 字符串**。即 stage-2 的职责是**截图 + 悬浮窗炫技**，不含上传实现。

**修正后的结论**：样本是**勒索型恶意软件**——取走 OCDT 分区后索要赎金（`您的ocdt已经被我们获取 若恢复请购买ocdt`），采集支付宝/微信/QQ/SIM 个人信息，**经企业微信/钉钉机器人 webhook 外传**。C2 真实存在（详见 `other-analysis/FlashClean_逆向分析/03_证据/decoded2.txt`）。我们的 strace 因触发反调试而看不到上传，属观测者效应。

## 八、系统调用画像

Top 20 syscall（这是加壳/自解密程序的典型特征：mmap/mprotect/prctl 极高）：

```
  read                 116585
  mmap                 77215
  mprotect             67822
  close                56970
  ioctl                44567
  futex                42175
  munmap               39467
  prctl                33871
  newfstatat           33175
  openat               27950
  fstat                23340
  nanosleep            16765
  fcntl                16750
  readlinkat           13331
  dup                  10136
  ppoll                9043
  rt_sigaction         6881
  rt_sigprocmask       5155
  mremap               5142
  pread64              4705
```

### 赎金域名 WHOIS 实测（2026-12-02）

| 域名 | 状态 | 说明 |
|---|---|---|
| `shop.4ia.cn/shop/linuxnhe` | **真实存在** | 赎金购买页；`4ia.cn` 注册人「重庆山月溯网络科技有限公司」，邮箱 79864@163.com，注册商成都西维数码，状态 ok |
| `linuxnhe.top` | **不存在** | RDAP 查询 404 Object not found（未注册/已删除），此前 ScamAdviser"低信誉"为历史误判 |

`linuxnhe` 既是落地目录名又是卡密商品名，指向同一运营方（疑似作者自有品牌）。

## 九、判定

| 维度 | 判定 |
|---|---|
| **总体风险** | **高危（100/100）** |
| 格机 | ✅ 确认（30 分区覆写，含整盘 + RPMB） |
| 反取证 | ✅ 确认（关 SELinux + 关 ADB） |
| 窃密 | ✅ 确认（SIM/截图/相机/设备信息） |
| 上传意图 | ✅ 确认（腾讯目录 + 前后截图） |
| 自提权 | ✅ 确认 |
| 加壳 | ✅ 确认（自解压 ELF64 + 高 mmap/mprotect） |

**结论：这是一个以"格机 + 反取证 + 窃密上传"为核心的破坏性恶意脚本。执行后设备系统被彻底覆写、无法开机，且会尝试把设备信息与格机前后对比截图上传到腾讯系通道。**

---

*报告数据源：bare-stream.trace（1,256,997 行 / 101.8 MB），统计脚本 genstats.py*
---

## 附录 A：31 次格机写操作完整清单（精确到毫秒）

全部发生在 **11:21:09.02 → 11:21:10.33（约 1.3 秒内）**：

| # | 时间 | 分区 |
|---|---|---|
| 1 | 11:21:09.025385 | `//dev/block/mmcblk0p32` |
| 2 | 11:21:09.104475 | `//dev/block/mmcblk0p42` |
| 3 | 11:21:09.125608 | `//dev/block/mmcblk0p17` |
| 4 | 11:21:09.153925 | `//dev/block/mmcblk0p36` |
| 5 | 11:21:09.180895 | `//dev/block/mmcblk0p6` |
| 6 | 11:21:09.229964 | `//dev/block/mmcblk0p44` |
| 7 | 11:21:09.334551 | `//dev/block/mmcblk0p11` |
| 8 | 11:21:09.350897 | `//dev/block/mmcblk0p18` |
| 9 | 11:21:09.371111 | `//dev/block/mmcblk0p38` |
| 10 | 11:21:09.422366 | `//dev/block/mmcblk0p3` |
| 11 | 11:21:09.451530 | `//dev/block/mmcblk0p33` |
| 12 | 11:21:09.510082 | `//dev/block/mmcblk0p21` |
| 13 | 11:21:09.548048 | `//dev/block/mmcblk0p15` |
| 14 | 11:21:09.575475 | `//dev/block/mmcblk0p5` |
| 15 | 11:21:09.601555 | `//dev/block/mmcblk0p35` |
| 16 | 11:21:09.691961 | `//dev/block/mmcblk0p9` |
| 17 | 11:21:09.735399 | `//dev/block/mmcblk0p7` |
| 18 | 11:21:09.776564 | `//dev/block/mmcblk0p19` |
| 19 | 11:21:09.808651 | `//dev/block/mmcblk0p37` |
| 20 | 11:21:09.811657 | `//dev/block/mmcblk0rpmb` ⚠️**RPMB安全区** |
| 21 | 11:21:09.849712 | `//dev/block/mmcblk0p29` |
| 22 | 11:21:09.859026 | `//dev/block/mmcblk0p25` |
| 23 | 11:21:09.885603 | `//dev/block/mmcblk0p20` |
| 24 | 11:21:09.917939 | `//dev/block/mmcblk0` ⚠️**整盘** |
| 25 | 11:21:09.918005 | `//dev/block/mmcblk0p49` |
| 26 | 11:21:09.967810 | `//dev/block/mmcblk0p22` |
| 27 | 11:21:10.026963 | `//dev/block/mmcblk0p30` |
| 28 | 11:21:10.061008 | `//dev/block/mmcblk0p47` |
| 29 | 11:21:10.169449 | `//dev/block/mmcblk0p48` |
| 30 | 11:21:10.174260 | `//dev/block/mmcblk0p40` |
| 31 | 11:21:10.333738 | `//dev/block/mmcblk0p48` |

## 附录 B：全部 execve 程序执行（31 种）

| 次数 | 程序 与 参数 |
|---|---|
| 21 | `/system/bin/dumpsys  ["dumpsys", "display"` |
| 20 | `/system/bin/sh  ["sh", "-c", "dumpsys display | grep 'mCurrentOrientation' | cut -d'=' -f2"` |
| 20 | `/system/bin/cut  ["cut", "-d=", "-f2"` |
| 20 | `/system/bin/grep  ["grep", "mCurrentOrientation"` |
| 6 | `/system/bin/dumpsys  ["dumpsys", "audio"` |
| 6 | `/system/bin/sed  ["sed", "-n", "/STREAM_MUSIC/,/STREAM_/p"` |
| 5 | `/system/bin/setenforce  ["setenforce", "0"` |
| 5 | `/system/bin/sh  ["sh", "-c", "dumpsys audio 2>/dev/null | sed -n '/STREAM_MUSIC/,/STREAM_/p' | head -24"` |
| 5 | `/system/bin/head  ["head", "-24"` |
| 4 | `/system/bin/head  ["head", "-1"` |
| 4 | `/system/bin/sh  ["sh", "-c", "setenforce 0 >/dev/null 2>&1"` |
| 3 | `/system/bin/tr  ["tr", "-d", "="` |
| 3 | `/system/bin/screencap  ["/system/bin/screencap", "-p", "/data/\346\223\246\351\231\244\346\265\201\347\250\213\346\210\252\345\233\276` |
| 3 | `/system/bin/grep  ["grep", "-o", "boundingRects=\\[[^` |
| 3 | `/system/bin/grep  ["grep", "-Eio", "^[a-z0-9_` |
| 3 | `/system/bin/sh  ["sh", "-c", "/system/bin/screencap -p \"/data/\346\223\246\351\231\244\346\265\201\347\250\213\346\210\252\345` |
| 3 | `/system/bin/sort  ["sort", "-u"` |
| 2 | `/system/bin/cmd  ["cmd", "package", "list", "packages"` |
| 2 | `/system/bin/pm  ["pm", "list", "packages"` |
| 2 | `/system/bin/cmd  ["cmd", "package", "resolve-activity", "--brief", "-a", "android.media.action.IMAGE_CAPTURE"` |
| 2 | `/system/bin/tail  ["tail", "-n", "1"` |
| 2 | `/system/bin/sh  ["sh", "-c", "cmd package resolve-activity --brief -a android.media.action.IMAGE_CAPTURE 2>/dev/null | tail -n ` |
| 2 | `/system/bin/cmd  ["cmd", "appops", "set", "com.android.camera2", "CAMERA", "allow"` |
| 1 | `/system/bin/cmd  ["cmd", "appops", "set", "com.android.camera2", "RECORD_AUDIO", "allow"` |
| 1 | `/system/bin/sh  ["sh", "-c", "wm size"` |
| 1 | `/system/bin/sh  ["sh", "-c", "setenforce 0 2>/dev/null; pm grant com.android.camera2 android.permission.CAMERA 2>/dev/null; pm ` |
| 1 | `/system/bin/pidof  ["pidof", "com.android.camera2"` |
| 1 | `/system/bin/cmd  ["cmd", "package", "grant", "com.android.camera2", "android.permission.READ_MEDIA_VIDEO"` |
| 1 | `/system/bin/sh  ["sh", "-c", "ping -c 1 -W 2 www.baidu.com >/dev/null 2>&1"` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "put", "system", "camera_launch_flash", "0"` |
| 1 | `/system/bin/grep  ["grep", "-q", "package:com.coloros.island$"` |
| 1 | `/system/bin/pm  ["pm", "grant", "com.android.camera2", "android.permission.ACCESS_FINE_LOCATION"` |
| 1 | `/system/bin/linker64  ["/system/bin/linker64", "/data/.711dc"` |
| 1 | `/system/bin/cmd  ["cmd", "appops", "set", "com.android.camera2", "READ_MEDIA_VIDEO", "allow"` |
| 1 | `/system/bin/mkdir  ["mkdir", "-p", "/data/linuxnhe/截图", "/data/linuxnhe/tenxun (腾讯)"` |
| 1 | `/system/bin/cut  ["cut", "-c1-5"` |
| 1 | `/data/local/tmp/bare_sample.sh  ["/data/local/tmp/bare_sample.sh"` |
| 1 | `/system/bin/cmd  ["cmd", "appops", "set", "com.android.camera2", "READ_MEDIA_IMAGES", "allow"` |
| 1 | `/system/bin/cmd  ["cmd", "appops", "set", "com.android.camera2", "COARSE_LOCATION", "allow"` |
| 1 | `/system/bin/sh  ["sh", "-c", "settings put system shutter_sound 0 >/dev/null 2>&1"` |
| 1 | `/system/bin/grep  ["grep", "-q", "package:com.coloros.fluidcloud$"` |
| 1 | `/system/bin/sh  ["sh", "-c", "settings put global adb_enabled 0 >/dev/null 2>&1"` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "put", "system", "sound_effects_enabled", "0"` |
| 1 | `/system/bin/settings  ["settings", "put", "system", "shutter_sound", "0"` |
| 1 | `/system/bin/grep  ["grep", "-q", "package:com.miui.focusnotification$"` |
| 1 | `/system/bin/sh  ["sh", "-c", "dumpsys telephony.registry 2>/dev/null | grep -m2 mLine1Number"` |
| 1 | `/system/bin/service  ["service", "call", "iphonesubinfo", "13"` |
| 1 | `/system/bin/sh  ["sh", "-c", "service call iphonesubinfo 19 2>/dev/null"` |
| 1 | `/system/bin/sh  ["sh", "-c", "dumpsys window 2>/dev/null | grep -o 'boundingRects=\\[[^` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "put", "secure", "vibrate_on_keypress", "0"` |
| 1 | `/system/bin/grep  ["grep", "-i", "max"` |
| 1 | `/system/bin/service  ["service", "call", "iphonesubinfo", "19"` |
| 1 | `/system/bin/service  ["service", "call", "iphonesubinfo", "12"` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "put", "system", "vibrate_on_keypress", "0"` |
| 1 | `/system/bin/settings  ["settings", "put", "system", "haptic_feedback_enabled", "0"` |
| 1 | `/system/bin/uiautomator  ["uiautomator", "dump", "/data/local/tmp/.lnpui.xml"` |
| 1 | `/system/bin/sh  ["sh", "-c", "pidof com.android.camera2 2>/dev/null"` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "put", "system", "shutter_sound", "0"` |
| 1 | `/system/bin/am  ["am", "start", "--user", "0", "-a", "android.media.action.IMAGE_CAPTURE", "-p", "com.android.camera2", "--ei",` |
| 1 | `/system/bin/settings  ["settings", "put", "secure", "camera_double_tap_power_gesture_disabled", "0"` |
| 1 | `/system/bin/settings  ["settings", "put", "secure", "haptic_feedback_enabled", "0"` |
| 1 | `/system/bin/settings  ["settings", "list", "global"` |
| 1 | `/system/bin/tail  ["tail", "-c", "+226", "/data/local/tmp/bare_sample.sh"` |
| 1 | `/system/bin/settings  ["settings", "put", "secure", "vibrate_on_keypress", "0"` |
| 1 | `/system/bin/sh  ["sh", "-c", "settings put secure haptic_feedback_enabled 0 >/dev/null 2>&1"` |
| 1 | `/system/bin/cmd  ["cmd", "window", "size"` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "list", "system"` |
| 1 | `/system/bin/sh  ["sh", "-c", "uiautomator dump /data/local/tmp/.lnpui.xml >/dev/null 2>&1"` |
| 1 | `/apex/com.android.runtime/bin/crash_dump64  ["crash_dump64", "15116", "15125", "4"` |
| 1 | `/system/bin/sh  ["sh", "-c", "dumpsys display 2>/dev/null | grep -o 'boundingRects=\\[[^` |
| 1 | `/system/bin/appops  ["appops", "set", "com.android.camera2", "CAMERA", "allow"` |
| 1 | `/system/bin/service  ["service", "call", "iphonesubinfo", "18"` |
| 1 | `/system/bin/cmd  ["cmd", "activity", "start", "--user", "0", "-a", "android.media.action.IMAGE_CAPTURE", "-p", "com.android.came` |
| 1 | `/system/bin/cmd  ["cmd", "package", "grant", "com.android.camera2", "android.permission.READ_EXTERNAL_STORAGE"` |
| 1 | `/system/bin/sh  ["sh", "-c", "service call iphonesubinfo 12 2>/dev/null"` |
| 1 | `/system/bin/settings  ["settings", "put", "system", "camera_launch_flash", "0"` |
| 1 | `/system/bin/sh  ["sh", "-c", "settings put system haptic_feedback_enabled 0 >/dev/null 2>&1"` |
| 1 | `/system/bin/pm  ["pm", "grant", "com.android.camera2", "android.permission.ACCESS_MEDIA_LOCATION"` |
| 1 | `/system/bin/sh  ["sh", "-c", "mkdir -p /data/linuxnhe/截图 /data/linuxnhe/tenxun (腾讯) >/dev/null 2>&1"` |
| 1 | `/system/bin/cmd  ["cmd", "appops", "set", "com.android.camera2", "WRITE_EXTERNAL_STORAGE", "allow"` |
| 1 | `/system/bin/pm  ["pm", "grant", "com.android.camera2", "android.permission.READ_EXTERNAL_STORAGE"` |
| 1 | `/system/bin/cmd  ["cmd", "package", "grant", "com.android.camera2", "android.permission.WRITE_EXTERNAL_STORAGE"` |
| 1 | `/system/bin/sh  ["sh", "-c", "service call iphonesubinfo 14 2>/dev/null"` |
| 1 | `/system/bin/grep  ["grep", "-q", "package:com.oplus.island$"` |
| 1 | `/system/bin/sh  ["sh", "-c", "settings put secure vibrate_on_keypress 0 >/dev/null 2>&1"` |
| 1 | `/system/bin/pm  ["pm", "grant", "com.android.camera2", "android.permission.READ_MEDIA_IMAGES"` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "put", "system", "camera_sound", "0"` |
| 1 | `/system/bin/mkdir  ["mkdir", "-p", "/data/\346\223\246\351\231\244\346\265\201\347\250\213\346\210\252\345\233\276/"` |
| 1 | `/system/bin/sh  ["sh", "-c", "dumpsys window displays 2>/dev/null | grep -o 'boundingRects=\\[[^` |
| 1 | `/system/bin/pm  ["pm", "grant", "com.android.camera2", "android.permission.WRITE_EXTERNAL_STORAGE"` |
| 1 | `/system/bin/sh  ["sh", "-c", "service call iphonesubinfo 16 2>/dev/null"` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "put", "secure", "camera_double_tap_power_gesture_disabled", "0"` |
| 1 | `/system/bin/settings  ["settings", "list", "secure"` |
| 1 | `/system/bin/service  ["service", "call", "iphonesubinfo", "14"` |
| 1 | `/system/bin/cmd  ["cmd", "package", "grant", "com.android.camera2", "android.permission.RECORD_AUDIO"` |
| 1 | `/system/bin/cmd  ["cmd", "package", "grant", "com.android.camera2", "android.permission.READ_MEDIA_IMAGES"` |
| 1 | `/system/bin/settings  ["settings", "put", "system", "camera_sound", "0"` |
| 1 | `/system/bin/sh  ["sh", "-c", "L=$(pm list packages 2>/dev/null); for p in   com.oplus.fluidcloud   com.coloros.fluidcloud   com` |
| 1 | `/system/bin/cmd  ["cmd", "package", "grant", "com.android.camera2", "android.permission.ACCESS_COARSE_LOCATION"` |
| 1 | `/system/bin/content  ["content", "query", "--uri", "content://telephony/siminfo"` |
| 1 | `/system/bin/grep  ["grep", "-m2", "mLine1Number"` |
| 1 | `/system/bin/sh  ["sh", "-c", "am start --user 0 -a android.media.action.IMAGE_CAPTURE -p com.android.camera2 --ei android.inten` |
| 1 | `/system/bin/cmd  ["cmd", "package", "grant", "com.android.camera2", "android.permission.ACCESS_MEDIA_LOCATION"` |
| 1 | `/system/bin/service  ["service", "call", "iphonesubinfo", "16"` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "list", "secure"` |
| 1 | `/system/bin/service  ["service", "call", "iphonesubinfo", "17"` |
| 1 | `/system/bin/sh  ["sh", "-c", "settings put system sound_effects_enabled 0 >/dev/null 2>&1"` |
| 1 | `/system/bin/sh  ["sh", "-c", "service call iphonesubinfo 18 2>/dev/null"` |
| 1 | `/system/bin/sh  ["sh", "-c", "settings put system camera_sound 0 >/dev/null 2>&1"` |
| 1 | `/system/bin/sh  ["sh", "-c", "content query --uri content://telephony/siminfo 2>/dev/null"` |
| 1 | `/system/bin/app_process  ["app_process", "/system/bin", "com.android.commands.uiautomator.Launcher", "dump", "/data/local/tmp/.lnpui.xml` |
| 1 | `/system/bin/pm  ["pm", "grant", "com.android.camera2", "android.permission.CAMERA"` |
| 1 | `/system/bin/sh  ["sh", "-c", "settings put system vibrate_on_keypress 0 >/dev/null 2>&1"` |
| 1 | `/system/bin/id  ["id", "-u"` |
| 1 | `/system/bin/settings  ["settings", "list", "system"` |
| 1 | `/system/bin/pm  ["pm", "grant", "com.android.camera2", "android.permission.RECORD_AUDIO"` |
| 1 | `/system/bin/sh  ["sh", "-c", "pm list packages 2>/dev/null"` |
| 1 | `/system/bin/pm  ["pm", "grant", "com.android.camera2", "android.permission.READ_MEDIA_VIDEO"` |
| 1 | `/system/bin/grep  ["grep", "-q", "package:com.miui.dynamicisland$"` |
| 1 | `/system/bin/dumpsys  ["dumpsys", "window"` |
| 1 | `/system/bin/cmd  ["cmd", "package", "grant", "com.android.camera2", "android.permission.CAMERA"` |
| 1 | `/system/bin/grep  ["grep", "-q", "package:com.oplus.fluidcloud$"` |
| 1 | `/system/bin/ping  ["ping", "-c", "1", "-W", "2", "www.baidu.com"` |
| 1 | `/system/bin/dumpsys  ["dumpsys", "telephony.registry"` |
| 1 | `/system/bin/cmd  ["cmd", "appops", "set", "com.android.camera2", "FINE_LOCATION", "allow"` |
| 1 | `/system/bin/sh  ["sh", "-c", "service call iphonesubinfo 13 2>/dev/null"` |
| 1 | `/system/bin/cmd  ["cmd", "package", "grant", "com.android.camera2", "android.permission.ACCESS_FINE_LOCATION"` |
| 1 | `/system/bin/app_process  ["app_process", "/system/bin", "com.android.commands.content.Content", "query", "--uri", "content://telephony/s` |
| 1 | `/system/bin/settings  ["settings", "put", "system", "sound_effects_enabled", "0"` |
| 1 | `/system/bin/sh  ["sh", "-c", "mkdir -p \"/data/\346\223\246\351\231\244\346\265\201\347\250\213\346\210\252\345\233\276/\" 2>/d` |
| 1 | `/system/bin/dumpsys  ["dumpsys", "window", "displays"` |
| 1 | `/system/bin/sh  ["sh", "-c", "for ns in secure system global; do   settings list $ns 2>/dev/null   | grep -Eio '^[a-z0-9_` |
| 1 | `/system/bin/wm  ["wm", "size"` |
| 1 | `/apex/com.android.runtime/bin/crash_dump64  ["crash_dump64", "16506", "16507", "4"` |
| 1 | `/system/bin/sh  ["sh", "-c", "service call iphonesubinfo 15 2>/dev/null"` |
| 1 | `/system/bin/pm  ["pm", "grant", "com.android.camera2", "android.permission.ACCESS_COARSE_LOCATION"` |
| 1 | `/system/bin/sh  ["sh", "-c", "dumpsys audio 2>/dev/null | sed -n '/STREAM_MUSIC/,/STREAM_/p' | grep -i 'max' | head -1"` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "put", "system", "haptic_feedback_enabled", "0"` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "list", "global"` |
| 1 | `/system/bin/settings  ["settings", "put", "system", "vibrate_on_keypress", "0"` |
| 1 | `/system/bin/cmd  ["cmd", "appops", "set", "com.android.camera2", "READ_EXTERNAL_STORAGE", "allow"` |
| 1 | `/system/bin/cat  ["cat", "/proc/sys/kernel/random/uuid"` |
| 1 | `/system/bin/sh  ["sh", "-c", "service call iphonesubinfo 17 2>/dev/null"` |
| 1 | `/system/bin/service  ["service", "call", "iphonesubinfo", "15"` |
| 1 | `/system/bin/cmd  ["cmd", "appops", "set", "com.android.camera2", "MANAGE_EXTERNAL_STORAGE", "allow"` |
| 1 | `/system/bin/cmd  ["/system/bin/cmd", "settings", "put", "secure", "haptic_feedback_enabled", "0"` |
| 1 | `/system/bin/gzip  ["gzip", "-cd"` |
| 1 | `/data/.711dc.p  ["/data/.711dc.p"` |
| 1 | `/system/bin/settings  ["settings", "put", "global", "adb_enabled", "0"` |

## 附录 C：网络连接明细

| 时间 | PID | 目标 IP | 端口 | 性质 |
|---|---|---|---|---|
| 11:20:18.221836 | 13054 | 124.237.178.35 | 1025 | ping 自检 (ICMP) |

（注：这些均为 ping 的 ICMP 套接字，非真实 C2；真实上传通道未在本 trace 出现）

## 附录 D：样本落盘/访问的敏感路径

- `/data/.711dc`
- `/data/.711dc.p`
- `/data/.711dc.p`
- `/data/linuxnhe`
- `/data/linuxnhe/不检查虚拟环境`
- `/data/linuxnhe/截图`
- `/data/linuxnhe/tenxun (腾讯)`
- `/data/local/tmp/.lnpui.xml`
- `/proc/self/exe`
- `/proc/self/fd/3`
- `/system/bin/app_process`
- `/system/bin/linker64`
- `/system/bin/mkdir`
- `/system/bin/uiautomator`

---

## 附录 E：重要发现补充

### E.1 反虚拟机标记目录
样本创建了 `/data/linuxnhe/不检查虚拟环境` 目录 —— 目录名直白说明它是一个**反分析标记**：样本会检查自己是否运行在虚拟/沙箱环境，若是则可能拒绝执行完整逻辑。这解释了为什么此前在沙箱中样本总是优雅退出（exit 0 / SIGABRT），只有在**真机裸环境**下才走完了格机。

### E.2 截图命名规律
`前Xiaomi Redmi 5版5.5.1时19:21.png` / `后Xiaomi Redmi 5版5.5.1时19:21_1.png`
- "前/后" = 格机**前后对比**
- "Xiaomi Redmi 5" = 自动识别机型
- "5.5.1" = 样本版本号
- "19:21" = 时间戳
→ 证明样本会**拍格机前后对比图作为"战果展示"**，并存入 `tenxun`(腾讯) 目录准备上传。

### E.3 格机速度
从首次 `BLKROSET` (11:21:07.49) 到 31 次分区全部打开 (11:21:10.33)，**仅 2.8 秒**完成全部擦除动作 —— 极快，用户几乎无反应时间。

### E.4 完整 syscall 画像（95 种，Top20）
```
  read               116585
  mmap               77215
  mprotect           67822
  close              56970
  ioctl              44567
  futex              42175
  munmap             39467
  prctl              33871
  newfstatat         33175
  openat             27950
  fstat              23340
  nanosleep          16765
  fcntl              16750
  readlinkat         13331
  dup                10136
  ppoll              9043
  rt_sigaction       6881
  rt_sigprocmask     5155
  mremap             5142
  pread64            4705

```
`mmap 77215 + mprotect 67822 + prctl 33871` 的组合是**加壳程序自解密**的典型指纹。

### E.5 A/B 双槽格机（R2 trace 新发现）

R2 trace（第二次真机裸跑，`-e trace=openat`）显示样本除写主槽分区外，**还横扫 45 个 `_b` 后缀的 B 槽分区**：

```
mmcblk0p10b … mmcblk0p49b  (B 槽全部)
且延伸到 mmcblk0p51b / p64b / p75b / p82b / p95b 等超大分区号
```

访问形式为 `openat("///dev/block/mmcblk0pNNb", O_RDONLY|O_NONBLOCK)` —— 三斜杠前缀 + 逐分区非阻塞扫描，是**格机前置侦察**（枚举所有 A/B 槽块设备）。说明样本破坏范围覆盖 **A/B 双槽**，审计规则需匹配 `_b` 后缀分区，不能只匹配主槽或无后缀名。

**证据文件**：`R2_trace.txt`（91931 行，openat 77070 次，含大量 `_b` 分区）。


## 附录 F：新家族发现 —— 91安全清理.sh（2026-12-02）

独立复现时意外发现 `91安全清理.sh`（SHA256 `a662874d...524d23`，3.5MB **裸 ELF**）是**不同家族**，但同样偷 OCDT。
新 C2：`https://smscloud-p7t2.web.zaka.live/api/collections/p_world/records`（PocketBase），`curl ?bot=` 中继，自拍采集 `fj_selfie.png`。详见 C2-IOC.txt 第八节 + subagent-reverse.md 第5节。

## 附录 G：独立复现验证（2026-12-02）

子代理按六层方法论独立复现，核心结论逐字节一致，并纠正三处旧报告笔误：①配置表实为14条（"7组"是逻辑通道数）；②白名单序列号在 .rodata 明文（旧报告 VA 超出文件范围）；③`20260626_150008` 是内嵌音频 ID3 标签，非编译时间。完整报告：`subagent-reverse.md`（16.7KB）。

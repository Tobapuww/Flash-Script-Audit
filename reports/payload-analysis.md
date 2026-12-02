# payload.elf 深度分析报告

- 文件: payload.elf (8785112 字节 / 8.38MB, ELF64 aarch64 DYN)
- 角色: 样本 shell 存根 gzip 解压出的 stage-1 装载器
- 结论: **已成功静态解密出 stage-2，确认无上传代码**

## 🔓 成功静态解密 stage-2（最终）

**通过已知明文攻击 + 明文密钥表，成功解密出 stage-2：**

- 加密 stage-2 起点：payload.elf 偏移 **0x84f7f0**（8714224），长度 70888 字节
- 32 字节 XOR 密钥：在 payload.elf 偏移 **0x35cbf0** 明文存储
  `029f7a8cfcf5f6475891d45b6a323162b4c05d7896b4323fc697406e91f7e311`
- 解密算法：`out[i] = in[i] ^ (i & 0xff) ^ K[i & 0x1f]`
- 解密产物：`stage2_DECRYPTED.elf`（70888 字节，合法 **ELF64 ARM64 DYN**，entry=0x5000，phnum=14，shnum=29）

### stage-2 内容分析
- **C++ 符号**：`android::ScreenshotClient::captureDisplay`、`android::GraphicBuffer::lock`、`androidBitmap_compress`、`android::SurfaceComposerClient`
- **行为对应**：调用系统 `screencap` 截图（字符串 `"e.g., FILENAME_0.png,"`、`"for media scanner stdout redirection"`），`fork`+`execvp` 执行 shell 命令
- **网络能力**：**零** socket/http/域名/IP/Telegram 字符串 → stage-2 **不负责上传**

### 最终判定（静态+动态双重确认）
- shell 存根（明文 226B）：只有 su 提权 + gzip 解压，无地址
- payload.elf stage-1：解密装载器（全加密），无明文地址
- stage-2（已解密）：截图 + UI 炫技，**无网络代码、无服务器地址**
- 动态 trace（2 次）：唯一外连 ICMP ping，**零 sendto**

### ⚠️ 结论修正（2026-12-02）

本文件此前"不存在上传服务器"的结论是**错误**的，原因见审计报告第七章：样本有反调试（TracerPid 检测），我们的 strace 追踪触发了它，导致 C2 配置被解密成乱码。

独立 Ghidra 静态逆向（样本未执行）证明：**存在 7 组真实 C2**（5 组企业微信 webhook + 2 组钉钉机器人），静态链接 libcurl + OpenSSL，实现 upload_media→media_id→send 两段式上传。详见 `C2-IOC.txt`。

**修正后结论**：这是**勒索型恶意软件**——取走 OCDT 分区索要赎金，采集支付宝/微信/QQ/SIM 个人信息，经企业微信/钉钉机器人外传。我们静态解密的 70KB 那段只是截图/UI 模块，完整 8.7MB 主载荷的上传逻辑由独立静态逆向还原。

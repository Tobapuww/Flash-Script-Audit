# Android 恶意样本逆向方法论（本次实战总结）

基于对「闪存清理 v5.5.1」的完整逆向，总结出六层递进框架。工具链：Python + WSL Ubuntu + Ghidra（可选）。

## 第 0 层：确认样本身份（必做第一步）
- 算 SHA256/MD5，与已知版本比对，判断是否新样本
- 看文件头：`xxd -l 256`，识别 shell 存根结构
- 本次：shell 存根 `# !/system/bin/sh ... skip=226 tail -c +$skip | gzip -cd`，跳过 226 字节后是 gzip ELF

## 第 1 层：静态剥壳（不需要执行样本）
- 按 skip 偏移切出 gzip 段，zlib/gzip 解压 → stage-1 ELF
- 检查 ELF: `readelf -h`（e_type/machine），`strings -n 6`
- 计算熵：分块 1MB 算 Shannon 熵，>7.5 表示加密/压缩段
- 本次：payload.elf 8.38MB，全熵 7.87~7.99，明文只有 clang 版本串

## 第 2 层：解密嵌套载荷（关键突破）
三种方法，按优先级：
1. **明文密钥表搜索**：密钥常硬编码在 .data/.rodata。本次在 0x35cbf0 找到连续 32 字节密钥
2. **已知明文攻击**：ELF64 头前 16 字节固定（7f 45 4c 46 02 01 01 00 + 8 个 0），用 `K[i&0x1f] = cipher[i] ^ plain[i] ^ (i&0xff)` 反推密钥。用 e_phoff@32=0x40 验证
3. **反汇编解密循环**：Ghidra/objdump 看 `eor`/`ldrb` 指令，确认算法 `out[i]=in[i]^i^K[i&0x1f]`

本次成功：加密段 0x84f7f0 (70888B) + 密钥 0x35cbf0 → 解出 stage2 ELF (ELF64 ARM64, entry=0x5000)

## 第 3 层：字符串与情报挖掘
- `strings -n 5` + 正则：URL/IP/域名/t.me/telegram/中文 UTF-8
- **中文 UTF-8**：`strings` 需按 UTF-8 解码，本次解出 368 条中文 UI 文案（含勒索语句）
- 配置表：`readelf -S` 找 .data.rel.ro，看指针表 → 解引用拿字符串
- 本次：C2 藏在 7 组 32 字节结构中，长度 = `u16@+8 ^ u16@+0x17`（异或混淆），密钥派生用 ChaCha20 "expand 32-byte k" + TEA 0x9e3779b9 + murmur3 0x85ebca6b

## 第 4 层：Ghidra 反编译（有 NAS/服务器时用）
- headless: `analyzeHeadless project -import file -scriptPath ... -postScript Decompile.java`
- 重点函数：popen 封装、HTTP 请求构造、分区 dump、配置解密
- 本次确认：`FUN_005886b8` = OCDT dump（stat→readlink→open→setenforce 0→BLKGETSIZE64→4K 循环→dd 兜底）

## 第 5 层：动态验证（可选，仅在隔离靶机）
- **注意反调试**：样本读 `/proc/self/status` 的 TracerPid，非 0 时把解密结果搅成乱码！strace 会触发它 → 动态看不到真实 C2
- 真机跑要防：adb 被关（假 settings 桩 + unshare -m）、证据流式拉回 PC（adb shell + tail -f，不要写本地 sfcard 等格机）
- 沙箱防护：fake blockdev (loop makedev(7,N)) 验证格机写入落假文件

## 第 6 层：交叉验证与报告
- 静态 vs 动态结论冲突时，**静态逆向（未执行样本）更可信**——动态会被反调试欺骗
- 报告要区分：确证（有字节级证据）/ 疑似 / 未确定
- IOC 清单：C2 key/token、域名 WHOIS、白名单序列号、样本 SHA256

## 本次踩过的坑（务必避免）
1. ❌ 只靠 strace 就下"无上传"结论 → 被反调试骗了，静态逆向才发现 7 组 C2
2. ❌ 证据写设备本地 /sdcard → 设备被格，证据全丢；应流式拉回 PC
3. ❌ `adb exec-out` 传复杂引号命令 → 用 `adb shell` + 脚本文件，避免引号嵌套
4. ❌ 猜测 ELF 解密索引用 `i&0xff` vs `i` 全 32 位 → 用已知明文验证
5. ❌ XOR 密钥推导时 e_ident[8:16] 漏填 → 导致 Phdr 乱码，补上后正确

## 附录：SH / EXE / PY 文件分析工具（2026-12-06 配置）

环境：Python 3.13.14；`~/.workbuddy/bin` 与 Python `Scripts` 目录已加入 PATH（见 `~/.bashrc`）。7890 代理在端口监听时自动设置；`proxy_on` / `proxy_off` / `gitp` 为辅助命令。全部工具仅做静态分析，**不要执行可疑样本**。

### A. `.sh` shell 脚本

```bash
bash -n sample.sh                 # 语法检查（Shell 内置）
shellcheck -f gcc sample.sh       # ShellCheck 静态告警（SC2162/SC2261 等）
python tools/identify.py sample.sh
python tools/audit.py sample.sh
python tools/unpack.py sample.sh out_dir
python tools/extract_ioc.py sample.sh
```

重点特征：`skip=N`、`exec su -c`、`gzip -cd`、`base64 -d`、`mktemp`、`trap ... EXIT`、`/data/local/tmp/`、分隔标记（如 `Made by Resign or Qiuyu Encrypt🇨🇳`）。

### B. `.exe` / PE 可执行文件

```python
import pefile, lief
pe = pefile.PE("sample.exe")
print(hex(pe.FILE_HEADER.Machine), [s.Name for s in pe.sections])
print([e.dll for e in pe.DIRECTORY_ENTRY_IMPORT])
bin = lief.parse("sample.exe")
print(bin.format, bin.header.machine, len(bin.sections), len(bin.imports))
```

- `dnfile` 解析 .NET PE；`yara-python` 跑规则；已装的 `capstone` 可做 x86/ARM 反汇编。
- 字符串提取：Python 正则同时抓 ASCII 与 UTF-16LE（`[\x20-\x7e]{4,}` 与 `(?:[\x20-\x7e]\x00){4,}`）。
- 环境验证：解析 `gh.exe` → machine `0x8664`、9 sections、导入表 1 项。

### C. `.py` 源码 / 字节码

```bash
ruff check sample.py                    # lint（0.17.6）
bandit -q sample.py                     # 安全审计（1.9.4）
python -m py_compile sample.py          # 生成 pyc
pydisasm sample.pyc                     # xdis 6.3.0，已验证支持 CPython 3.13
pyinstxtractor-ng packed.exe            # PyInstaller 解包
```

- 源码结构可用标准库 `ast` 提取（函数/类/导入/常量），字节码可用 `dis` 模块。
- 未安装 `uncompyle6` / `decompyle3`：二者不支持 Python 3.13 字节码，避免误用得出错误结论；如需反编译旧版 pyc，应另建对应版本环境。

### 验证记录（2026-12-06）

- `shellcheck` 实跑 `龙茶adb安全格机.sh`，命中 SC2162 / SC2086 / SC2261 等告警。
- `pefile` + `lief` 解析 `gh.exe` 成功；`yara` 规则匹配测试通过。
- `ruff` / `bandit` 实跑 `tools/audit.py` 正常输出；`pydisasm` 成功反汇编 3.13 生成的 pyc。

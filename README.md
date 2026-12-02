# Flash-Script-Audit

> **让格机脚本无处遁形**

针对 Android 恶意软件「闪存清理 v5.5.1」及其同族变种的完整静态逆向 + 隔离靶机动态验证。**所有分析均未执行恶意样本本身**（除在隔离靶机上的受控行为观察）。

> ⚠️ 本项目包含真实恶意代码样本与攻击者 C2 IOC。仅用于安全研究、威胁情报与防御。请勿在真实手机上运行任何样本。

## 核心结论

| 项 | 结论 |
|---|---|
| 性质 | 勒索型恶意软件：取走 OCDT 分区 → `您的ocdt已经被我们获取 若恢复请购买ocdt` |
| 破坏 | 覆写 30+ 分区（含 A/B 双槽、整盘 mmcblk0）|
| 窃密 | 支付宝实名/身份证/绑定手机、微信、QQ、SIM、GPS、联系人、自拍、录音 |
| 外传 | **企业微信 ×5 + 钉钉 ×2 webhook**（借用正规办公 IM 规避封禁）|
| 反调试 | 读 `/proc/self/status` 的 `TracerPid`，非 0 时将 C2 解密为乱码 |
| 作者水印 | TG `t.me/KLEE_TUSI`、`BuildFrom_TG:@ENYouge`、`[AnGCC] by 云中龙++` |

## 关键教训

**动态 strace 会触发反调试，导致 C2 解密成乱码**——我们一度据此误判"无上传"。独立静态逆向（样本从未执行）才发现 7 组真实 C2。**静态逆向是 C2 的权威来源。**

## C2 IOC（完整公开，未脱敏）

见 [ioc/C2-IOC.txt](ioc/C2-IOC.txt) —— 含 7 组原始 webhook key/token + SEC 加签 + 关键词 `2026` + 新变种 key + 91安全清理 PocketBase 后台 + 91新变种 + 清理缓存新 key + QQ 群。

公开这些 IOC 是为了让社区能够封禁攻击者基础设施。

## 目录结构

```
reports/                 分析报告
  AUDIT_REPORT.md        主报告（520 行）
  payload-analysis.md    payload 静态解密
  upload-protocol-report.md  上传协议分析
  subagent-reverse.md    独立复现验证
  批量样本triage.md      9 样本批量审计
  上传端点用法.md        两家族上传端点完整用法
ioc/
  C2-IOC.txt             权威 IOC（不脱敏）
tools/                   审计工具（见下）
evidence/
  binaries/              payload.elf / stage2_DECRYPTED.elf
  traces/                R2_trace.txt
  reverse-engineering/   Ghidra 反编译证据 / 中文文案 / 白名单
```

## 审计工具

`tools/` 提供一套**只做静态字节分析、绝不执行样本**的工具链。核心是 `audit.py` —— 把逆向证据转成**可执行性判决**：

```bash
python tools/audit.py <sample>            # RED / YELLOW / GREEN 判决
python tools/identify.py <sample>         # 身份识别
python tools/unpack.py <sample> <out>     # 递归解包
python tools/decrypt.py <stub> <out>      # 滚动XOR解密
python tools/extract_ioc.py <elf>         # IOC提取
python tools/apk_analyze.py <apk>         # APK分析
python tools/ioc_export.py --format json # 把 C2-IOC.txt 导出为机器可读 IOC
```

### IOC 机器可读导出

`ioc_export.py` 把权威 IOC 清单（`ioc/C2-IOC.txt`）解析成纯文本指标，自动去重、跳过已澄清的"假 C2"（ping 靶子），可直接交给网关/EDR 使用：

```bash
python tools/ioc_export.py --format json     # JSON（默认）
python tools/ioc_export.py --format csv      # CSV
python tools/ioc_export.py --format yara     # YARA 规则
python tools/ioc_export.py --format domains  # 去重域名列表
python tools/ioc_export.py --format yara --output c2.yar
```

支持的类型：`wecom_webhook` / `dingtalk_webhook` / `pocketbase_endpoint` / `qq_group` / `telegram` / `ransom_domain` / `url` / `domain` / `webhook_key` / `webhook_token` / `qq_group_id`。只做文本解析，不联网、不执行样本。回归测试：`python -m unittest discover -s tools/tests -v`。

完整方法论见 [tools/methodology.md](tools/methodology.md)。

## Agent Skill 用法

工具还封装成了 Agent Skill：**`android-malware-unpacker`**，供 AI 助手自动调用。

**安装**：把 Skill 目录复制到你的 agents skills 路径：
```bash
# Codex / Cursor
cp -r tools/android-malware-unpacker ~/.agents/skills/
# 或项目级
cp -r tools/android-malware-unpacker .cursor/skills/
```

**自动触发**：装好后，直接对 AI 助手说：
- "逆向分析这个 .sh 样本"
- "这个脚本能不能安全执行？"
- "分析 FlashClean / 91安全清理 / 格机 家族样本"

助手会自动加载 Skill，按标准流程走：**先 `audit.py` 给判决 → 递归解包 → 解密 → 再审计内层 → 提取 IOC**。

**Skill 内容**：
```
android-malware-unpacker/
├── SKILL.md          # 触发条件 + 审计工作流 + 已知家族
├── methodology.md    # 六层逆向框架
└── scripts/          # 上面 8 个工具
```

**核心原则**（写进 SKILL.md）：判决优先于 IOC——用户要的是"能不能执行"，先给 RED/YELLOW/GREEN，再给证据；静态逆向优先于动态 trace（反调试会污染动态结果）。

> 注：本仓库 `tools/` 里的脚本与 Skill 的 `scripts/` 是同一套，可独立命令行使用，也可通过 Skill 让 AI 自动编排。

## 沙箱防护

`tools/ss-sandbox.c` 是分析用沙箱：用 loop 设备（`makedev(7,N)`）伪造块设备，样本格机写入 100% 落假文件，真分区零改动。已用 `wipe_sim.c` 验证。

## 处置建议

- 7 组 webhook key/token → 腾讯 TSRC / 阿里 ASRC 举报封禁
- PocketBase 后台 `smscloud-p7t2.web.zaka.live` → Cloudflare abuse / 12321
- 域名 `4ia.cn` / `linuxnhe.top` → CNNIC / 12321

## License

MIT — 分析代码与报告可自由使用。样本二进制仅用于研究，请勿传播执行。

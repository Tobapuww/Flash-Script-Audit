# 批量样本 triage 报告（7 样本，2026-12-02）

> 用 android-malware-unpacker skill 工具静态分析，未执行任何样本。

## 样本清单

| 样本 | SHA256前12 | 类型 | 家族 |
|---|---|---|---|
| 解决手机能滑动屏幕问题.sh | d0a6ca63 | makeself→ELF | 闪存清理新变种 |
| 锁机 (1).sh | 189af192 | makeself→ELF | **同变种**（共享C2）|
| 解决手机可以开机bug.sh | 7264733b | makeself→19.9MB ELF | 闪存清理系（仅TG水印）|
| 解决临时root重启问题.sh | 4f49d872 | 双层gzip→嵌套shell | 待深挖 |
| 全网唯一不封号内核.sh | ece4d889 | 双层gzip→ELF | 待深挖 |
| 贫民窟纯C (1).sh | e518a1e5 | gzip→嵌套shell | 待深挖 |
| VICTORIOUS.apk.1 | e2cdff1c | **APK**（4 dex）| **银行木马**（不同家族）|

## 新 IOC

- **QQ 群**：`https://qm.qq.com/cgi-bin/qm/qr?group_code=1125102735`（锁机变种 @0x920d9）
- 企微 key `62a0c68a-3b39-49a9-a43f-184f93104d46`（锁机变种，3处）
- 钉钉 token `bfe57379...f1c945`（与滑动屏幕变种共享）
- TG `t.me/KLEE_TUSI`（多样本共享水印）
- 音量白名单串：`# 音量白名单：名单里的应用在前台时，不会强制把媒体音量顶到最大`（验证"吵"的行为）

## VICTORIOUS.apk.1 银行木马证据

- classes.dex: bank×93 / sms×122 / contact×445 / accessibility×159 / overlay×80 / root×110
- classes3.dex: accessibility×562 / overlay×147 / bank×28 / alipay×4 / telegram×8
- 手法：滥用无障碍服务 + 覆盖层攻击 + root，针对微信/支付宝/银行
- **与格机勒索家族无关，是独立恶意家族**

## 工具丰富（反哺 skill）

1. `unpack.py` 升级为**递归解包**（发现双层 gzip 嵌套）
2. `identify.py` 增加 APK/ZIP 识别
3. `extract_ioc.py` 增加 QQ 群提取
4. 新增 `apk_analyze.py`（dex/native-lib/marker 扫描）
5. SKILL.md 更新已知家族清单（6 个样本）

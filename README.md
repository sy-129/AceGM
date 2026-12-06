# AceGM

弹壳战机 1.6.0（`com.survivor.acecn`）注入式 GM 动态库。
目标包 SHA-256：`8ba43f4862f2a1c5c99005b97bca8f7d98aa9c471cf5363209fd483f5f3c503a`

## 下载

到 **Releases** 页拿 `AceGM.dylib`；或 Actions → build-dylib → Artifacts。

## 注入

- **ESign**：导入 IPA → 注入库 → 选 `AceGM.dylib` → 签名安装
- **Sideloadly**：`--inject AceGM.dylib`
- dylib 需落在 `Payload/ProductName.app/Frameworks/`，并在主二进制加 `LC_LOAD_DYLIB`，交给签名工具处理

## 面板

启动 2 秒后右上出现绿色 **GM** 球，点击展开，可拖动：

| 按钮 | 作用 |
|---|---|
| 应用伤害 | 输入数值（默认 8888000000），运行时重建 cave 机器码 |
| 免伤 开/关 | `EntityHero.SetHp` 改跳/还原，血量恒 999,999,999 |
| 全解锁 开/关 | 5 个 getter 打桩/还原（默认关） |
| 错误放行 开/关 | `0x7c8bdf4` 的 `cbz w1` ↔ `nop` |
| 重装补丁 | 场景切换/热更覆盖后一键重打 |

## 补丁表

| 名称 | 偏移 |
|---|---|
| CalculateDamage 调用点 | `0x64c59ac` |
| 伤害 cave | `0xa8d1c48` |
| EntityHero.SetHp | `0x67187b4` |
| 血量 cave | `0x8ac760` |
| IsPilotUnlocked | `0x75d2a94` |
| IsActivateSkin | `0x75dba30` |
| GetSkinStar | `0x75dbad0` |
| WeaponItemData.IsUnlock | `0x769c0d0` |
| BulletData.get_DisableExplosion | `0x6462768` |
| 错误码放行 | `0x7c8bdf4` |

## 边界

- 偏移仅对 1.6.0 该包有效，换版本必须重新核对
- 错误放行只覆盖驾驶员详情回调；出战/穿戴/升星各有回调，需逐个定位
- 只放行分支不补 dto，界面可能从「未知错误」变成列表不刷新
- 服务器权威数据（货币/抽卡/排行）绕不过去，重登回滚

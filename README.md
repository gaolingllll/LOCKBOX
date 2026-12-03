# LockBox (`SandBox02.lb` / `lb.apk`) 加密容器全链路逆向分析与离线无损解密报告

## 一、项目概述与归档文件清单

本目录归档了针对 **LockBox** Android 客户端（`com.movingshop.lockbox.lockbox` v2.7.6，`versionCode = 2394`）及其加密媒体容器 **`SandBox02.lb`**（v1，约 502.2 MB）的完整逆向工程成果、纯离线密码分析成品脚本与无损还原音视频成品。

在**无服务端在线许可证（`LBLICE01`）与会话密钥**的纯离线条件下，通过对 Native 核心密码库 `libblkj_core.so` 的深度反编译审计，成功定位出其在 `mode < 4`（涵盖容器版本 `v1`–`v3`）下的 **AES-256-CTR 计数器进位截断实现漏洞**（导致密钥流每 `4096` 字节严格周期回绕），进而结合 JSON 结构化字符集约束与 MP4/H.264 编解码帧格式先验，100% 精确恢复出元数据与媒体两套 4,096 字节密钥流，完成 525.7 MB 音视频成品的字节级无损还原与双轨全帧验真。

### 归档目录结构说明

```text
D:\Work\SandBox2\lb\
├── readme.md                                                            # 本文档：完整逆向分析过程与复现指南
├── decrypt_lb_standalone.py                                             # 单文件端到端离线密钥流恢复、流式解密与双轨校验成品脚本（零第三方依赖）
├── SandBox02.lb                                                         # 原始待解密加密媒体容器（v1）
├── lb.apk                                                               # 原始待逆向 Android 客户端安装包（SecShell 加固 + Flutter AOT + libblkj_core.so）
├── 2026专升本-通版-英语-预科-第09章 动词-第06节 情态动词.mp4               # 离线无损解密还原成品（1280x720 H.264 视频轨 + AAC 音频轨，32m58s）
├── cover-1785060564637-a39f4674-de7e-46c5-8d68-6b102e7420dd.jpg         # 容器提取明文封面原图
└── scripts\                                                             # 逆向推进过程中的 11 个分阶段原始分析、反编译与解密脚本归档
```

### 核心文件校验清单

| 类别 | 文件路径 | 大小 (Bytes) | SHA-256 |
|---|---|---:|---|
| 原始待解密容器 | `SandBox02.lb` | `526,635,198` | `FDA104C12246A185482B3EF73598FE689A1CFCD452FDBA6F29FCD4B47A4BFB56` |
| 原始逆向客户端 | `lb.apk` | `52,558,175` | `85E020B8F6BD1D8AFA6F2A8BA1829382B98F06004AE27D8D8619844E6EBB6D76` |
| 解密成品音视频 | `2026专升本-通版-英语-预科-第09章 动词-第06节 情态动词.mp4` | `525,728,468` | `DEB162CC02D9AB8D4ECC605B63801D8FD1D67D3F674EF8A69AEFE176217459DB` |
| 提取成品封面 | `cover-1785060564637-a39f4674-de7e-46c5-8d68-6b102e7420dd.jpg` | `259,483` | `553CBA510D300B5912A4CC947D0814915BCA967543AF2589069BA445D86B933E` |
| 恢复元数据密钥流 | *(运行期内存生成 `KS_manifest`)* | `4,096` | `F0F3F1F16275F7DB904AC2A76E0B665A1A83C0FEC40BD3D1BB36E2D45B96474B` |
| 恢复媒体密钥流 | *(运行期内存生成 `KS_file`)* | `4,096` | `C50BF3D2224F014093A34B04923DF9D8690BC6829594846496CCBD98CDEDA6C6` |

---

## 二、样本初探与 `.lb` 容器结构拆解

### 2.1 10 字节伪装头与无压缩 ZIP 封装

读取 `SandBox02.lb` 起始字节可见：

```text
00000000: 55 72 6f 7c 72 42 3b 2b 5f 26 50 4b 03 04 14 00  Uro|rB;+_&PK....
00000010: 00 08 00 00 30 91 fa 5c e9 48 3e a2 d4 fa 55 1f  ....0..\.H>...U.
```

与 `lb.apk` 内置演示样本 `assets/flutter_assets/assets/demo.lb`（起始 10 字节为 `21 73 68 75 39 7e 7d 5e 50 67`，即 `!shu9~}^Pg`，偏移 `0x0A` 起同样为 `50 4b 03 04`）对比可知：
- `.lb` 容器外层格式统一为 **`10 字节随机 ASCII 混淆前缀 + 标准无压缩（STORE, compression=0）ZIP 归档`**。
- 由于 ZIP Central Directory（`PK\x01\x02`）与 End of Central Directory（`PK\x05\x06`）位于文件尾部且记录了真实绝对偏移，Python 标准库 `zipfile.ZipFile` 可直接打开读取所有条目。

`SandBox02.lb` 内含 3 个条目：

| 序号 | 条目名 | 压缩方式 | 载荷起始偏移 | 字节大小 | 初始状态 |
|---:|---|---|---:|---:|---|
| 0 | `2026专升本-通版-英语-预科-第09章 动词-第06节 情态动词.mp4` | `STORE (0)` | `0x00000074` | `525,728,468` | 局部窗口加密 MP4 |
| 1 | `cover-1785060564637-a39f4674-de7e-46c5-8d68-6b102e7420dd.jpg` | `STORE (0)` | `0x1F55FBA2` | `259,483` | 完整明文 JFIF 图像 |
| 2 | `manifest.json` | `STORE (0)` | `0x1F59F168` | `646,689` | 外层明文 JSON，`files` 字段加密 |

### 2.2 `manifest.json` 与内嵌 MP4 的局部加密特征

提取 `manifest.json` 可见其顶层结构如下：
- `"version": 1`（对比 `demo.lb` 为 `"version": 2`）
- `"uuid": "ac81e56c-3d8a-462d-9b79-5b0cc9da1cfe-85b7eabc-e1b4-444d-9a26-c534ef0249d5"`
- `"name": "2026专升本-通版-英语-预科-第09章 动词-第06节 情态动词"`
- `"cover": "cover-1785060564637-a39f4674-de7e-46c5-8d68-6b102e7420dd.jpg"`
- `"iv": ""`
- `"files"`：长度为 `646,396` 字符的 Base64 字符串，解码后为 **`484,795` 字节高熵密文**。

进一步扫描内嵌 MP4（相对偏移 `0x0` 对应 `.lb` 绝对偏移 `0x74`）的 ISO BMFF 顶层原子（Box）结构，发现全部 4 个顶层 Box 头均保持明文且尺寸严丝合缝闭合至 `525,728,468` 字节：

1. `ftyp`（`@0x0`，`32 B`）：完全明文（`isomiso2avc1mp41`）。
2. `moov`（`@0x20`，`1,396,017 B`，载荷始于文件偏移 `40` / `0x28`）：**仅载荷前 `932`（`0x3A4`）字节为高熵密文**！从 `moov` 载荷偏移 `0x3A4`（文件偏移 `972`）起直至 `moov` 末尾（`Lavf62.4.100`），包括音视频双轨完整的采样表（`stsd`、`stts`、`stss`、`stsc`、`stsz`、`stco`）**全部处于未加密明文状态**。
3. `free`（`@0x154D51`，`8 B`）：完全明文。
4. `mdat`（`@0x154D59`，`524,332,411 B`）：帧头按特定区间加密，区间外数据保持明文。

这一观察直接排除了“整文件全量加密”假设，证明 LockBox 采用**保留容器骨架、仅按 `manifest.files` 记录的偏移窗口对固定长度前缀加密**的流媒体友好方案。

---

## 三、Android 客户端架构拆解与核心加密引擎定位

### 3.1 SecShell 脱壳 DEX 排查

`lb.apk` 受 **SecShell** 商业壳保护（含 `libSecShell.so` 与壳入口 `classes.dex`）。结合 FART v2（`stealth_got`，ARM64）运行时脱壳转储得到的完整业务 DEX（`dump_8557548_e0f1bbf4_a618771cdfd0ba3e.dex`，共 `11,107` 个类、`48,398` 个 `code_items`，0 抽取清零方法）分析发现：
- 应用业务包 `com.movingshop.lockbox.lockbox` 下仅有 7 个 Java/Kotlin 类：`MainActivity`、`AndroidMemoryIntegrity`、`NativeRuntimeProbe` 及混淆辅助类 `a`–`d`。
- 其中 `AndroidMemoryIntegrity` 读取 `assets/lb_memory_integrity.json`（内置经 RSA/EdDSA 签名的 `libapp.so`、`libblkj_core.so`、`libblkj_state.so` 各架构代码段 SHA-256 白名单）做内存防篡改校验；`NativeRuntimeProbe` 调用 `libblkj_state.so`（含 `HookEvidenceReport`）做 Frida/Xposed 反 Hook 探针。
- **结论**：Java 层完全不参与 `.lb` 容器解析与加解密；核心业务逻辑位于 Flutter AOT（`libapp.so`）并通过 Dart FFI 调用底层 Native C++ 动态库。

### 3.2 定位延迟加载密码库 `libblkj_core.so`

对比运行时启动阶段已加载 SO 列表与 APK `lib/arm64-v8a/` 目录中的 23 个原生库，定位到启动快照尚未触发加载但专门承载加解密逻辑的核心模块 **`libblkj_core.so`**（`1,099,576 B`，AArch64 ELF64）。

解析其动态符号表（`.dynsym`），除 3 个 `AndroidMemoryIntegrity` JNI 函数外，其余全部业务入口均为 **22 个以 `x` + 10 位十六进制命名的混淆 C 导出函数**（如 `x4b3d304c27`、`x70c960f1d0`、`x5dc1be0390` 等）。

---

## 四、Ghidra 反编译与 `libblkj_core.so` 22 个混淆接口全映射

通过编写 Ghidra 无头脚本 `DecompileBlkjCore.java` 对 `libblkj_core.so` 的 22 个导出函数及其递归子调用图（共 **87 个核心函数**）执行批量反编译，并结合 `.rodata` 域分离常量（如 `"LockBox/box-license/v1"`、`"LockBox/video/fixed-block/{key,iv}/v1"`）与 `.rela.dyn` 中残留的 C++ `std::__ndk1::__function::__func` RTTI 类型名（暴露出内部命名空间 `box_license::*` 与 `segmented::*`），完整还原出全部 22 个混淆导出的功能语义：

| 分类 | 混淆导出符号 | 相对偏移 | 还原内部语义 | 核心功能说明 |
|---|---|---:|---|---|
| 会话与基础密码 | `x4b3d304c27` | `0x06f210` | `segmented::CreateSession` | 校验 `mode ∈ [1, 5]`；`kind=1` 计算 `SHA256(A \|\| A \|\| B)`，`kind=2` 计算 `SHA256(A \|\| B \|\| A)`，封装进 `box_license::ProtectedKey` |
| 会话与基础密码 | `x18399981c6` | `0x06ff70` | `segmented::DestroySession` | 释放加解密会话句柄 |
| 会话与基础密码 | `x70c960f1d0` | `0x07003c` | `segmented::LegacyOrManifest` | 传统版本（`v1`–`v4`）媒体窗口及 `manifest.files` 的 AES-256-CTR 加解密主入口（底层调用 `FUN_0018c318`） |
| 会话与基础密码 | `x97fa5c0997` | `0x070394` | `StaticAes256EcbPkcs7` | 使用 `.rodata` 静态密钥 `DAT_00149f80`/`DAT_00149fa0` 执行 AES-256-ECB + PKCS#7 加解密 |
| 会话与基础密码 | `x9ac5329c0f` | `0x070cf4` | `StaticHmacSha256` | 使用内置静态密钥 `DAT_00149fa0` 计算 HMAC-SHA256 |
| 会话与基础密码 | `x7ef5b35a50` | `0x070f18` | `HashDirectoryTreeSha256` | 递归遍历目录树并按排序路径计算整体 SHA-256 摘要 |
| `LBLICE01` 许可证 | `xe04ef4bd08` | `0x08707c` | `box_license::CreateState` | 创建 `box_license::State`，读取随机源生成客户端临时 X25519 密钥对 |
| `LBLICE01` 许可证 | `x08f13dba9e` | `0x0874d4` | `box_license::MakeChallenge` | 生成 32B 随机挑战并返回 64B 客户端握手公钥包 |
| `LBLICE01` 许可证 | `x5dc1be0390` | `0x087874` | `box_license::Apply` | 校验 `LBLICE01` 魔数与 Ed25519 签名，执行 X25519 ECDH + HKDF-SHA512（`"LockBox/box-license/v1"`）+ XChaCha20-Poly1305 解封许可证，派生 `kind=1/2` 双密钥 |
| `LBLICE01` 许可证 | `x15b95f733f` | `0x088268` | `box_license::QueryStatus` | 检查许可证有效期与单调时钟状态 |
| `LBLICE01` 许可证 | `x2fdd02bf59` | `0x0883e8` | `box_license::Revoke` | 立即吊销内存中的 `ProtectedKey` 密钥对象 |
| `LBLICE01` 许可证 | `x5fdf5a02f1` | `0x08843c` | `box_license::DestroyState` | 销毁 `box_license::State` 实例 |
| `LBLICE01` 许可证 | `x45d7352f85` | `0x0884a8` | `box_license::IssueSession` | 从有效许可证状态派生受保护的播放解密 `Session` |
| `v5` 分段加密 | `x7195e4c032` | `0x08868c` | `segmented::Create` | 校验有序区间表并按固定块大小构建 `segmented::File` |
| `v5` 分段加密 | `x63fa19b204` | `0x088bf4` | `segmented::Transform` | 调用 `FUN_0018b810` 按 `"LockBox/video/fixed-block/{key,iv}/v1"` 派生每块独立密钥与 IV 后解密 |
| `v5` 分段加密 | `x5a41c78d09` | `0x088cc0` | `segmented::Authenticate` | 基于 `"LockBox/v5/manifest/mac"` 校验 `v5` 清单消息认证码 |
| MPV 内存流桥接 | `xb76ae78e89` | `0x072120` | `mpv_bridge::RegisterStream` | 通过 `dlsym("mpv_stream_cb_add_ro")` 向 `libmpv.so` 注册自定义只读内存解密流协议 |
| MPV 内存流桥接 | `x0c61a05aaf` | `0x088664` | `mpv_bridge::RebindSession` | 更新播放流绑定的解密会话 |
| MPV 内存流桥接 | `x8c4aebc501` | `0x073600` | `mpv_bridge::CloseStream` | 关闭流并唤醒所有等待分块的播放线程 |
| MPV 内存流桥接 | `x29d0f56686` | `0x073658` | `mpv_bridge::PopChunkRequest` | 供 Dart 层轮询拉取当前 `libmpv` 请求读取的文件偏移分块 |
| MPV 内存流桥接 | `xc11b47608b` | `0x073740` | `mpv_bridge::PushChunkData` | 将读取/解密后的分块数据推入内存环形缓存并唤醒 `libmpv` `read_fn` |
| MPV 内存流桥接 | `xe1098615bf` | `0x073a78` | `mpv_bridge::FailOrEof` | 标记分块拉取失败或到达流末尾（EOF） |

从上表可见：正常在线流程需要服务端签发经 Ed25519 签名 + X25519 ECDH 加密的 `LBLICE01` 许可证才能拿到 `kind=1`（`manifest` 密钥）和 `kind=2`（媒体密钥）种子。因此若底层对称密码实现无懈可击，离线条件下无法暴力破解 256 位密钥。

---

## 五、致命密码学实现漏洞：`FUN_0018c318(mode < 4)` 计数器回绕

深入审计 `x70c960f1d0`（`LegacyOrManifest`）调用的核心 AES-256-CTR 流式加解密函数 **`FUN_0018c318`**（相对偏移 `0x08c318`，对应反编译文件第 9234–9437 行），发现了一处决定性的实现缺陷。

### 5.1 漏洞分支（`param_1 < 4`）与修复分支（`param_1 >= 4`）伪代码对比

在 `FUN_0018c318(int param_1, byte *key, long offset, ulong *iv, long buf, int len)` 中，`param_1` 即容器协议模式 `mode`（`SandBox02.lb` 为 `version = 1`，`demo.lb` 为 `version = 2`，均落入 `param_1 < 4` 分支）。函数先由字节偏移 `param_3` 计算 16 字节 AES 块序号 `uVar14 = offset >> 4`，随后将该块序号大端累加到 16 字节初始向量 `local_190`（拷贝自 `param_4`）上：

```c
// 计算起始 16 字节块序号：uVar14 = offset / 16，iVar13 = offset % 16
uVar14 = lVar3 >> 4;
iVar13 = (int)param_3 + (int)uVar14 * -0x10;

if (param_1 < 4) {
  // 【漏洞分支：mode = 1, 2, 3】
  iVar12 = 0;
  do {
    local_190[1] = param_4[1];
    local_190[0] = *param_4;
    if (uVar14 != 0) {
      lVar3 = 0xf;
      uVar4 = uVar14;
      do {
        uVar8 = (ulong)*(byte *)((long)local_190 + lVar3) + (uVar4 & 0xff);
        *(char *)((long)local_190 + lVar3) = (char)uVar8;
        if (lVar3 + 1U < 2) break;
        uVar4 = uVar8 >> 8;       // <-- 致命缺陷 1：仅保留单字节加法进位 (0/1)，彻底丢弃 uVar4 >> 8！
        lVar3 = lVar3 + -1;
      } while (0xff < uVar8);     // <-- 致命缺陷 2：最低字节未溢出时立即跳出循环，高位块号永不参与累加！
    }
    FUN_0018d240(&local_180, local_190, local_1a0); // AES-256 单块加密生成 16B 密钥流
    // ... 与明/密文异或后 uVar14 = uVar14 + 1 ...
  } while (iVar12 < param_6);
} else {
  // 【修复分支：mode >= 4（v4 / v5）】
  iVar12 = 0;
  do {
    local_190[1] = param_4[1];
    local_190[0] = *param_4;
    if (uVar14 != 0) {
      lVar3 = 0xf;
      uVar4 = uVar14;
      do {
        uVar8 = (ulong)*(byte *)((long)local_190 + lVar3) + (uVar4 & 0xff);
        *(char *)((long)local_190 + lVar3) = (char)uVar8;
        if (lVar3 + 1U < 2) break;
        lVar3 = lVar3 + -1;
        uVar4 = (uVar8 >> 8) + (uVar4 >> 8); // <-- 正确做法：进位叠加剩余高位块号
      } while (uVar4 != 0);                  // <-- 正确条件：直至所有非零高位与进位传播完毕
    }
    FUN_0018d240(&local_180, local_190, local_1a0);
    // ...
  } while (iVar12 < param_6);
}
```

### 5.2 密码学后果推导与统计实证

在 `param_1 < 4` 分支中，对于任意块序号 $N = \lfloor \text{offset} / 16 \rfloor$：
1. 首轮循环（`lVar3 = 15`，即 128 位 IV 的最低有效字节 $\text{IV}_{15}$）计算 `uVar8 = IV[15] + (N & 0xFF)`。
2. 紧接着 `uVar4 = uVar8 >> 8` 直接用 1 比特进位（`0` 或 `1`）覆盖了 `uVar4`，**将 $N \gg 8$ 的高 56 位块序号彻底清零丢弃**！
3. 因此，送入 AES-256 单块加密器 `FUN_0018d240` 的计数器实际恒等于：

$$\text{Counter}(N) = \text{IV} + (N \bmod 256)$$

这意味着 AES-256-CTR 退化成了**周期严格固定为 $256 \times 16 = 4096$ 字节的流密码（Many-Time Pad）**：
- 对 `manifest.files`（偏移从 `0` 连续递增，长 `484,795` 字节），同一套 `4,096` 字节密钥流 `KS_manifest` 被连续循环复用了 **119 次**（$\lceil 484795 / 4096 \rceil = 119$）！
- 对 MP4 媒体文件（传入文件绝对偏移 `file_off`），任意被加密字节 `file_off` 异或的密钥流字节严格取决于 `KS_file[file_off % 4096]`！

编写 `check_4096_period.py` 对 `SandBox02.lb` 的 `manifest.files`（484,795 B）做相距 `P` 字节密文对异或检验 $C_i \oplus C_{i+P} = M_i \oplus M_{i+P}$：
- 当 **`P = 4096`**（共 `480,699` 对）时：最高位为 0（`MSB0`，对应两 ASCII 字符异或）占比高达 **`99.99%`**（随机基线 `50.00%`），`XOR < 0x40`（对应同为数字/标点字符异或）占比高达 **`99.97%`**（随机基线 `25.00%`）！
- 对照 **`P = 2048`** 时：`MSB0 = 49.41%`、`XOR < 0x40 = 23.39%`，完全符合随机分布。
- 至此，4,096 字节密钥流回绕漏洞在真实样本上得到 100% 实证确认。

---

## 六、两阶段离线密钥流恢复与无损解密全过程

### 6.1 第一阶段：119 周期列约束求解 `KS_manifest` 并还原 `manifest.files`

`SandBox02.lb` 的 `manifest.files` 原始密文长 `484,795` 字节，按 `4,096` 字节切分为第 `0` 至第 `118` 共 119 块：
- 第 `0` 块开头包含 JSON 对象字段名（如 `fileName`、`fileType`、中文课程名 UTF-8 字节等）；
- 第 `1..118` 块（共 118 个完整样本层）**100% 位于庞大的 `"keyframes": [40, 1396065, ...]` 整数数组内部**，明文字节严格受限于 JSON 数值数组字符集 `0123456789,[]{}:"' \r\n\t.-+`！

对每个相位列 $j \in [0, 4095]$ 独立枚举候选密钥字节 $k \in [0, 255]$：
1. 要求第 `1..118` 块在列 $j$ 上的全部 118 个密文字节异或 $k$ 后均落入上述合法字符集；
2. 按 JSON 整数数组字符频率赋权评分（数字 `0-9` 权重 `10.0`，分隔符 `,:[]{} "` 权重 `8.0`）选出唯一最优 $k$。

运行 `recover_manifest_4096.py` 后，**4,096 个密钥流字节一次性全部命中严格数值 JSON 字符集（0 列回退）**，异或还原出的 `484,795` 字节明文直接通过 UTF-8 解码与 `json.loads` 严格语法校验！还原出的关键加密元数据如下：

```json
[
  {
    "fileName": "2026专升本-通版-英语-预科-第09章 动词-第06节 情态动词.mp4",
    "fileType": "Video",
    "fileSize": 525728468,
    "videoDuration": 1978,
    "width": 1280,
    "height": 720,
    "framePrefixBytes": 932,
    "iv": "4mq4cnRkaDu56hgRCc2VPw==",
    "keyframes": [40, 1396065, 1429132, "...", 525727593]
  }
]
```

由此查明媒体层精确加密规则：共 **49,468 个加密窗口**，每个窗口从偏移 `kf` 起加密长度固定为 **`framePrefixBytes = 932` 字节**（即半开区间 `[kf, kf + 932)`）。

### 6.2 第二阶段：`moov` 明文采样表交叉映射与 `kf[4955]` 边界特例剖析

由于 `keyframes[0] = 40` 恰好对应 `moov` 载荷起始偏移（`ftyp` 32B + `moov` 头 8B = 40），第一个加密窗口 `[40, 972)` 仅覆盖了 `moov` 前 932 字节，而位于 `moov` 中后部的双轨采样表（`stsc`/`stsz`/`stco`）完全是明文！直接解析该明文采样表得到：
- **视频轨（Track 1, H.264 `avc1`, 1280×720）**：共 `49,464` 帧，分布在 `4,955` 个 Chunk 中。
- **音频轨（Track 2, AAC `mp4a`）**：共 `92,746` 帧，分布在 `49,467` 个 Chunk 中。

将 `manifest` 还原的 `49,468` 个 `keyframes` 与 `{40} ∪ vid_stco ∪ aud_stco` 集合逐一比对，发现 **`49,467 / 49,468` 项完全等于 Chunk 起始偏移**，唯独第 `4955` 项 `kf[4955] = 53841178` 不在 `stco` 表中。编写 `diagnose_frames_and_kf4955.py` 深入核查其上下文发现：
- 前序窗口起点为 `kf[4954] = 53839978`（加密区间 `[53839978, 53840910)`）；
- 紧邻的下一个音频 Chunk 起点 `53840854`（音频样本 `#9286`，长 `324 B`）距 `53839978` 仅 `876 < 932` 字节，落入前序加密窗口内部！
- LockBox 打包器为**严格避免相邻加密窗口重叠导致二次异或损坏**，自动跳过了已受保护的样本 `#9286`，选取同一 Chunk 内紧随其后的音频样本 `#9287` 起点 `53840854 + 324 = 53841178`（距 `53839978` 恰好 `1200 >= 932` 字节）作为 `kf[4955]`。
- 实测相邻 `keyframes` 最小间距均 $\ge 932$，证明**全部 49,468 个 `[kf, kf + 932)` 加密窗口 100% 互不重叠**。

### 6.3 第三阶段：基于 H.264 AUD 固定帧头的 `KS_file` 100% 全票恢复

1. **初筛与 `moov` 独立交叉验证**：先利用落入 `[kf, kf + 932)` 窗口内的视频帧样本长度 `sz` 构造 AVCC 长度头近似明文 `struct.pack(">I", sz - 4)` 对 `KS_file[(off + k) % 4096]` 投票，所得 `KS_file` 在**从未参与投票的独立区间 `moov[0..932]`（文件偏移 `40..972`）**上执行异或解密后，一次性还原出完整合法的 `mvhd`（`timescale=1000`, `duration=1978584` 即 `1978.58s`）与 `trak` 树，1,396,009 字节 `moov` 递归 Box 校验 100% 闭合！
2. **多 NALU 帧结构精确诊断**：进一步解析解密后的视频帧发现，FFmpeg（`Lavf62.4.100`）封装该 MP4 时，为全部 `49,464` 个视频帧统一写入了 **Access Unit Delimiter（AUD，NALU Type 9）** 起始单元：
   - `47,815` 个普通帧结构为：`AUD(type=9, len=2) + SEI(type=6) + Non-IDR Slice(type=1)`；
   - `1,649` 个关键帧结构为：`AUD(type=9, len=2) + SEI(type=6) + SPS(type=7) + PPS(type=8) + IDR Slice(type=5)`。
   - 因此，**全部 49,464 个视频帧的前 5 个明文字节恒为 `00 00 00 02 09`**（4 字节大端长度 `0x00000002` + 1 字节 AUD 头 `0x09`）！
3. **4,096 字节全票终审**：以精确 5 字节已知明文 `00 00 00 02 09` 扫描所有落入加密窗口的视频帧首部，对 `KS_file[0..4095]` 全部 4,096 个字节位置投票统计——结果达到 **`4,096 / 4,096`（`100.00%`）全票零冲突一致**（每个字节位置最少覆盖 `35` 个独立视频帧样本，次高票全部为 `0`）！同时验证落在窗口外的 `96` 个视频帧在未异或原始状态下 100% 已是合法 AVCC 明文帧。

### 6.4 第四阶段：流式无损解密与音视频双轨完整性验真

按 4 MB 分块结合有序窗口双指针扫描 `SandBox02.lb` 内嵌 MP4，对全部 `49,468` 个 `[kf, kf + 932)` 窗口（累计异或还原 `46,104,119` 字节）按 `file_off % 4096` 施加 `KS_file` 异或并流式落盘，对产出的 `525,728,468` 字节成品 MP4 执行端到端独立验证：

1. **ISO BMFF 容器完整性**：顶层 `ftyp(32) -> moov(1396017) -> free(8) -> mdat(524332411)` 精确闭合，`moov` 全层级子 Box 递归校验 `VALID`。
2. **H.264 视频轨全帧校验**：遍历 `stsc/stsz/stco` 定义的全部 `49,464` 个视频样本，逐帧验证多 NALU 4 字节长度链精确累加至帧尾、`forbidden_zero_bit == 0` 且 `nal_unit_type ∈ [1, 23]`，通过率 **`49,464 / 49,464`（`100.0000%`）**。
3. **AAC 音频轨全帧校验**：遍历全部 `92,746` 个 Raw AAC 音频样本检验首字节语法元素标识 `id_syn_ele = (b0 >> 5) & 0x07`：
   - 解密窗口内样本（`89,455` 帧）：`{1 (CPE 双声道对): 89,105 [99.61%], 6 (FIL 填充元素): 350 [0.39%]}`，非法类型 `0` 帧；
   - 天然未加密窗口外样本（`3,291` 帧）：`{1 (CPE 双声道对): 3,278 [99.61%], 6 (FIL 填充元素): 13 [0.39%]}`，非法类型 `0` 帧。
   - 解密区与天然明文区的 AAC 语法元素统计分布精确吻合至小数点后两位，证实音频轨同样实现 100% 无损还原。

---

## 七、复现使用方法与分阶段脚本索引

### 7.1 使用独立成品脚本一键复现

本目录根部提供的 `decrypt_lb_standalone.py` 仅使用 Python 3 标准库，无需任何外部中间产物即可直接从 `SandBox02.lb` 现场恢复两套密钥流、流式输出解密 MP4 与封面并完成全帧校验：

```powershell
# 1. 现场恢复两套 4096B 密钥流，并对当前目录已归档的解密成品 MP4 执行全量双轨校验（不重复写盘，约 10 秒）
& 'D:\Apps\Python314\python.exe' -B 'D:\Work\SandBox2\lb\decrypt_lb_standalone.py' --verify-only

# 2. 从原始 SandBox02.lb 完整执行离线密钥流恢复 + 525 MB 流式解密落盘 + 双轨完整性校验
& 'D:\Apps\Python314\python.exe' -B 'D:\Work\SandBox2\lb\decrypt_lb_standalone.py' `
  --input 'D:\Work\SandBox2\lb\SandBox02.lb' `
  --output-dir 'D:\Work\SandBox2\lb'
```

### 7.2 `scripts/` 原始分阶段逆向脚本索引

`scripts/` 子目录完整保留了逆向推进过程中的 11 个分阶段脚本：

| 阶段 | 脚本文件名 | 作用说明 |
|---|---|---|
| 容器与客户端初探 | `inspect_lb_and_apk.py` | 解析 `SandBox02.lb` 10B 前缀、ZIP 本地头、MP4 顶层 Box 结构及 `lb.apk` 文件清单 |
| 元数据与符号提取 | `extract_and_inspect_meta.py` | 提取 `SandBox02.lb` 与内置 `demo.lb` 的 `manifest.json`，导出 `libblkj_core.so` / `libblkj_state.so` ELF64 动态符号表 |
| 密码线索扫描 | `scan_crypto_clues.py` | 扫描 `libblkj_core.so` 与 `libapp.so` 字符串交叉引用、密码常量及导出特征 |
| DEX 与加密边界 | `inspect_dex_and_moov_edge.py` | 核验 FART 脱壳 DEX 类列表并精确测定 `SandBox02.lb`（`932 B`）与 `demo.lb`（`918 B`）的 `moov` 密文截止边界 |
| Ghidra 批量反编译 | `DecompileBlkjCore.java` | Ghidra 12.1.3 Headless 后处理脚本，自动递归反编译 `libblkj_core.so` 22 个导出及 65 个子函数并输出调用索引 |
| 周期漏洞实证 | `check_4096_period.py` | 验证 `manifest.files` 在 `period = 4096` 下的密文自异或 ASCII 统计特征，确认 `FUN_0018c318(mode < 4)` 计数器回绕 |
| 元数据密钥流恢复 | `recover_manifest_4096.py` | 利用 119 个周期块列字符集约束恢复 4,096 B `KS_manifest` 并完整解密 `manifest.files` |
| 媒体偏移关联探测 | `verify_manifest_and_test_mp4_ks.py` | 校验解密 `manifest.files` 结构并探测 MP4 加密窗口与文件偏移模 `4096` 的密钥流映射关系 |
| 媒体密钥流恢复 | `verify_and_recover_ks_file.py` | 对照 `moov` 明文采样表核验全部 49,468 个 `keyframes`，投票恢复 4,096 B `KS_file` 并独立解密验证 `moov` 原子树 |
| 多 NALU 与边界诊断 | `diagnose_frames_and_kf4955.py` | 查明 `kf[4955] = 53841178` 避重顺延机制，确认全部 49,464 视频帧均带 `00 00 00 02 09` AUD 头且 100% 通过多 NALU 校验 |
| 最终解密与验真 | `decrypt_sandbox02_mp4.py` | 执行 5B AUD 全票终审、4 MB 流式窗口解密输出成品 MP4/JPG，并完成音视频双轨端到端校验 |

# xiaomi-pad7-pogo-keyboard-linux

在 Linux 上让 **小米平板 7 / POCO Pad X1（代号 uke，SM7675）官方磁吸键盘
（Xiaomi Focus Keyboard，Nanosic WN8030，pogo pin 磁吸接口）** 完整工作的开源方案。

关键词：Xiaomi Pad 7、POCO Pad X1、uke、磁吸键盘、pogo keyboard、
magnetic keyboard、Nanosic WN8030、Linux、Fedora、hid-nanosic-uke、MiAuth、
QTEE、RPMB listener。

本仓库包含：

- 小米平板 7 pogo 键盘的 **MiAuth 认证用户态 provider**（`uke-pogo-auth`）及
  QTEE **RPMB listener 0x2000** 实现；
- 从本机原厂 `modem_a` 分区重建并校验 `devauth` TA 镜像的工具（不附带任何 OEM 固件）；
- 7.3.5-47 内核上把 pogo I2C 时钟从 1 MHz 修正为 100 kHz 的二进制补丁工具；
- systemd / udev 开机与热插拔自动认证配置；
- 硬件、协议、根因与调试过程的详细技术文档（`docs/TECHNICAL.md`）。

## 已验证状态

测试环境：Xiaomi Pad 7（uke / SM7675 / aarch64），Fedora Linux 45，
内核 `7.3.5-47`（COPR `mcc45tr/uke-linux-unstable`），KDE Plasma Mobile。

| 功能 | 状态 |
| --- | --- |
| 键盘按键输入（`hid-generic`, `EV_KEY`） | ✅ 实测 171 条事件（字母/数字/空格/退格/回车/Shift 等） |
| 触控板（`hid-multitouch`, `ABS_MT_*`/`BTN_TOUCH`） | ✅ 实测 9015 条触摸/移动/抬起事件 |
| 键盘背光 LED | ✅ `uke-pogo::kbd_backlight` |
| 麦克风静音 LED | ✅ `uke-pogo::micmute` |
| 开机 / 驱动重绑自动重新认证 | ✅ systemd + udev，rebind 后 5 秒内完成 |
| 背光/输入认证门控 | ✅ 认证通过后 `auth_token_delivered=1` |

## 工作原理（简述）

1. **硬件**：键盘是 I2C 设备，位于总线 5 地址 `0x4c`，DT 节点
   `nanosic@4c`（compatible `xiaomi,uke-wn8030`），由 `hid-nanosic-uke` 驱动。
2. **为什么一开始 probe 失败**：mainline 的 `uke_pogo` DT fixup 把这条总线
   `clock-frequency` 写死为 `1000000`（1 MHz），而原厂 Android 实际以 100 kHz
   运行，WN8030 boot ROM 在 1 MHz 下不回 ACK。将时钟改到 100 kHz 后 probe 成功。
3. **MiAuth 认证**：MCU 发 `0x24 MIAUTH`，驱动与 MCU 完成 `0x31/0x32` 握手后通过
   sysfs `auth_request` 暴露 `epoch / uid / challenge / host_challenge`；用户态
   必须在 5 秒内用 QTEE `devauth` TA 生成 16 字节 token 写回 `auth_token`，驱动
   再以 `0x4f 0x33` 发给 MCU。MCU 接受后才放行键盘/触控板 HID 输入。
4. **关键根因**：TA 的离线密钥来自 RPMB。若没有用户态注册 QTEE listener
   service `0x2000` 来提供 UFS RPMB 读写，TA 读取 RPMB 密钥失败后仍继续用错误
   密钥生成 token，所以之前 token 能“交付”但被 MCU 拒绝。我们在 provider 内
   用 MINK/qcomtee 回调对象注册了 service `0x2000`（24 KB 共享内存），实现
   `0x101 init / 0x102 read / 0x103 write / 0x104 partition`，通过
   `/dev/bsg/0:0:0:49476` 访问 UFS RPMB，TA 即可取到正确密钥并生成 MCU 接受的
   token。
5. **持久化**：udev 在驱动创建 LED 设备时启动 `uke-pogo-auth.service`，服务
   `Type=notify` 常驻并根据 sysfs 通知处理每次挑战；`BindsTo` micmute LED 设备，
   驱动解绑时自动停止，下次 probe 时 udev 再次启动。

详细协议、反汇编证据与调试过程见 [`docs/TECHNICAL.md`](docs/TECHNICAL.md)。

## 前置条件

- **内核与驱动**：使用 `hid-nanosic-uke` 驱动（本仓库针对内核 `7.3.5-47`），
  且 pogo I2C 时钟已修正为 100 kHz（见下文）。
- **MCU 固件**：`/lib/firmware/qcom/uke/nanosic/MCU_Upgrade.bin`（82740 字节，
  SHA-256 `b17fa938...`）。该固件来自 Xiaomi 官方 vendor 仓库，**本仓库不附带**
  （属于原厂固件），请按原厂方式自行安装（例如从
  `Xiaomi-pad7-dev/android_kernel_xiaomi_uke` 的 vendor 固件获得）。
- **设备原厂分区**：能读取 `modem_a`（默认 `/dev/disk/by-partlabel/modem_a`），
  用于提取本机自己的 `devauth` TA 镜像。
- **QTEE**：`/dev/tee0` 可用，内核支持 QTEE object-ref。
- **UFS RPMB**：`/dev/bsg/0:0:0:49476`（或 `/dev/bsg/ufs-bsg*`）存在且 RPMB
  密钥已在原厂系统下 provision（本机实测 `size=32768`, `rel_wr_count=64`）。
- **构建依赖**（Fedora 包名）：`gcc gcc-c++ make openssl-devel systemd-devel
  pkgconf-pkg-config python3 curl patch`。
- **权限**：安装与运行需要 root（访问 `/dev/tee0`、`/dev/bsg`、sysfs 与 LED）。

> 仅适用于已解锁 bootloader / 允许修改 `boot_a` 的设备；修改内核前请务必备份。

## 快速开始

### 1. 修正 pogo I2C 时钟（7.3.5-47 内核）

`scripts/patch-kernel-100khz.py` 针对 7.3.5-47 的 `vmlinuz` 精确修改两条指令
（把 `uke_pogo` 中 `clock-frequency` 的 1000000 改为 100000），并同步更新
`boot_a` 中未签名 AVB hash descriptor 的 digest。

```bash
# 备份（强烈建议，便于回滚）
sudo dd if=/dev/disk/by-partlabel/boot_a of=boot_a.orig.img bs=1M status=progress
sudo cp /usr/lib/modules/7.3.5-47/vmlinuz vmlinuz.orig

# 生成补丁镜像与 patched 内核
python3 scripts/patch-kernel-100khz.py \
    --boot-in boot_a.orig.img --boot-out boot_a.patched.img --kernel-out vmlinuz

# 校验后写入（脚本会核对旧指令字并输出新 AVB digest）
sudo dd if=boot_a.patched.img of=/dev/disk/by-partlabel/boot_a bs=1M conv=fsync
sudo cp vmlinuz /usr/lib/modules/7.3.5-47/vmlinuz
sudo reboot
```

说明：

- 脚本只接受 7.3.5-47 的精确镜像尺寸和指令字；其他内核版本需要重新定位
  `uke_pogo` 符号/指令偏移，否则会拒绝修改。
- 该补丁需要正常重启生效（ABL 提供的原始 DT 才会被 mainline fixup 转换；
  不能用 kexec 复用被修改过的 live DT）。
- 如果修改后无法启动，可通过 recovery 写回 `boot_a.orig.img`。

### 2. 构建 provider 与 RPMB listener

```bash
bash scripts/fetch-deps.sh     # 下载并校验固定 commit 的 MINKIPC / quic-teec / QCBOR
bash scripts/build.sh          # 生成 build/uke-pogo-auth
# 可选：bash scripts/build.sh --test  # 生成 build/test_auth 诊断工具
```

`fetch-deps.sh` 会把上游源码放在 `vendor/`（已被 `.gitignore` 忽略），并应用
`patches/0001-qcomtee-refuse-credential-encoding-errors.patch`。

### 3. 安装并验证

```bash
sudo bash scripts/install.sh
bash scripts/verify.sh
```

`install.sh` 会：

1. 检查设备 compatible 为 `xiaomi,uke` + `qcom,sm7675`；
2. 从本机 `modem_a` 提取 `DEVAUTH.MDT` 与 `DEVAUTH.B00..B08`，校验结构及
   SHA-256 后安装为 `/usr/lib/firmware/$(uname -r)/qcom/uke/pogo-auth/devauth.mbn`；
3. 安装 `/usr/libexec/uke-pogo-auth`、systemd 服务与 udev 规则；
4. 运行 `uke-pogo-auth --check` 验证 TA 镜像；
5. 解绑/重新绑定 `hid-nanosic-uke` 驱动触发新的 MCU 握手，由 udev 自动启动
   服务并等待 `auth_token_delivered=1`（最多尝试 3 次）。

测试输入：

```bash
grep -A4 -E 'Name="Uke Pogo' /proc/bus/input/devices
sudo evtest /dev/input/eventX     # 选择 Uke Pogo Keyboard 或 Uke Pogo Touchpad
```

背光示例：

```bash
echo 100 | sudo tee /sys/class/leds/uke-pogo::kbd_backlight/brightness
```

## 仓库结构

```
.
├── docs/TECHNICAL.md         # 硬件/协议/根因/调试与验证细节
├── packaging/                # systemd unit 与 udev 规则
├── patches/                  # 上游 libqcomtee 可选修复
├── scripts/
│   ├── fetch-deps.sh         # 下载固定版本上游依赖 (SHA-256 校验)
│   ├── build.sh              # 构建 provider（--test 构建诊断工具）
│   ├── install.sh            # 安装固件/provider/systemd/udev 并验证认证
│   ├── verify.sh             # 查看服务、bridge_health 与输入设备状态
│   ├── pogo_auth_image.py    # 从 modem_a 提取/校验 devauth TA 镜像
│   └── patch-kernel-100khz.py# 7.3.5-47 内核 I2C 100 kHz 二进制补丁
├── src/
│   ├── uke-pogo-auth/        # provider 源码 (含 rpmb_listener.hpp)
│   ├── uke-cdsp-pogo-firmware/ # TA 镜像重建/校验头文件
│   ├── uke-boot/             # 头文件依赖
│   └── third_party/rpmb/     # 来自 Qualcomm minkipc 的 UFS/eMMC RPMB 实现
├── LICENSES/                 # MIT / BSD-3-Clause / BSD-3-Clause-Clear
├── THIRD_PARTY_NOTICES.md
├── LICENSE
└── Makefile
```

## 已知限制与说明

- **内核版本绑定**：`patch-kernel-100khz.py` 的偏移仅与 7.3.5-47 匹配。升级内核
  后需要在新内核上重新定位 `uke_pogo` 与指令偏移；更理想的方式是在内核源码/
  DT 中把 pogo 总线 `clock-frequency` 设为 100000。
- **TA 镜像来源**：必须使用本机原厂 `modem_a`/`modem_b` 的 `devauth` TA 镜像
  （脚本仅接受校准过的 SHA-256 列表）；本仓库不包含、也不分发 OEM 固件或二进制
  固件镜像。
- **`status=0xaa00000d`**：TA 在 `0x2020` 末尾尝试更新 uid 列表/持久化时会因缺少
  QTEE fs listener（service `0xa`）返回该非零状态，但 16 字节 host token 在此
  之前已经生成，MCU 会正常接受。日志中出现此状态是正常的。
- **RPMB 依赖**：需要 UFS RPMB 设备（`/dev/bsg/0:0:0:49476`）且 RPMB 密钥已
  provision；本仓库实现了 RPMB listener，不含 fs listener。
- **调试日志**：provider 只打印 epoch、命令结果、长度等元数据，不打印挑战/密钥/
  token 值。`test_auth` 诊断工具会打印完整测试数据，仅供开发调试。
- **风险提示**：修改 `boot_a` 与内核二进制、解绑 I2C 驱动存在设备无法启动或输入
  暂时失效的风险；请先备份 `boot_a` 与 `vmlinuz`。

## 许可证与致谢

本项目自有代码以 MIT 许可证发布（见 `LICENSE`）。仓库内 `src/third_party/rpmb/`
来自 Qualcomm `minkipc`（BSD-3-Clause-Clear/BSD-3-Clause），`fetch-deps.sh`
构建时获取的 `minkipc`、`quic-teec`、`QCBOR` 保持各自上游许可证。详见
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

特别感谢以下上游与参考工作：

- [MCC45TR/uke-linux-hardware-support](https://github.com/MCC45TR/uke-linux-hardware-support)
  （`uke-pogo-auth`、`uke-cdsp-pogo-firmware`、`hid-nanosic-uke` 与打包思路）
- [Qualcomm minkipc](https://github.com/qualcomm/minkipc)（`librpmbservice` 与
  MINK adaptor/QTEE 对象模型）
- [Qualcomm quic-teec](https://github.com/qualcomm/quic-teec)（libqcomtee 对象 ABI）
- [laurencelundblade/QCBOR](https://github.com/laurencelundblade/QCBOR)
- UniXNU-uke 的 `UkeDevauthProtocol` / `UkeQteeAuth` 协议参考
- [ianchb/sheng_devauth](https://github.com/ianchb/sheng_devauth) 的 devauth 协议参考

---

## English summary

This repository makes the official Xiaomi Pad 7 / POCO Pad X1 (codename `uke`)
magnetic pogo keyboard (Nanosic WN8030) work on Linux.

Tested on Fedora Linux 45 with kernel `7.3.5-47` (aarch64). It contains:
a 7.3.5-47 kernel binary patch lowering the pogo I2C bus from 1 MHz to 100 kHz;
a user-space `uke-pogo-auth` provider that talks to the stock `devauth` trusted
application through QTEE and implements the **QTEE RPMB listener service 0x2000**
(the missing piece needed to derive the correct offline authentication key);
systemd/udev activation; and scripts to rebuild the TA image from the tablet's
own `modem_a` partition (no proprietary firmware is redistributed).

Keyboard input, multitouch touchpad, backlight/mic-mute LEDs, and automatic
re-authentication across driver rebinds were verified on real hardware.
See [`docs/TECHNICAL.md`](docs/TECHNICAL.md) for protocol and debugging details.

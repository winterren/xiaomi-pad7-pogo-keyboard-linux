# 技术细节：小米平板 7 磁吸键盘 Linux 兼容实现

本文档记录硬件事实、内核问题、MiAuth/devauth 协议、QTEE RPMB listener 的实现
以及调试与验证过程，供排障和移植参考。

测试环境：

- 设备：Xiaomi Pad 7（POCO Pad X1），代号 `uke`，SoC SM7675（SM8635 平台），aarch64
- 键盘：官方 Xiaomi Focus Keyboard，控制器 Nanosic WN8030
- 系统：Fedora Linux 45，内核 `7.3.5-47`（COPR `mcc45tr/uke-linux-unstable`）
- 桌面：KDE Plasma Mobile
- QTEE：`/dev/tee0`，内核支持 `TEE_GEN_CAP_OBJREF`
- 存储：UFS RPMB 设备节点 `/dev/bsg/0:0:0:49476`（LUN 0xC4 = 49476），
  `size=32768`，`rel_wr_count=64`，`dev_type=9 (UFS_RPMB)`

## 1. 硬件与驱动

- I2C 总线 5 地址 `0x4c`：`/sys/bus/i2c/devices/5-004c`
- DT 节点：`/soc/qcom,qupv3_0_geni_se@ac0000/i2c@a8c000/nanosic@4c`
- compatible：`xiaomi,uke-wn8030`
- 驱动：`hid-nanosic-uke`（`drivers/hid/hid-nanosic-uke.c`）
- MCU 固件：`/lib/firmware/qcom/uke/nanosic/MCU_Upgrade.bin`（82740 字节，
  SHA-256 `b17fa938cf5613dfa550179d6fc40cfbaa831d534a16a22282e2904e845fa7c4`，
  来自 Xiaomi 官方 vendor 固件，不随本仓库分发）
- 输入设备：
  - `Uke Pogo Keyboard`：`hid-generic`，键盘事件节点
  - `Uke Pogo Touchpad`：`hid-multitouch`，`ABS_MT_*` / `BTN_TOUCH` 事件
  - `Uke Pogo attachment`：输入切换 `SW_DOCK`
- LED：`uke-pogo::kbd_backlight`、`uke-pogo::micmute`

驱动 probe 会校验固件 SHA-256，然后上电（`pmxr2230_l22` 3.3 V 与 `l23` 1.8 V）、
释放 reset（GPIO 127）、等待 500 ms、拉高 wake（GPIO 98）、等待 50 ms，再通过
I2C 写 `[0x5c, 0x04]` 触发 boot ROM 启动并上传/启动固件。

## 2. 内核 pogo I2C 时钟：1 MHz vs 100 kHz

### 现象

修正前驱动 probe 在唯一一次 I2C 写 `[0x5c, 0x04]` 时返回 `-ENXIO`（地址
`0x4c` 无 ACK），即 MCU boot ROM 完全没有响应。实测 SCL 约 1.067 MHz。

### 原因

- mainline boot DT fixup（`uke-cdsp-pogo.h` 的 `uke_pogo` 函数）对 pogo I2C 总线
  硬编码：

  ```c
  fdt_setprop_u32(fdt, bus, "clock-frequency", 1000000);
  ```

- 但 Xiaomi Android vendor DT 只写了 `qcom,clk-freq-out = <1000000>`，vendor
  `i2c-qcom-geni.c` 只读 `clock-frequency`（缺省 100 kHz），因此 **原厂实际以
  100 kHz 运行** 这条总线；UniXNU-uke 移植也明确使用 `kBusKHz = 100`。
- mainline `i2c-qcom-geni.c` 的 19.2 MHz 时钟表在 1 MHz 配置下给出约 1.0667 MHz，
  WN8030 boot ROM 在该速率下不 ACK。

### 7.3.5-47 二进制补丁

`scripts/patch-kernel-100khz.py` 验证并修改 `vmlinuz`（以及 `boot_a` 内同一内核
payload）中的两条指令：

| 位置（vmlinuz 内文件偏移） | 原指令 | 新指令 | 含义 |
| --- | --- | --- | --- |
| `0x2152508` | `0x52884803` (`movz w3, #0x4240`) | `0x5290d403` (`movz w3, #0x86a0`) | low 16 bits of 1000000 → 100000 |
| `0x2152520` | `0x72a001e3` (`movk w3, #0xf, lsl #16`) | `0x72a00023` (`movk w3, #0x1, lsl #16`) | high bits |

补丁后 `w3 = 0x186A0 = 100000`，实际 SCL 从约 1.067 MHz 降到约 107 kHz 以下，
WN8030 ACK，probe 成功。

`boot_a` 布局（本机型 Android boot v4）：

- 文件偏移 `0x1000` 起为内核 payload，大小 `79329792`
- 末尾附近有未签名 AVB 结构：`AVB0` 位于 `79335424`（`0x4BA9000`）
- 32 字节 salt 位于 `AVB0 + 256 + 0x88`，digest 位于 `+0xA8`
- digest 计算方式：`sha256(salt || boot_a[:79335424])`

脚本同时重算并写回该 digest，保持镜像自洽。注意：`kexec` 不能用来验证该补丁，
因为新内核的 `uke_abl_transform` 只对 ABL 提供的原始 DT 生效；需要正常重启。

其他内核版本需重新定位 `uke_pogo` 与指令偏移（理想修复是在内核源码/DT 中直接
将 pogo 总线 `clock-frequency` 设为 100000）。

## 3. 驱动 MiAuth 状态机

来自 `hid-nanosic-uke.c`：

1. MCU 发送 vendor frame `0x24`（`MIAUTH`，payload 1 字节）。
2. 驱动清理输入状态并发送 `0x4f 0x31` payload `"MIAUTH"`。
3. MCU 回复 `0x31`（payload 26 字节）：包含 UID（帧内偏移 `p+8`，16 字节）与
   两个 key-meta 候选；驱动选择满足 `!(a[0] & 0x40) && a[3] == 2` 的
   `meta = 00000002`。
4. 驱动生成 16 字节随机 `host_challenge`，发送 `0x4f 0x32`：
   `meta(4) + host_challenge(16)`。
5. MCU 回复 `0x32`（payload 32 字节）：前 16 字节为 **cover token**，后 16 字节为
   **peer challenge**（`p+22`）。
6. 驱动保存 `challenge = peer`，`auth_epoch++`，`auth_pending = true`，
   通过 sysfs `auth_request` 暴露：

   ```text
   1 EPOCH UID_HEX(32) CHALLENGE_HEX(32) HOST_CHALLENGE_HEX(32)
   ```

   注意：该 ABI 中的 `CHALLENGE_HEX` 是 MCU 的 peer challenge；`HOST_CHALLENGE_HEX`
   是驱动生成的挑战。驱动不向用户态暴露 cover token。
7. 用户态必须在 `UKE_AUTH_TIMEOUT = 5s` 内计算 token 并写回 `auth_token`：

   ```text
   EPOCH TOKEN_HEX(32)\n
   ```

   驱动校验 epoch/时效后发送 `0x4f 0x33 token(16)`，成功后置
   `token_delivered = true` 并恢复输入。
8. 输入门控：

   ```c
   input_allowed = attached && token_delivered && !lid_closed && !folded;
   ```

调试状态：`/sys/bus/i2c/devices/5-004c/bridge_health` 输出 `attached`、`frames`、
`bad_frames`、`io_errors`、`auth_token_delivered`。如果 MCU 拒绝 token，按键时会
反复发送 `0x24 MIAUTH` 而不产生 HID report 帧。

## 4. devauth TA 协议

TA 镜像由原厂 `modem_a` 的 FAT `IMAGE/` 目录下 `DEVAUTH.MDT` 与
`DEVAUTH.B00..B08` 按 ELF phdr 拼接而成，固定 147544 字节。本机 stock 镜像
SHA-256 为 `60613d37bd53930c87b65c637c6273d60cb6c6628de70296f8cd663f3c9c8e8c`
（与 `DEVAUTH.B00..B07` 相同的上游旧版为 `00ac86c1...`，OS4 版为 `4c643233...`）。
QTEE 加载时会校验签名；`scripts/pogo_auth_image.py` 只做结构校验与已知摘要白名单。

### 调用线格式（Uke 0x1040 block）

QTEE app 对象 invoke op 0，对象参数计数 `ObjectCounts_pack(4,2,4,0)`；两个 4160 字节
共享块输入/输出：

```text
输入 block (0x1040):
  [0:4]   = 1
  [4:8]   = command (如 0x2020)
  [8:12]  = 4096
  [12:4108] payload (4096 字节)
输出 block:
  [0:4]   = status (u32 LE)
  [4:8]   = length (u32 LE)
  [8:8+len] data
```

payload 布局（`payload = block + 12`）：

- `[0:32]`  UID 的小写 hex ASCII（32 字符）
- `[32:40]` key-meta 的小写 hex ASCII，固定 `"00000002"`
- `[40:56]` raw challenge（16 字节）
- `[56:88]` 可选 token hex ASCII（32 字符，仅 0x200b verify 使用）

### 命令

- `0x200b`：verify token with offline key。TA 解析 UID/meta/challenge/token，
  验证 token；失败返回 `0xaa000013`。
- `0x2020`：get token with offline key。TA 使用 UID+meta 派生 offline key，再
  对 challenge 计算 16 字节 token。
  - 成功时 status 0，长度 16。
  - 在缺少 fs listener 时，TA 在生成 token 后的 uid-list/持久化步骤返回
    `0xaa00000d`，但输出 token 已写入 `response[8:24]`，可以正常使用。

### 关键根因：offline key 来自 RPMB

反汇编 `devauth` TA（`0x2000` 附近的虚地址，见下）表明：

```text
0x2020 handler @ 0x880 -> 0x4838
  0x4838 调用 0x21d4(payload, 0x20, &out_key, &len) 派生 offline key
  0x21d4 调用 0x6208 读取 master key
  0x6208 调用 0x4fbc 通过 RPMB 读取密钥
  0x4fbc 依赖 service 0x2000 (TZ_CM_CMD_RPMB_INIT/READ/WRITE)
```

当 service `0x2000` 未注册时，`0x4fbc` 失败，`0x6208` 打印

```text
rpmb init fail 0x%08x / get rpmb device info fail / read rpmb key fail
```

随后 `0x21d4` 打印 `get master key fail`，但 TA 的错误处理存在缺陷：它继续用未
正确初始化的 16 字节派生密钥计算 token 并返回成功。因此旧 provider 虽能拿到
稳定 token 并写入 `auth_token`，MCU 仍拒绝。

**验证**：取旧会话捕获的一个 host challenge，在注册 RPMB listener 后用
`0x2020` 生成 token；该 token 与之前从 MCU `0x32` 帧捕获的 cover token 完全一致，
证明 TA 此时使用的是正确的 offline key。同时 `0x200b` 对 `gen(challenge)` 的
自洽验证返回 `0x00000000`。未注册 listener 时生成的 token 则与之不同。

## 5. 在 provider 中实现 QTEE RPMB listener 0x2000

实现文件：`src/uke-pogo-auth/src/rpmb_listener.hpp`。

### 5.1 注册

使用 minkadaptor 的 Mink 对象接口：

1. `MinkCom_getRootEnvObject(&root)` / `MinkCom_getClientEnvObject(root, &client)`；
2. `Object_invoke(client, op=0, [uid=87], counts(1,0,0,1))` 打开
   `CRegisterListenerCBO_UID = 87` 得到 `IRegisterListenerCBO` 对象；
3. `MinkCom_getMemoryObject(root, 24576, &mo)` 分配 24576 字节共享内存对象；
   `MinkCom_getMemoryObjectInfo(mo, &addr, &len)` 得到用户态映射地址；
4. 构造实现 `IListenerCBO` 的 Mink 对象：
   - `request`（method 0，`counts(0,2,0,4)`）：在共享缓冲上执行 RPMB 命令，
     清零 `embeddedBufOffsets` 缓冲、`is64=0`，4 个输出对象置 `Object_NULL`；
   - `wait`（method 1，`counts(0)`）：返回 `Object_OK`；
   - `release`/`retain`：维护引用计数；
5. `Object_invoke(register_obj, op=0, [listenerId=0x2000, cbo, mem_obj], counts(1,0,2,0))`
   注册监听服务。

minkadaptor 会把 Mink 回调对象转换为 libqcomtee callback object，QTEE 发起回调时
由 `qcomtee_object_process_one` 的 supplicant 线程分发到 `request`。

### 5.2 RPMB 共享缓冲协议

共享缓冲（24576 字节）与 `minkipc` 的 `librpmbservice` 协议一致：

- `0x101` INIT：请求 `{cmd_id, version}`；返回 `{cmd_id, version, status,
  num_sectors, rel_wr_count, [dev_type + reserved...]}`（version 1/2）。
- `0x102` READ：请求 `{cmd_id, num_sectors, req_buff_len, req_buff_offset,
  version, rel_wr_count}`；在 `req_buff_offset` 放置 RPMB 读请求帧，返回头
  `{cmd_id, status, res_buff_len, res_buff_offset, version}` 及数据帧。
- `0x103` WRITE：同上，带认证写帧；`rel_wr_count` 为每批 MAC 帧数。
- `0x104` PARTITION：本机未 provision，返回 `status=-1`, `num_partitions=0`。

实现直接复用 `src/third_party/rpmb/`：`rpmb_init()` 自动探测设备并选择
UFS/EMMC 驱动；本机选择 `rpmb_ufs.c`，通过 `/dev/bsg/ufs-bsg0` 与
`/dev/bsg/0:0:0:49476` 发 SCSI SECURITY PROTOCOL OUT/IN（0xB5 / 0xA2）命令。

初始化实测：`dev=UFS size=32768 rel_wr_count=64 dev_type=9`；TA 每次认证读取
2 个 512 字节 sector（1024 字节）。

### 5.3 与 TA 的交互顺序

provider `TeeTransport` 构造时：

1. 加载 `devauth` TA 对象；
2. 创建 `RpmbListener` 并注册 service `0x2000`；
3. 等待 sysfs `auth_request`，解析后发 `0x2020`，TA 内部通过 QTEE 回调
   service `0x2000` 读 RPMB → 得到 master/offline key → 计算 token；
4. 校验 epoch 未过期且 `auth_request` 未变化后写入 `auth_token`。

## 6. 持久化：systemd + udev

- `packaging/70-uke-pogo.rules`：

  ```udev
  ACTION=="add", SUBSYSTEM=="leds", KERNEL=="uke-pogo::micmute", DRIVERS=="hid-nanosic-uke", TAG+="systemd", ENV{SYSTEMD_ALIAS}+="/sys/class/leds/uke-pogo::micmute", ENV{SYSTEMD_WANTS}+="uke-pogo-auth.service"
  ACTION=="add", SUBSYSTEM=="leds", KERNEL=="uke-pogo::kbd_backlight", DRIVERS=="hid-nanosic-uke", TAG+="systemd", ENV{SYSTEMD_ALIAS}+="/sys/class/leds/uke-pogo::kbd_backlight", ENV{SYSTEMD_WANTS}+="uke-pogo-auth.service"
  ```

- `packaging/uke-pogo-auth.service`：
  - `Type=notify`，`ExecStart=/usr/libexec/uke-pogo-auth --serve`，
    `TimeoutStartSec=10`；
  - `BindsTo=sys-class-leds-uke\x2dpogo::micmute.device` +
    `After=...`：驱动 unbind 移除 micmute LED 时 systemd 停止服务；重新 probe
    时 udev add 再次启动服务；
  - `Restart=on-failure`、`RestartSec=2`；
  - `ProtectSystem=strict`、`ProtectHome=yes`、`PrivateTmp=yes`、
    `RestrictAddressFamilies=AF_UNIX`；未使用 `DevicePolicy=closed`，因为需要
    访问 `/dev/bsg/*`（RPMB）与 `/dev/tee0`。

- 安装：`scripts/install.sh` 写入 unit/udev 后 `daemon-reload` /
  `udevadm control --reload`，rebind 驱动并轮询 `bridge_health`，确认
  `auth_token_delivered=1`。

验证过的生命周期：driver unbind → 服务自动 inactive → driver bind → udev 自动
启动新 provider 实例（新 PID）→ 注册 0x2000 → 读 RPMB → 5 秒内提交 token。

## 7. 调试记录与工具

- `scripts/build.sh --test` 构建 `build/test_auth`（基于 `src/uke-pogo-auth/src/test_auth.cpp`）：
  直接加载 TA、打印 GEN/VERIFY 测试结果，用于验证 RPMB listener 和密钥一致性。
  用法：`build/test_auth UID_HEX [META_HEX] [CHALLENGE_HEX] [DEVAUTH_MBN]`；
  运行前需先停止 `uke-pogo-auth.service`（诊断工具也会注册 service 0x2000）。
- `bridge_health`：查看 `attached / frames / bad_frames / io_errors /
  auth_token_delivered`。
- `journalctl -u uke-pogo-auth.service`：查看 `[rpmb] registered listener 0x2000`、
  `[rpmb] cmd=0x102 read ...`、`[ta] invoke=... status=... len=16` 等元数据日志。
- `sudo evtest /dev/input/eventX`：确认键盘 `EV_KEY` 与触控板 `ABS_MT_*` 事件。
- 内核调试（可选）：`ftrace` kprobe 可挂 `uke_nano_cmd` / `uke_nano_drain` 观察
  I2C 帧；注意本机内核未开 BTF，bpftrace kretprobe 不可用。
- TA 反汇编：从 `modem_a` 拼接得到 ELF64 TA 镜像后，对代码段反汇编可定位
  `0x2020`/`0x200b`、`0x4838`/`0x21d4`/`0x6208`/`0x4fbc` 等函数（命令入口表
  位于虚地址 `0x14030` 附近）。

## 8. 上游依赖与版本 pin

`scripts/fetch-deps.sh` 固定下载并验证：

| 名称 | commit | sha256 (tarball) | 用途 |
| --- | --- | --- | --- |
| `qualcomm/minkipc` | `5e3c6951d13162a262ea65ea8e8351228f092b58` | `2da103029796465773fa77746cf10799ff1fb43c62ba8dbb1efc51b62e3dd36f` | libminkadaptor、supplicant、librpmbservice 参考/源码 |
| `qualcomm/quic-teec` | `736419e25a2036aac3292a10a93e394a90750ca3` | `887ace80e98c0dc67163a44fdd280c9a9cf0e46a9671ebf33643def261fc405a` | libqcomtee 对象层 |
| `laurencelundblade/QCBOR` | `d80c5c3f6ed0235993b7f4ca6528ee3c0c5d29d5` | `93fa4b2e56a2fe5af32be5e3c05a95d4563daea4b127023d6f77beb2274bf6ae` | CBOR 凭据编码 |

构建时应用可选补丁
`patches/0001-qcomtee-refuse-credential-encoding-errors.patch`（修复
`QCBOREncode_Finish` 非容量错误时误发布未初始化凭据缓冲）。

本仓库不包含上游源码副本，下载后位于 `vendor/`（`.gitignore` 忽略）。

## 9. 已知非阻塞项

- 缺少 QTEE fs listener（service `0xa`）：TA 返回 `0xaa00000d`，但 token 已生成
  且 MCU 接受；若后续实现 minkipc `libfsservice`，可消除该状态并让 TA 持久化
  uid 列表。
- `RPMB_WARN: Wakelock unavailable`：内核无 `/sys/power/wake_lock`，仅提示日志，
  不影响功能。
- 当前只在 Fedora 45 + 7.3.5-47 + UFS RPMB 设备上实测；其他内核或存储版本需
  自行调整。

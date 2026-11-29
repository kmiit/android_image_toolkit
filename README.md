# ait
Android Image Toolkit
`ait` 是一个 Rust 编写的 Android 镜像工具集合。一个二进制提供多个子命令，可用 Cargo feature 按需裁剪。运行时无需 Python、AOSP 工具或外部压缩程序。

## 构建

默认构建需要 Rust 1.100 或更新版本、C 工具链、Bison 和 Flex。启用 `dtb` 时，DTC 和 `fdtoverlay` 会用目标平台的 C 编译器构建并内嵌，随 `ait` 一起分发。

```sh
git submodule update --init --recursive
cargo build --release --locked
./target/release/ait tools

# 只构建 boot 和 sparse 工具
cargo build --release --locked --no-default-features --features boot,sparse
```

默认构建包含下表的全部工具。每个 feature 都可以单独选择。启用 `ramdisk` 会同时启用 `compression`。

### Linux x86_64 和 aarch64

两种架构都可在目标机器上直接运行上面的构建命令。从 x86_64 交叉编译 Linux aarch64 时，需要安装 `aarch64-linux-gnu-gcc` 工具链和目标 glibc 开发文件。

```sh
rustup target add aarch64-unknown-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  cargo build --release --locked --target aarch64-unknown-linux-gnu
```

静态版本使用 `x86_64-unknown-linux-musl` 或 `aarch64-unknown-linux-musl`。在对应架构的 Linux 上安装 `musl-tools` 并用目标 `musl-gcc` 构建。

```sh
rustup target add x86_64-unknown-linux-musl
TARGET_CC=musl-gcc TARGET_AR=ar RUSTFLAGS='-C target-feature=+crt-static' \
  cargo build --release --locked --target x86_64-unknown-linux-musl
```

### macOS x86_64 和 arm64

安装 Xcode Command Line Tools，并将 Homebrew 的 Bison 和 Flex 加入 `PATH`。Intel Mac 使用 `x86_64-apple-darwin`，Apple Silicon 使用 `aarch64-apple-darwin`。

```sh
brew install bison flex
export PATH="$(brew --prefix bison)/bin:$(brew --prefix flex)/bin:$PATH"
cargo build --release --locked
```

### Android arm64

Android 使用独立的 `aarch64-linux-android` 目标，构建最低 API 为 24（Android 7.0）。安装 Android NDK 后，将 `ANDROID_NDK_HOME` 指向 NDK 根目录。脚本支持 Linux x86_64 和 macOS 构建主机。

```sh
rustup target add aarch64-linux-android
ANDROID_NDK_HOME=/path/to/android-ndk-r28c bash scripts/build-android.sh
# 也可追加 --no-default-features --features boot,ramdisk

adb push target/aarch64-linux-android/release/ait /data/local/tmp/ait
adb shell 'chmod 755 /data/local/tmp/ait && /data/local/tmp/ait tools'
```

ADB shell 默认使用 `/data/local/tmp`，Termux 使用其 `TMPDIR`。`dtb compile`、`decompile` 和 `apply` 需要 `TMPDIR` 指向可执行的目录，内嵌工具会在该目录下临时运行。

本地构建静态 Android 版本时，给构建脚本设置 `RUSTFLAGS='-C target-feature=+crt-static'` 和 `CARGO_TARGET_DIR=target/android-static`。

### Windows x86_64

Windows 可使用 Rust 的 `x86_64-pc-windows-gnu` 目标构建默认功能。`dtb` 需要 MinGW C 编译器和 `windres`。

```sh
cargo build --release --locked --target x86_64-pc-windows-gnu
```

GitHub Actions 为 Linux x86_64/aarch64 提供 glibc 和静态 musl 产物，为 Android arm64 提供动态和静态产物。Android job 直接下载并校验官方 NDK。Linux 和 macOS 的测试在各架构的原生 runner 上运行。macOS 和 Windows 产物依赖各自的系统库。每份产物包只包含一个 `ait` 或 `ait.exe`。

| Cargo feature | 子命令 | 支持范围 |
| --- | --- | --- |
| `dump` | `dump` | 从本地固件归档、镜像或目录自动提取分区和文件 |
| `boot` | `info`、`unpack`、`repack`、`create-init-boot` | AOSP boot header v0–v4、recovery、vendor_boot v3/v4，以及 ramdisk-only 的 init_boot v4 |
| `ramdisk` | `info`、`unpack`、`pack` | CPIO newc / crc 读取、newc 写入、压缩检测、符号链接、硬链接及 Android 文件元数据 |
| `compression` | `info`、`compress`、`decompress` | gzip、LZ4 frame、Android legacy LZ4、XZ |
| `sparse` | `info`、`to-raw`、`from-raw` | Android sparse v1 与 raw 双向转换、CRC32 校验 |
| `dtbo` | `dtb info`、`extract`、`unpack`、`repack` | Android DT 表 v0–v2，`dtbo` 也是同一入口的别名 |
| `avb` | `info`、`extract`、`strip`、`add-hash-footer` | AVB footer、内嵌或独立 VBMeta、无签名 hash footer 生成 |
| `payload` | `list`、`extract` | 本地 `payload.bin`、OTA ZIP、HTTP(S)；支持选择分区和增量 OTA |
| `payload-pack` | `payload pack` | 从 raw 分区生成未签名的全量、增量 payload 或 A/B OTA ZIP；包含 `payload` |
| `super` | `info`、`extract` | Android 动态分区，读取 raw、sparse 和仅含元数据的 super 镜像 |
| `sdat` | `unpack` | 全量块级 OTA，支持 transfer list v1–v4 和 raw、Brotli、XZ 数据 |
| `erofs` | `unpack`、`pack` | EROFS raw 镜像，保留扩展属性，支持 LZ4HC 打包 |
| `ext4` | `unpack`、`pack` | ext4 raw 镜像，保留扩展属性和硬链接 |
| `dtb` | `info`、`extract`、`unpack`、`repack`、`compile`、`decompile`、`apply` | 裸 FDT 与拼接 DTB，DTS/DTSI 转换和按顺序合并 overlay |

解析和编解码复用 `abootimg-oxide`、`hadris-cpio-raw`、`lp-sparse-rs`、`flate2`、`lz4_flex`、`lzma-rust2` 等 Rust 库。

## 提取整套固件

```sh
ait dump ota.zip dump-out --threads 4
ait dump super.img super-out --slot 0
ait dump ota-incremental.zip updated --source-dir old-images
ait dump extracted-firmware/ dump-out --portable
```

`dump` 按文件内容识别 ZIP、TAR、gzip/LZ4/XZ、payload、super、Android sparse、ext4、EROFS、boot、ramdisk 和 DTB/DTBO，也会匹配目录中的 `*.transfer.list` 与 `*.new.dat[.br|.xz]`。它提取全部分区，保留原条目和生成的镜像，并在每个展开的嵌套文件旁建立 `<文件名>.dump/`。例如 OTA ZIP 里的 `payload.bin` 会展开到 `dump-out/payload.bin.dump/`，其中 `system.img` 的文件位于 `system.img.dump/root/`。

boot 镜像的内核段保存在 `boot.img.dump/kernel`。内核模块保留在各分区或 ramdisk 的原路径下，例如 `vendor_dlkm.img.dump/root/lib/modules/`。独立 DTB 段和 DTBO 表生成可回包的 `dtb.N`、`dtbo.N` 条目。附加在内核段里的 DTB 随原始 `kernel` 保存。

设备树工作区也会在 `dtb/` 导出解码后的 `.dtb`。启用 `dtb` feature 时，文件名按 DumprX 的 `01_dtbdump_<model>` 风格编号，`dts/` 会生成同名 `.dts`。命名优先使用根节点的 `model`，其次使用第一个 `compatible`，最后使用纯编号 `01_dtbdump`。例如 `dtb/01_dtbdump_example.dtb` 对应 `dts/01_dtbdump_example.dts`。仅启用 `dtbo` 时，解码后的 `.dtb` 使用纯编号。

命名的 `.dtb` 按 FDT 头的 `totalsize` 写出，自动剔除条目外的填充。带 AVB footer 的裸 DTB 镜像按 footer 的 `original_size` 限定解析范围。DTBO 镜像按表条目的偏移和长度读取，分区尾部的填充、VBMeta 和 AVB footer 都在导出范围之外。用于回包的裸 `dtb.N` 保留原始数据范围内的零填充。

每次 `ait dump` 完成提取后自动生成 `all_files.txt` 和 `all_files.sha256`，涵盖同次导出的 DTB 和 DTS。路径清单按相对路径排序，列出普通文件和符号链接。SHA-256 清单记录普通文件的校验值。路径中的反斜杠、换行和回车按 GNU 校验清单格式转义。若输入已有同名文件，新清单会写入 `.ait-manifests/` 或带编号的子目录。

`dump` 默认使用可用 CPU 数量的工作线程，可通过 `--threads N` 限制分区和 EROFS 提取以及 SHA-256 文件校验的并发。

```sh
cd dump-out
sha256sum -c all_files.sha256
```

`dump` 使用当前构建中已启用的镜像后端。目录或归档中的普通文件、APK/APEX 和未知格式会原样保留。ZIP/TAR 及目录输入中的符号链接会写成包含目标路径的文件。`.tar.md5` 按 TAR 读取。拆分的 super 和厂商专有封装需要先转换成受支持的输入格式。

## 修改 boot 或 init_boot 镜像里的 ramdisk

```sh
ait boot info init_boot.img
ait boot unpack init_boot.img split
ait ramdisk unpack split/ramdisk ramdisk-work

# 编辑 ramdisk-work/root 下的文件
ait ramdisk pack ramdisk-work split/ramdisk.new
mv split/ramdisk.new split/ramdisk
ait boot repack split init_boot-new.img
```

`ramdisk unpack` 将文件放在 `root/`，将 UID、GID 和权限写入 `fs_config`。修改权限或所有者时直接编辑 `fs_config`。`metadata.json` 保存压缩格式、文件类型、时间戳和设备号等归档信息。要移除设备节点等特殊条目，从 `metadata.json` 删除对应条目。归档路径须为 UTF-8。重复的目录记录合并为一个目录，以最后一条记录为准。其他条目须使用唯一路径。

`ramdisk`、`ext4` 和 `erofs` 在 Windows 上默认使用可移植工作区，Unix 上可用 `unpack --portable` 生成同样的布局。软链接作为包含目标路径的普通文件，打包时按元数据还原。硬链接的文件内容分开存储，`metadata.json` 中的 `hardlinks` 记录同一 inode 的路径组。需要解除硬链接时，在元数据里删掉要独立的路径关联。解包到 Windows 的路径需要可由宿主文件系统表示。

`ramdisk pack` 默认沿用解包时检测到的压缩格式，可用 `--format` 覆盖。也可以直接从普通目录打包，例如 `ait ramdisk pack ./root ramdisk.cpio --tree --format raw`。

有现成的 ramdisk 时可直接创建无签名的 init_boot v4。原始 ramdisk 字节会写入镜像，可独立使用 `ramdisk pack` 选择压缩格式。

```sh
ait boot create-init-boot ramdisk.cpio.gz init_boot.img --os-version 16.0.0 --os-patch-level 2026-11
```

对于分片的 `vendor_boot` v4，编辑 `vendor_ramdisk_00`、`vendor_ramdisk_01` 等对应分片。重打包会更新分片大小及偏移。需要修改内核命令行时使用 `ait boot repack split boot-new.img --cmdline 'console=ttyS0'`。旧版 boot 和 vendor_boot 还支持 `--board`。

## AVB footer

`boot info` 会显示 AVB footer 的原始镜像大小、VBMeta 位置、签名算法和 hash 描述符。`boot unpack` 单独提取 `avb_footer.bin` 和 `vbmeta.img`，略过分区补齐空间。

如需保留原 AVB 数据，向 `boot repack` 提供原始镜像。工具会比较重建后的整个原始载荷，确认字节完全一致后再复制原 AVB 数据。此操作也保留原 boot v4 签名。

```sh
ait boot unpack boot.img boot-work
ait boot repack boot-work boot-copied.img --preserve-avb boot.img
ait avb info boot-copied.img
```

普通 `boot repack` 输出无签名镜像。可以为编辑后的镜像添加新的 hash footer。下面的命令生成 `NONE` 签名算法的 VBMeta，供需要正式签名的流程用自己的密钥继续处理。

```sh
ait avb add-hash-footer boot-new.img boot-footer.img --partition-name boot
ait avb strip boot-footer.img boot-raw.img
ait avb extract boot-footer.img avb-work
ait avb info avb-work/vbmeta.img
```

生成时可用 `--partition-size` 指定分区字节大小，默认按 AOSP 动态分区大小规则分配。可用 `--hash-algorithm sha512` 切换哈希算法，或用 `--salt` 固定十六进制盐值。输入已有 footer 时，命令会根据其中记录的原始镜像大小截取载荷，再添加新的 AVB 数据。独立 AVB 命令接收 raw 镜像，sparse 输入可先用 `sparse to-raw` 转换。

## Sparse 和 DTBO

```sh
ait sparse to-raw system.simg system.raw
ait sparse from-raw system.raw system-new.simg --crc
ait dtb unpack dtbo.img dtbo-work
ait dtb repack dtbo-work dtbo-new.img
```

Sparse 编码默认使用 4096 字节块，raw 输入长度必须为块大小的整数倍。DTBO 工作目录中的 `dtbo.N` 是原始条目载荷。如果替换带压缩标记的条目，替换文件须使用相同的压缩格式。

## 设备树

```sh
ait dtb compile board.dts board.dtb --symbols -i include/
ait dtb compile overlay.dts overlay.dtbo --symbols
ait dtb apply board.dtb board-merged.dtb overlay.dtbo
ait dtb apply dtb.img board-merged.dtb 'dtbo.img#1' --base-entry 2
ait dtb decompile board.dtb board.decoded.dts --sort
ait dtb decompile dtb.img third.dts --entry 2
ait dtb decompile dtbo.img first-entry.dts --entry 0
ait dtb extract dtbo.img 0 first-entry.dtbo
ait dtb unpack dtb.img dtb-work
ait dtb repack dtb-work dtb-new.img
```

`dtb info` 自动识别裸 FDT、拼接 FDT 和 Android DT 表。拼接镜像解包后按顺序生成 `dtb.N`，重打包会保留各条目原有的零填充。`extract` 默认解码表条目的 zlib、gzip 或 LZ4 压缩，可用 `--raw` 读取原始条目。处理多条目输入时，用从零开始的索引选择条目。`decompile` 使用 `--entry`，`apply` 使用 `--base-entry` 和 `'覆盖镜像#索引'`。

`apply`（别名 `merge`）按参数顺序叠加 overlay，输出所选基树合并后的一个 DTB。要更新拼接镜像，先解包，用合并结果替换对应的 `dtb.N`，再重打包。合并 Android DT 表的条目时同时启用 `dtb,dtbo` feature。

`dtb` 从固定版本的 `third_party/dtc` Git 子模块构建 DTC 和 `fdtoverlay`，构建时需要 C 编译器、Bison 和 Flex。运行时从私有临时目录调用内嵌程序。支持 DTC 原生的 `/include/` 与 `/incbin/`。使用 C `#include` 或宏的内核 DTS 须先用相应源码树的预处理配置展开。反编译保留设备树内容，原源码的注释和格式无法从 DTB 恢复。

## OTA payload

```sh
ait payload list ota.zip
ait payload extract payload.bin images --partition boot,init_boot
ait payload extract 'https://example.com/ota.zip' remote-images --partition vendor_boot
ait payload extract incremental.zip updated-images --partition system --source-dir old-images
ait payload pack custom.bin --partition boot=boot.img --partition vendor_boot=vendor_boot.img
ait payload pack delta.bin --source-dir old-images --partition boot=new-images/boot.img
ait payload pack delta.zip --source-dir old-images --partition boot=new-images/boot.img --ota-metadata ota.txt
```

省略 `--partition` 会提取全部分区。提取时复用 `unpayload` 校验清单提供的 SHA-256。远程服务器需支持 HTTP Range。OTA ZIP 中以 `Stored` 保存的 `payload.bin` 可以按需读取分区数据，压缩条目会先解压到临时文件。

提取默认使用可用 CPU 数量的工作线程。`--threads N` 限制分区和分区内操作共享的线程池。

打包输入须为 4096 字节对齐的 raw 分区镜像。传入 `--source-dir` 时从该目录读取同名旧分区，增量 payload 用 `SOURCE_COPY` 引用同位置的相同块，变化块使用 `REPLACE`。清单记录新旧分区 SHA-256 及操作校验值。

`--ota-metadata ota.txt` 生成 A/B OTA ZIP，包含 `payload.bin`、payload 校验属性和 ZIP 流式读取所需的偏移。文本使用 Android OTA 的 `KEY=VALUE` 格式，至少填写 `ota-type=AB`、`pre-device`、`post-build`、`post-build-incremental` 和 `post-timestamp`。增量 ZIP 还要填写 `pre-build` 和 `pre-build-incremental`。输出为未签名制品，正式发布须使用对应设备的 payload 签名和 OTA 签名流程，并在签名时重新生成受影响的校验和偏移。

动态分区 ROM 可用 `--dynamic-partitions META/dynamic_partitions_info.txt` 读取目标构建的分区组和大小。打包时为组内每个分区传入目标镜像。支持普通动态分区和未压缩的 Virtual A/B 快照。

## 动态分区与旧版 OTA

```sh
ait super info super.img
ait super extract super.img partitions --slot 0 --partition system_a,vendor_a --threads 4
ait sdat unpack system.transfer.list system.new.dat.br system.img
```

`super` 复用 `liblp-rs` 解析元数据，支持从单个块设备的 raw 或 sparse 镜像按名称提取分区。使用 `info` 查看所选槽位中的分区名称和 `super_empty.img` 布局。省略 `--partition` 会提取全部分区。多个分区默认并行提取，`--threads N` 控制最多同时提取几个分区。

`sdat` 接收全量 OTA 中成对的 transfer list 和数据文件。默认按扩展名识别 `.br` 和 `.xz`，也可以用 `--format raw|brotli|xz` 指定。增量 block OTA 需要原始分区以及补丁数据。

对照 DumprX 的提取分支，后续可接入 Samsung Odin `tar.md5`、Qualcomm QFIL `rawprogram.xml`、Huawei `UPDATE.APP` 和 Unisoc `PAC`。DumprX 还支持 LG `KDZ`、Sony `SIN` 及部分 OPlus 容器。 [DumprX](https://github.com/DumprX/DumprX)

## ext4 和 EROFS 文件系统镜像

```sh
ait erofs unpack system.img system-work --mount-point /system
# 编辑 system-work/root 下的文件，再重新打包
ait erofs pack system-work system-new.img --lz4hc
ait ext4 unpack vendor.img vendor-work --mount-point /vendor
ait ext4 pack vendor-work vendor-new.img
```

`erofs unpack` 默认按文件并行提取，工作线程数取可用 CPU 数量。可用 `--threads N` 调整并发，`dump --threads N` 也会传递给 EROFS 后端。

`fs_config` 保存每个路径的 UID、GID、权限和可转换的 Linux capabilities。`file_contexts` 保存 SELinux 标签，并用节点类型和转义后的路径匹配。重新打包时会自动读取这两个文件，编辑规则即可修改已有条目的权限和标签。`unpack --mount-point` 指定输出规则里的路径前缀，默认为 `/`，打包时沿用工作区记录的前缀。

`metadata.json` 保存卷信息、文件类型、时间戳、设备号、硬链接和剩余的扩展属性，也保留原始 SELinux 标签的末尾 NUL 状态。路径含空白、`#` 或以 `*` 结尾时，因 `fs_config` 无法无歧义地表示该路径，权限和所有者继续保存在 `metadata.json`。打包会回读镜像核对 SELinux 标签的原始字节。旧版仅含 `metadata.json` 的工作区可直接打包。

新增条目优先应用工作区里的文本规则。没有匹配项时可用 `--fs-config` 和 `--file-contexts` 指定外部默认规则。无规则时 UID/GID 默认为 `0:0`，目录和可执行文件为 `0755`，普通文件为 `0644`，软链接为 `0777`。ext4 和 EROFS 的新增路径默认继承最近的父目录标签。

```sh
ait erofs pack vendor-work vendor-new.img --lz4hc --mount-point /vendor \
  --fs-config vendor_filesystem_config.txt --file-contexts vendor_file_contexts \
  --metadata-overrides overrides.json
```

`fs_config` 使用 Android 的 `路径 UID GID 八进制权限 [capabilities=0x掩码]` 格式，根目录的路径列留空。AIT 也允许在路径末尾用 `*` 匹配前缀。`--file-contexts` 可以重复传入，精确路径优先，其他规则按提供顺序从后向前匹配。`<<none>>` 表示清除标签。打包时的 `--mount-point` 指定外部规则的匹配前缀。

`--metadata-overrides` 可最后覆盖指定的新旧条目。例如把以下内容保存为 `overrides.json`。键是工作区内的相对路径，空字符串表示根目录，`selabel` 设为空字符串会清除标签。

```json
{
  "bin/my-tool": {
    "mode": "0750",
    "uid": 0,
    "gid": 2000,
    "selabel": "u:object_r:vendor_file:s0"
  }
}
```

`ramdisk pack` 同样支持权限和所有者规则。CPIO newc 的权限、UID/GID 和设备号直接写入归档，SELinux 标签由 Android 启动时的策略设置。

两个工具都接收 raw 镜像。对于 Android sparse 镜像，先执行 `sparse to-raw`。ext4 打包默认沿用原文件系统大小，可用 `--size` 指定字节数，输出为重新创建的无日志 ext4 文件系统。文件路径及扩展属性名称须为 UTF-8，EROFS 打包时符号链接目标也须为 UTF-8。

输出文件和解包目录必须使用新路径。用 `ait <工具> --help` 查看参数。

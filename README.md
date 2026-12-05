# Android Image Toolkit

`ait` 是一个用 Rust 编写的 Android 固件与镜像工具集。一个二进制提供固件提取、镜像解包与重打包、设备树编译与合并等功能，可用 Cargo feature 按需裁剪。

## 安装与构建

从 GitHub Releases 或 GitHub Actions 的构建产物中下载对应平台的压缩包。Linux x86_64 和 aarch64 提供 glibc 与静态 musl 版本，Android arm64 提供动态与静态版本，另有 macOS x86_64、arm64 和 Windows x86_64 版本。解压后运行 `ait tools` 查看已编入的工具。 [GitHub Releases](https://github.com/kmiit/android_image_toolkit/releases) · [GitHub Actions](https://github.com/kmiit/android_image_toolkit/actions/workflows/build.yml)

推送 `v*` 版本标签后，CI 在构建和 Clippy 通过时发布 GitHub Release，并附上各平台压缩包和 `ait-source.tar.gz`。`v1.2.3-rc.1` 这类标签会发成预发布版本。

交互终端在 stderr 最后一行显示已完成步骤数、已发现步骤总数、总用时和当前处理的文件、分区或阶段。并行任务的详细进度显示在上方，完成记录向上滚动。递归 dump 发现新步骤时会增加总数。payload 写入进度从收到分区的首个进度事件开始显示，计时包含排队时间。最终校验完成后才更新其字节数。重定向 stderr、使用 `TERM=dumb` 或运行输出查询结果的命令时，进度使用纯文本。全局 `--no-progress` 可关闭进度输出。

源码构建需要 Rust 1.100 或更新版本。默认启用的 `dtb` 会使用 C 工具链、Bison 和 Flex 构建并内嵌 `dtc` 与 `fdtoverlay`。

从 Git 克隆后先执行 `git submodule update --init --recursive`。CI 的 `ait-source` 源码包已包含子模块和依赖，构建时可加 `--offline`。

```sh
cargo build --release --locked
./target/release/ait tools

# 只构建 boot 和 sparse
cargo build --release --locked --no-default-features --features boot,sparse
```

macOS 需安装 Xcode Command Line Tools，并将 Homebrew 的 Bison 和 Flex 加入 `PATH`。Windows 使用 `x86_64-pc-windows-gnu` 目标及带 `windres` 的 MinGW 工具链。其他目标的构建和静态链接参数见 CI 配置。 [构建配置](.github/workflows/build.yml)

Android arm64 构建使用 Android NDK，最低支持 API 24（Android 7.0）。

```sh
rustup target add aarch64-linux-android
ANDROID_NDK_HOME=/path/to/android-ndk bash scripts/build-android.sh
```

Android 上运行 `dtb compile`、`decompile` 或 `apply` 时，内嵌工具需要可执行的临时目录。ADB shell 默认使用 `/data/local/tmp`，也可用 `TMPDIR` 指定。

## 在 Rust 项目中使用

同一个 Cargo 包提供 `ait` 库，和 CLI 使用相同的 feature。仅构建库可运行 `cargo build --lib`。其他项目可通过 Cargo 依赖按需启用工具。

```toml
[dependencies]
ait = { path = "../ait", default-features = false, features = ["sparse"] }
```

```rust
fn main() -> Result<(), Box<dyn std::error::Error>> {
    ait::sparse::run(ait::sparse::Command::FromRaw {
        image: "system.img".into(),
        output: "system.sparse.img".into(),
        block_size: 4096,
        crc: true,
    })?;
    Ok(())
}
```

各工具提供类型化的操作接口，整包提取可用 `ait::dump::Args::new(input, output).run()`。`info`、`list` 等查看命令将报告写入标准输出。

## 工具

默认构建包含下表全部工具。运行 `ait <工具> --help` 或 `ait <工具> <操作> --help` 查看参数。镜像和解包目录的输出均需使用新路径。

| Cargo feature | 命令 | 功能 |
| --- | --- | --- |
| `dump` | `dump`、`unpack` | 解包固件归档，或递归提取镜像、生成文件清单和 SHA-256 |
| `archive-7z` | `dump`、`unpack` | 解包单卷、未加密的 7z，包括 solid 归档 |
| `boot` | `boot` | 解包和重打包 boot、recovery、vendor_boot、init_boot，创建 init_boot v4 |
| `ramdisk` | `ramdisk` | 解包和打包 CPIO ramdisk，含压缩及 Android 文件元数据 |
| `compression` | `compression` | gzip、LZ4 frame、Android legacy LZ4、XZ、Brotli、Zstd 压缩和解压 |
| `sparse` | `sparse` | Android sparse 与 raw 双向转换，合并 sparse 分片 |
| `dtb` | `dtb`（别名 `dtbo`） | 裸或拼接的 DTB、Android DT 表、DTS 编译、反编译及 overlay 合并 |
| `avb` | `avb`、`avbctl` | 检查、生成、校验和签名 AVB 元数据，查询和修改 VBMeta 校验模式 |
| `payload`、`payload-pack` | `payload` | 从本地或远程全量、增量 OTA 提取分区。启用 `payload-pack` 可生成未签名 payload 或 A/B OTA ZIP |
| `payload-sign` | `payload sign`、`payload sign-ota`、`payload pack` | 签名 A/B payload 和供 recovery 验证的 OTA ZIP |
| `super` | `super` | 检查、提取和打包单块设备的 raw 或 sparse super 镜像 |
| `sdat` | `sdat` | 在 raw 镜像与全量块级 OTA 的 transfer list 和 new.dat 之间转换 |
| `ext4`、`erofs` | `ext4`、`erofs` | 解包和打包 raw 文件系统镜像，支持 Android 文件元数据 |
| `ext4` 或 `erofs` | `list`、`extract-file` | 查看已启用的文件系统，并按路径提取普通文件 |
| `http` | `dump`、`unpack`、`list`、`extract-file`、`payload extract`、`super extract`、`meta` | 支持 HTTP(S) 输入 |
| `meta` | `meta` | 以 JSON 输出 ROM 版本、构建日期、安全补丁和可识别的内核版本 |

## 常用操作

### 提取整套固件

```sh
ait dump ota.zip dump-out
(cd dump-out && sha256sum -c all_files.sha256)
ait unpack fastboot-rom.tgz unpacked-rom
ait dump fastboot-rom.tgz rom-dump
ait dump extracted-rom/images image-dump
```

`dump` 支持 ZIP、TAR（含 `.tar.md5`）、7z、OTA payload、super 及已启用的镜像格式。它保留原始文件，并用分区名命名 `.img` 和 `.simg` 镜像的工作区，例如将 `system.img` 展开到 `system/`。名称已被占用时使用 `system.1/`、`system.2/` 等可用目录。嵌套归档展开到 `<文件名>.dump/`。boot 内核保存在 `boot/kernel`，内核模块随分区或 ramdisk 的目录树导出。启用 `dtb` 时，独立设备树会导出成同名的 `dtb/01_dtbdump_<model>.dtb` 和 `dts/01_dtbdump_<model>.dts`。导出的 DTB 按 FDT 头记录的长度截取，省略尾部填充和 AVB 数据。

ext4、EROFS 和 ramdisk 的文件直接写在各自的 dump 目录下，例如 `system/etc/`。重打包元数据保存在 `.ait-metadata/`，目录名冲突时追加编号。对应的 `pack` 命令可直接读取 dump 目录。

目录或归档中的 `super.img_sparsechunk.N` 和 `system.img.sparsechunk.N` 会按数字顺序合并，编号需要从 0 开始且连续。也可以用 `ait sparse merge super.img super.img_sparsechunk.0 super.img_sparsechunk.1` 显式生成 raw 镜像。

`unpack` 和 `dump` 在解包 Odin 的 `.tar.md5` 时校验 TAR 数据的 MD5。

内核段中匹配到的附加 FDT 写入对应的 `kernel.dump/dtb/` 和 `kernel.dump/dts/`。`all_files.txt` 记录导出路径，`all_files.sha256` 记录普通文件的校验值。直接 dump 单个文件系统镜像或 ramdisk 时，清单写入其元数据目录。其他 dump 的清单位于输出根目录，同名文件已存在时使用 `.ait-manifests/` 或带编号的目录。

`unpack` 解开线刷包的归档目录和镜像。`dump` 还会提取其中的分区和文件。两者都直接流式读取 gzip TAR（`.tgz`、`.tar.gz`）和 Zstd TAR（`.tzst`、`.tar.zst`、`.tar.zstd`）。

目录输入保留各镜像的相对路径。输出目录也可以放在输入目录内，例如 `ait dump images images/out`。

### 查看镜像文件列表和提取指定文件

```sh
ait list system.img
ait list ota.zip --partition system,vendor
ait list super.img --slot 0
ait extract-file system.img /etc/build.prop ./build.prop
ait extract-file payload.bin vendor:/etc/vintf/manifest.xml ./manifest.xml
ait extract-file super.img /etc/build.prop ./build.prop --partition system_a
```

`list` 每行输出一个路径，目录以 `/` 结尾。容器中的路径使用 `分区:/路径`，省略 `--partition` 时列出所有受支持分区的文件。列表中的换行、反斜杠和非 UTF-8 字节以转义形式显示，可原样作为 `extract-file` 的路径参数。提取支持普通文件，包括硬链接所引用的内容。

支持 raw 或 Android sparse 的 ext4 和 EROFS，以及 OTA payload、OTA ZIP 和单块设备 super 里的这些文件系统。payload 按需重建所读的数据块。增量包可加 `--source-dir`，super 可加 `--slot`。需要校验整个 payload 分区时使用 `payload extract`。

### 远程固件和 ROM 元信息

```sh
ait dump 'https://example.com/ota.zip' dump-out
ait list 'https://example.com/super.img' --partition system_a
ait extract-file 'https://example.com/ota.zip' vendor:/etc/vintf/manifest.xml ./manifest.xml
ait meta 'https://example.com/ota.zip' --kernel
ait meta system.img
```

启用 `http` 后，`list`、`extract-file` 和 `meta` 可通过 HTTP Range 按需读取远程镜像。服务端忽略 Range 时，AIT 会下载到临时文件再读取。`dump` 和 `unpack` 可直接读取远程归档，`super extract` 和需要本地路径的 dump 格式会先下载。压缩 ZIP 内的 payload 会先解压到临时文件，ZIP 内存储的 payload 可直接按偏移读取。

`meta` 从 OTA ZIP 元数据、payload 清单和 ext4/EROFS 的 Android 属性文件读取已有字段。构建时间戳会同时输出为 UTC 日期，payload 的最大时间戳单列。加 `--kernel` 可扫描 payload 的 boot 分区，单独传入 boot 镜像时会自动扫描。

### 提取指定分区

```sh
ait payload extract incremental.zip partitions --partition boot,system --source-dir old-images
ait super extract super.img logical --slot 0 --partition system_a,vendor_a
```

增量 payload 需要同名的旧版分区镜像。`dump`、`payload extract`、`super extract` 和 `erofs unpack` 默认按可用 CPU 数量并行处理，可用 `--threads N` 限制并发。

`payload pack` 会为较小的压缩块使用 `REPLACE_XZ`。增量打包默认使用 minor version 3，目标设备支持 minor version 4 时可加 `--minor-version 4` 省略全零数据块。

`payload sign` 可为已有的 `payload.bin` 签名或替换签名。`payload sign-ota` 给现有 ZIP 添加 recovery 整包签名，保留其中条目的数据偏移。打包 OTA ZIP 时，`--test-key` 会同时签 payload 和整包。用自己的 RSA 密钥时，`--key FILE` 用于 payload，加上 `--certificate FILE` 还会签整包。测试签名使用 AOSP 的 OTA 测试密钥和证书。 [AOSP OTA 测试密钥](https://android.googlesource.com/platform/build/+/refs/heads/main/target/product/security/)

```sh
ait payload sign payload.bin payload-signed.bin --test-key
ait payload sign-ota update.zip update-signed.zip --test-key
ait payload pack update.zip -p system=system.img --ota-metadata ota.txt --test-key
```

### 打包 super 和 Brotli

```sh
ait super pack super.img --device-size 8589934592 --metadata-slots 3 --virtual-ab \
  --group dynamic_a:8585740288 \
  --partition system_a:dynamic_a=system.img \
  --partition vendor_a:dynamic_a=vendor.img
ait compression compress super.img super.img.br --format brotli
ait sdat pack super.img block-ota
```

`super pack` 按设备实际的 `super` 大小和分组布局生成镜像，接受 raw 分区或使用 4096 字节块的 sparse 分区。加 `--sparse` 生成 sparse 输出。省略分区镜像路径可建立空的分区条目。

`ait super repack stock-super.img edited-super.img -p system_a=system.img` 从模板读取布局，直接复用未替换的分区。使用 `super_empty.img` 时可用 `--images-dir partitions/` 批量读取分区。新镜像的各份 metadata 采用 `--slot` 选定的布局。

独立 `.br` 文件用 `compression decompress` 解压，文件名没有 `.br` 时指定 `--format brotli`。`sdat pack` 接收 4096 字节对齐的 raw 镜像，默认输出 `.new.dat.br`、`.transfer.list` 和空 `.patch.dat`，可用 `sdat unpack` 重建镜像。

### 修改镜像

```sh
ait boot unpack init_boot.img boot-work
ait ramdisk unpack boot-work/ramdisk ramdisk-work
# 编辑 ramdisk-work/root/ 中的文件
ait ramdisk pack ramdisk-work boot-work/ramdisk.new
mv boot-work/ramdisk.new boot-work/ramdisk
ait boot repack boot-work init_boot-new.img

ait erofs unpack system.img system-work --mount-point /system
# 编辑 system-work/root/ 中的文件
ait erofs pack system-work system-new.img --lz4hc
```

文件系统和 ramdisk 工作区使用 `fs_config` 管理所有者和权限。ext4 和 EROFS 还使用 `file_contexts` 管理 SELinux 标签。`metadata.json` 保存其他重打包所需信息。Windows 默认使用可移植工作区，Unix 可通过 `unpack --portable` 生成该布局。处理 sparse 文件系统镜像时，先运行 `ait sparse to-raw`。

`boot repack` 默认生成无签名镜像。原始载荷逐字节匹配时，可用 `--preserve-avb <原镜像>` 复制原 AVB 数据。`avb add-hash-footer` 和 `avb add-hashtree-footer` 默认生成无签名 VBMeta，可继续用 `avb sign` 添加 RSA 签名。Hashtree 生成支持 SHA-256、SHA-512 以及 4096 至 65536 字节的二次幂块大小，FEC 字段为零。

`avb make-vbmeta-image` 可从带 AVB footer 的分区镜像或现有 VBMeta 合成独立的 `vbmeta.img`。同分区的同类型描述符采用最后一份。

```sh
ait avb make-vbmeta-image vbmeta.unsigned.img -i boot.img -i system.img
ait avb sign vbmeta.unsigned.img vbmeta.img --key avb.pem
ait avb verify vbmeta.img --key avb.pem
```

```sh
ait avb add-hash-footer boot-new.img boot-unsigned.img --partition-name boot
ait avb sign boot-unsigned.img boot-signed.img --key private.pem
ait avb verify boot-signed.img --key public.pem
```

`avb sign` 用 RSA 2048、4096 或 8192 位私钥为现有 VBMeta 签名，沿用其中的分区描述符。`avb verify` 校验签名、分区 hash、dm-verity 树和链式 VBMeta，可用 `--partition-dir` 指定引用镜像的位置。Hashtree 校验涵盖数据与树，FEC 校验范围为描述符中的文件边界。

`avb sign`、`avb add-hash-footer` 和 `avb add-hashtree-footer` 可显式使用 `--test-key`，选择 AOSP 默认的 RSA-4096 AVB 开发密钥。用 `--key FILE` 指定自己的密钥，用 `avb verify --test-key` 校验测试签名。Boot、vendor_boot、init_boot 和 recovery 的 raw 分区镜像可生成 hash footer，system、vendor 等文件系统的 raw 分区镜像可生成 Hashtree footer。 [AOSP AVB 测试密钥](https://android.googlesource.com/platform/external/avb/+/refs/heads/main/test/data/testkey_rsa4096.pem)

```sh
ait avb add-hash-footer boot.img boot-signed.img --partition-name boot --test-key
ait avb add-hashtree-footer system.img system-signed.img --partition-name system --test-key
```

同时启用 `boot` 和 `avb` 时，`ait boot sign-gki boot.img boot-gki.img --test-key` 可生成 AOSP `mkbootimg` 格式的 v4 内嵌 GKI 签名。它覆盖 boot 头、内核和 ramdisk。需要分区 AVB 签名时，可接着为 `boot-gki.img` 生成 hash footer。

### 查询和修改 AVB 校验模式

`avbctl` 可以读写 `vbmeta.img`、`vbmeta_system.img`、`vbmeta_vendor.img` 或带 AVB footer 的镜像中的 dm-verity 和 AVB verification 标志。离线修改写到新文件。

```sh
ait avbctl status --image vbmeta.img
ait avbctl set --image vbmeta.img --output vbmeta-edited.img \
  --verity disabled --verification disabled --test-key
ait avbctl enable-verification --image vbmeta-edited.img --output vbmeta-verification.img
```

Android 版省略 `--image` 时直接访问设备的 by-name 块设备。默认选择当前槽位的 `vbmeta`，也可用 `--partition vbmeta_system` 或 `--partition vbmeta_vendor` 指定分区。用 `--slot a`、`--slot b` 或 `--slot none` 指定槽位或无后缀分区。

```sh
ait avbctl status --partition vbmeta_system --slot b
ait avbctl disable-verity --partition vbmeta --slot b
ait avbctl enable-verity --partition vbmeta --slot b
```

分区写入需要块设备权限。设备报告 bootloader 锁定时，写入需要显式指定 `--force`。写入后需通过所选槽位重新启动，命令本身不切槽或重启。编辑时可用 `--key FILE` 或 `--test-key` 同时重签。设备只信任其配置的签名密钥，AOSP 测试密钥仅用于开发。AOSP libavb 要求链式子 VBMeta 的标志为零，整机校验模式应在顶层 `vbmeta` 设置。

### 合并设备树 overlay

```sh
ait dtb compile board.dts board.dtb --symbols
ait dtb apply board.dtb merged.dtb 'dtbo.img#1'
ait dtb decompile merged.dtb merged.dts
```

`dtb apply` 按参数顺序合并 overlay，输出一个 DTB。多条目镜像使用从零开始的索引，基树用 `--base-entry` 选择，overlay 用 `文件名#索引` 选择。内核 DTS 使用的 C 预处理指令需要先按内核源码树的配置展开。

## Credits

- 镜像工具集的设计参考 Android Image Kitchen。递归固件提取和设备树导出命名参考 DumprX。 [Android Image Kitchen](https://github.com/osm0sis/Android-Image-Kitchen) · [DumprX](https://github.com/DumprX/DumprX)
- 对照 sekaiacg 的两个工具测量提取性能，并参考 erofs-tools 实现 EROFS 按文件并行提取。 [erofs-tools](https://github.com/sekaiacg/erofs-tools) · [payload_extract](https://github.com/sekaiacg/payload_extract)
- boot、ramdisk、OTA payload、动态分区和 Android sparse 的格式库。 [abootimg-oxide](https://github.com/axelkar/abootimg-oxide) · [Hadris CPIO](https://github.com/hxyulin/hadris) · [unpayload](https://github.com/kirklin/unpayload) · [lp-rs](https://github.com/QAQTam/lp-rs)
- ext4 和 EROFS 的文件系统后端。 [rust-fs-ext4](https://github.com/antimatter-studios/rust-fs-ext4) · [rust-fs-erofs](https://github.com/antimatter-studios/rust-fs-erofs) · [rust-fs-core](https://github.com/antimatter-studios/rust-fs-core)
- Device Tree Compiler 提供内嵌的 `dtc` 和 `fdtoverlay`，dtoolkit 用于读取 DTB 属性。 [Device Tree Compiler](https://github.com/dgibson/dtc) · [dtoolkit](https://github.com/google/dtoolkit)

## 许可证

AIT 按 GNU GPL 3.0 或更新版本发布（`GPL-3.0-or-later`）。 [许可证全文](LICENSE)

内嵌的 `dtc` 和 `fdtoverlay` 由上游按 `GPL-2.0-or-later` 提供，`libfdt` 按 `GPL-2.0-or-later OR BSD-2-Clause` 提供。其他依赖沿用各自的许可证。CI 的同一次运行提供包含 DTC 和固定依赖版本的 `ait-source` 源码包。 [DTC 许可说明](https://github.com/dgibson/dtc/blob/v1.8.1/README.license)

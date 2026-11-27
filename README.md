# ait
Android Image Toolkit
`ait` 是一个 Rust 编写的 Android 镜像工具集合。一个二进制提供多个子命令，可用 Cargo feature 按需裁剪。运行时无需 Python、AOSP 工具或外部压缩程序。

## 构建

```sh
cargo build --release --locked
./target/release/ait tools

# 只构建 boot 和 sparse 工具
cargo build --release --locked --no-default-features --features boot,sparse
```

默认构建包含下表的全部工具。每个 feature 都可以单独选择。启用 `ramdisk` 会同时启用 `compression`，并要求 Unix 主机。

| Cargo feature | 子命令 | 支持范围 |
| --- | --- | --- |
| `boot` | `info`、`unpack`、`repack` | AOSP boot header v0–v4（含 recovery、init_boot）、vendor_boot v3/v4（含 v4 ramdisk 分片和 bootconfig） |
| `ramdisk` | `info`、`unpack`、`pack` | CPIO newc / crc 读取、newc 写入、压缩检测、符号链接、硬链接及 Android 文件元数据 |
| `compression` | `info`、`compress`、`decompress` | gzip、LZ4 frame、Android legacy LZ4、XZ |
| `sparse` | `info`、`to-raw`、`from-raw` | Android sparse v1 与 raw 双向转换、CRC32 校验 |
| `dtbo` | `info`、`unpack`、`repack` | Android DTB/DTBO 表 v0–v2，保留条目 ID、版本、自定义字段、压缩标记和载荷 |

解析和编解码复用 `abootimg-oxide`、`hadris-cpio-raw`、`lp-sparse-rs`、`flate2`、`lz4_flex`、`lzma-rust2` 等 Rust 库。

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

`ramdisk unpack` 将文件放在 `root/`，将 UID、GID、mode、mtime 和设备号保存在 `metadata.json`。修改归档权限或所有者时编辑该文件。设备节点等特殊条目只记录在元数据中，从中删除对应条目即可移除。归档路径须为 UTF-8。同一工作目录中的路径须唯一。

`ramdisk pack` 默认沿用解包时检测到的压缩格式，可用 `--format` 覆盖。也可以直接从普通目录打包，例如 `ait ramdisk pack ./root ramdisk.cpio --tree --format raw`。

对于分片的 `vendor_boot` v4，编辑 `vendor_ramdisk_00`、`vendor_ramdisk_01` 等对应分片。重打包会更新分片大小及偏移。需要修改内核命令行时使用 `ait boot repack split boot-new.img --cmdline 'console=ttyS0'`。旧版 boot 和 vendor_boot 还支持 `--board`。

重打包生成未签名的 boot 镜像。原有 boot v4 签名和镜像尾部的 AVB 数据只供拆包检查。需要签名的设备须按其镜像验证方案重新签名。

## Sparse 和 DTBO

```sh
ait sparse to-raw system.simg system.raw
ait sparse from-raw system.raw system-new.simg --crc
ait dtbo unpack dtbo.img dtbo-work
ait dtbo repack dtbo-work dtbo-new.img
```

Sparse 编码默认使用 4096 字节块，raw 输入长度必须为块大小的整数倍。DTBO 工作目录中的 `dtbo.N` 是原始条目载荷。如果替换带压缩标记的条目，替换文件须使用相同的压缩格式。

输出文件和解包目录必须使用新路径。用 `ait <工具> --help` 查看参数。

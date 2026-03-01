# AES Encryptor

中文 | [English](#english)

一个基于 Windows C/C++（MSVC）的高性能文件加密/解密工具，提供图形界面、文件夹递归处理、拖拽导入与自适应压缩。

## 特性

- AES-256-GCM 分块流式加密（默认 4MB/chunk）
- PBKDF2-SHA256 密钥派生（默认 100000 次迭代）
- 完整性认证：分块认证 + 头部认证（V4 格式）
- Nonce counter 方案：每文件随机前缀 + chunk index
- 自适应压缩：仅在压缩后更小时才使用压缩数据
- 拖拽支持：可直接拖入文件或文件夹
- 文件夹递归处理（自动跳过 reparse point，避免循环递归）
- 中英双语 GUI：
  - 启动时自动按系统 UI 语言选择
  - 界面可手动实时切换
- 现代化 Win32 GUI：可拉伸窗口、自适应布局、统一字体与控件主题

## 项目结构

- `src/` 核心实现
  - `aes_crypto.c`: AES/PBKDF2（Windows CNG）
  - `compress.c`: XPRESS + fallback
  - `file_processor.c`: 文件格式、分块加解密、目录处理
  - `gui.c`: Win32 GUI
- `include/` 头文件
- `AES_Encryptor.vcxproj`: Visual Studio 工程

## 构建环境

- Windows 10/11
- Visual Studio 2022（MSVC v143）
- x64 Release（推荐）

## 编译

1. 用 Visual Studio 打开 `AES.sln`
2. 选择配置：`Release | x64`
3. 重新生成解决方案
4. 可执行文件输出在 `build/` 或 VS 配置的输出目录

## 使用说明

1. 启动程序
2. 添加文件/添加文件夹，或直接拖拽文件与文件夹到窗口
3. 输入密码（加密时需确认密码）
4. 选择“加密”或“解密”
5. 处理完成后查看结果提示

输出规则：

- 加密文件默认追加 `.aes`
- 解密文件默认去除 `.aes`

## 安全说明

- 当前格式版本为 **V4 only**（不再兼容旧版本）
- 使用 AES-GCM 认证加密，篡改将导致认证失败
- 密码安全性决定抗暴力破解能力，请使用高强度密码
- 本项目不替代企业级密钥管理系统（KMS/HSM）

## 性能说明

- 针对大文件采用分块流式处理，内存占用稳定
- 压缩为“自适应”策略：
  - 对视频/已压缩数据通常不会明显变小
  - 对文本/日志/结构化数据通常压缩效果更好

## 常见问题

### 为什么有些文件加密后更大？

加密格式会引入必要的元数据与认证信息；对“本身已压缩”的文件（如视频）通常无法再有效压缩。

### 为什么 ZIP 有时能变小？

ZIP 可能选择不同压缩算法/参数，并且样本差异很大。对高熵数据，任何算法都很难再压缩。

## 开源建议

- 建议补充 `LICENSE`（如 MIT）
- 建议配置 GitHub Actions 做自动构建
- 建议发布 `Security Policy` 与 `Releases`

---

## English

A high-performance file encryption/decryption tool for Windows (C/C++, MSVC), with GUI, recursive folder processing, drag-and-drop input, and adaptive compression.

### Highlights

- Chunked streaming AES-256-GCM (default 4MB/chunk)
- PBKDF2-SHA256 key derivation (default 100000 iterations)
- Integrity/authentication: per-chunk auth + header auth (V4 format)
- Nonce counter design: per-file random prefix + chunk index
- Adaptive compression: compressed payload is used only if smaller
- Drag-and-drop support for files and folders
- Recursive folder processing (reparse points are skipped to avoid loops)
- Bilingual GUI (Chinese/English):
  - Auto-select by system UI language on startup
  - Manual runtime switching in GUI
- Modernized Win32 GUI: resizable window, adaptive layout, unified typography and control theme

### Build

- Windows 10/11
- Visual Studio 2022 (MSVC v143)
- Recommended target: `Release | x64`

### Notes

- Format is **V4 only** (legacy formats are not supported)
- Tampering causes authentication failure by design
- Strong passwords are critical for brute-force resistance


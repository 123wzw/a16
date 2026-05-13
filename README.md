# Linux Security Tool

一个基于 eBPF 的 Linux 桌面安全工具，用于实时监控系统调用。

## 功能特性

- 实时监控 `execve` 系统调用（进程启动）
- 实时监控 `openat` 系统调用（文件访问）
- 美观的 Svelte 前端界面
- 通过 eBPF Perf Buffer 实现高效数据传输
- Tauri 跨平台桌面应用框架

## 技术栈

- **前端**: Svelte + Vite
- **后端**: Rust + Tauri
- **eBPF**: libbpf-rs + libbpf-cargo
- **内核**: Linux 5.8+ (支持 BPF CO-RE)

## 前置要求

### 系统要求
- Linux 操作系统 (内核版本 >= 5.8)
- 内核支持 BPF 和 BPF CO-RE
- root 权限或 CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN 权限

### 依赖安装
```bash
# Ubuntu/Debian
sudo apt install clang llvm libelf-dev build-essential linux-tools-$(uname -r) linux-headers-$(uname -r)

# Fedora/RHEL
sudo dnf install clang llvm elfutils-libelf-devel kernel-devel kernel-tools
```

### Rust 和 Node.js
```bash
# 安装 Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# 安装 Node.js (推荐使用 nvm)
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.39.0/install.sh | bash
nvm install 20
```

## 构建和运行

### 1. 安装依赖
```bash
npm install
```

### 2. 开发模式运行
```bash
# 需要 root 权限
sudo npm run tauri dev
```

### 3. 构建生产版本
```bash
npm run tauri build
```

## 项目结构

```
a16/
├── src/                      # 前端代码 (Svelte)
│   ├── App.svelte           # 主应用组件
│   ├── main.js              # 入口文件
│   └── app.css              # 样式文件
├── src-tauri/               # 后端代码 (Rust + Tauri)
│   ├── src/
│   │   ├── bpf/
│   │   │   ├── syscall_trace.bpf.c  # eBPF 程序
│   │   │   └── mod.rs                    # BPF 模块
│   │   └── main.rs                      # Rust 主程序
│   ├── Cargo.toml           # Rust 依赖配置
│   ├── tauri.conf.json     # Tauri 配置
│   └── build.rs             # 构建脚本 (编译 eBPF)
├── package.json             # Node.js 依赖
└── vite.config.js          # Vite 配置
```

## 使用说明

1. 启动应用后，点击"开始监控"按钮
2. 应用将开始捕获系统调用事件
3. 表格中实时显示：
   - 时间戳
   - PID (进程ID)
   - 进程名
   - 系统调用类型 (execve/openat)
   - 详细信息 (可执行文件路径或文件路径)
4. 点击"停止监控"可以停止捕获
5. 点击"清空列表"可以清除已捕获的事件

## 注意事项

1. **权限要求**: eBPF 程序需要 root 权限运行
2. **内核版本**: 确保内核版本 >= 5.8 并支持 BPF CO-RE
3. **资源使用**: eBPF 程序运行在内核中，资源占用极低
4. **安全性**: 本工具仅用于系统监控和安全审计，请勿用于恶意目的

## 故障排除

### 问题: "No BTF found for kernel"
**解决**: 确保系统安装了内核 BTF 文件
```bash
# Ubuntu/Debian
sudo apt install linux-tools-$(uname -r)

# 或者从 /sys/kernel/btf/vmlinux 读取
ls -la /sys/kernel/btf/
```

### 问题: 编译 eBPF 失败
**解决**: 确保安装了正确版本的 clang 和 llvm
```bash
clang --version
# 推荐 clang >= 12
```

## 许可证

GPL v2 (eBPF 程序需要 GPL 许可证)

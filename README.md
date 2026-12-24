# showservices

`showservices` 是一个 Linux 终端服务面板，用于查看服务器上自行部署的业务服务、运行状态、端口和业务路径。

## 功能

- 自动发现 systemd 服务、Docker 容器、独立进程和 WireGuard 接口
- 按项目分组展示服务，支持查看服务详情
- 显示 active/inactive 状态、TCP/UDP 端口、Unix socket、PID、业务路径和 unit 文件
- 支持 Docker host 网络、容器内部监听端口和端口映射
- 支持同一业务的多个运行实例
- 支持表格输出和 JSON 输出
- 在详情页可进入业务路径、进入 `/proc/<PID>`，或使用 nano 编辑 unit 文件

## 使用方式

```sh
showservices              # 启动交互式 TUI
showservices table        # 输出表格
showservices --json       # 输出 JSON
```

非交互终端会自动使用表格输出。

TUI 按键：

| 按键 | 功能 |
| --- | --- |
| `↑` `↓` / `j` `k` | 移动选择 |
| `Enter` / `l` | 进入项目或打开详情 |
| `r` | 重新扫描 |
| `q` / `Esc` | 返回或退出 |

## 安装方式

适用于 Linux，需要 Python 3。

```sh
cd /root/software/showservices
sh deploy/install.sh
```

安装脚本会创建 `/usr/local/bin/showservices` 命令。使用 root 权限运行可获得更完整的进程和端口信息。

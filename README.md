# https-mon

A Python HTTPS (MITM) proxy that runs on WSL2 Ubuntu and receives the
HTTP(S) proxy traffic of Cursor IDE on Windows 11. It builds on mitmproxy
and offers two modes: `scan` (transparent forwarding that only logs basic
site info) and `proxy` (YAML-rule based inspection, request rewriting, and
local mock responses), plus `cert init` to set up the MITM CA and print
Windows import instructions. Chinese documentation follows below.

---

`https-mon` 是一个运行在 WSL2 Ubuntu 上的 Python HTTPS 代理，用来接收 Win11 中 Cursor IDE 配置的 HTTP(S) 代理流量。

第一版能力：

- `scan` 模式：透明转发所有流量，只打印基础站点信息
- `proxy` 模式：按 YAML 命中规则打印请求/响应、改写请求、或直接返回本地响应
- `cert init`：初始化 MITM 所需 CA 材料并输出 Win11 导入提示

## 安装

```bash
python3 -m venv .venv
.venv/bin/pip install .[dev]
```

如果你的 `pip` / `setuptools` 比较新，也可以尝试 editable install；但在 Ubuntu 系统 Python 上，项目内虚拟环境更稳。

## 初始化证书

```bash
https-mon cert init --ca-dir ~/.local/share/https-mon/ca
```

将输出的 `.cer` 证书导入 Win11 的 `Trusted Root Certification Authorities`。

## 运行

扫描模式：

```bash
https-mon run --mode scan --config config/example.yaml
```

代理模式：

```bash
https-mon run --mode proxy --config config/example.yaml
```

启动后把 Win11 上 Cursor IDE 的 HTTP 和 HTTPS 代理都指向 WSL2 的 IP 与监听端口。

## 配置

参考 [config/example.yaml](config/example.yaml)。

主要字段：

- `proxy.listen_host` / `proxy.listen_port`：监听地址和端口
- `tls.ca_dir`：mitmproxy CA 目录
- `logging.body_max_bytes`：body 日志截断长度
- `rules[*].match`：命中条件
- `rules[*].actions.inspect_request`：打印请求
- `rules[*].actions.inspect_response`：打印响应
- `rules[*].actions.rewrite_request`：改写目标 URL、header、body
- `rules[*].actions.respond`：直接返回本地响应

## 限制

- 依赖 `mitmproxy` 处理 HTTPS MITM。
- 第一版不支持响应改写后再放行。
- 对证书 pinning 的客户端不保证可用。

## License

MIT — see [LICENSE](LICENSE).

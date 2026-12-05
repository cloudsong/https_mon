# HTTPS Mon Design

**背景**

用户希望在 WSL2 Ubuntu 22.04 中运行一个 Python 代理，用于接收 Win11 上 Cursor IDE 配置的 HTTP(S) 代理流量，观察 Cursor 访问的外部站点，并对命中的请求做 MITM 观察、改写或本地伪造响应。

**目标**

- 提供一个可启动的 HTTPS 代理。
- 支持为 Win11 导出并安装所需 CA 证书。
- `scan` 模式下转发所有流量，只记录基础站点信息。
- `proxy` 模式下按 YAML 规则对命中站点进行请求/响应打印，并支持请求改写或直接返回本地响应。

**非目标**

- 第一版不实现响应改写后再转发给客户端。
- 第一版不实现复杂脚本化 hook 或插件系统。
- 第一版不实现持久化 UI 或 Web 控制台。

## 架构

代理内核基于 `mitmproxy`。自定义代码负责 CLI、配置加载、规则匹配、日志输出和请求处理动作，不重复实现 TLS 代理和证书中间人链路。

程序提供三个命令入口：

- `https-mon cert init`：初始化 CA 目录并输出 Win11 证书安装说明。
- `https-mon run --mode scan --config <path>`：转发所有流量，只输出目标站点信息。
- `https-mon run --mode proxy --config <path>`：转发所有流量，仅对命中规则的站点执行增强观察和改写逻辑。

## 模块划分

- `src/https_mon/cli.py`
  - 命令行入口
  - 调用配置加载、证书初始化、运行时启动
- `src/https_mon/config.py`
  - YAML 配置加载
  - 配置结构校验与默认值
- `src/https_mon/rules.py`
  - 规则匹配
  - 动作执行决策
- `src/https_mon/addons/scan.py`
  - `scan` 模式日志输出
- `src/https_mon/addons/proxy.py`
  - `proxy` 模式请求匹配、打印、改写和本地响应
- `src/https_mon/runtime.py`
  - 启动 `mitmproxy` 的运行时包装
- `src/https_mon/certs.py`
  - CA 初始化与安装提示
- `src/https_mon/log.py`
  - 统一终端日志格式

## 配置模型

配置文件使用 YAML，顶层结构如下：

- `proxy`
  - `listen_host`
  - `listen_port`
  - `upstream_proxy`
- `tls`
  - `ca_dir`
  - `insecure_upstream`
- `logging`
  - `level`
  - `scan_show_status`
  - `body_max_bytes`
- `rules`
  - 规则数组，按顺序匹配

每条规则支持：

- `name`
- `enabled`
- `match`
  - `hosts`
  - `methods`
  - `url_regex`
  - `path_regex`
- `actions`
  - `inspect_request`
  - `inspect_response`
  - `rewrite_request`
  - `respond`

## 运行模式

### scan 模式

- 转发所有请求。
- 不执行规则动作。
- 输出基础信息：时间、方法、host、URL、状态码。
- 默认不打印 body。

### proxy 模式

- 转发所有请求。
- 仅命中规则的请求进入增强处理流程。
- 支持打印请求/响应头和 body。
- 支持改写请求 URL、header、body。
- 支持直接构造本地响应，跳过上游访问。

## 规则执行顺序

请求阶段：

1. 标准化提取 `host`、`method`、`url`、`path`。
2. 按配置顺序匹配所有启用规则。
3. 对每条命中规则按顺序处理：
   - `inspect_request`
   - `rewrite_request`
   - `respond`

响应阶段：

- 若请求未被 `respond` 本地拦截，则收到上游响应后处理 `inspect_response`。

约束：

- 多条规则可以同时命中。
- `inspect_*` 可以累积执行。
- 第一个命中的 `rewrite_request` 生效后，后续规则不再执行改写。
- 第一个命中的 `respond` 生效后，直接返回本地响应，不再访问上游。

## 证书策略

利用 `mitmproxy` 的 CA 体系。程序提供 CA 目录初始化与证书路径提示。用户将生成的根证书安装到 Win11 的受信任根证书颁发机构后，Cursor IDE 流量即可被 MITM 解密。

## 日志策略

- 扫描模式输出一行摘要日志。
- 代理模式对命中规则的请求/响应输出结构化文本。
- body 打印限制为 `body_max_bytes`，超出后截断。
- 二进制内容仅输出长度和内容类型摘要。

## 测试策略

优先覆盖纯逻辑与无网络部分：

- 配置加载与默认值
- 配置错误校验
- 规则匹配
- 动作执行顺序
- 请求改写与本地响应构造

然后补充基于受控 flow 对象的轻量集成测试，验证 addon 在请求/响应钩子中的行为。

## 风险与约束

- `mitmproxy` 对不同上游协议的兼容性依赖其自身能力，第一版以 HTTP/1.1 常见场景为主。
- 某些客户端可能做证书绑定，第一版不处理证书 pinning 绕过。
- 如果规则配置错误，代理应尽早在启动时失败并给出明确错误信息。

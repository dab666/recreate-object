# Dshell Go 重写项目佐证材料

本文档对应 `request.txt` 中的六项要求，说明原 Python Dshell 的核心功能、Go 重写项目的实现范围、测试情况、安装使用方法、代码规模和许可贡献信息。

## 一、功能介绍

### 原软件核心功能

原 Python Dshell 是一个可扩展的网络取证分析框架，核心能力包括：

- 对 PCAP/PCAPNG 抓包文件和网络接口流量进行解析。
- 通过插件体系分析协议和行为，支持 DNS、HTTP、FTP、DHCP、TLS、NetFlow、端口扫描、流量统计、流重组等插件。
- 支持插件链，将一个插件处理后的数据继续交给下一个插件。
- 支持多种输出格式，包括 alert、json、csv、html、netflow、pcapwriter 等。
- 支持 IPv4/IPv6、TCP/UDP 基础解析和 TCP 流重组。
- 支持 BPF 过滤、GeoIP 数据辅助分析、外部插件包扩展。

### Go 重写软件功能

`go_Dshell` 已实现的核心功能包括：

- 命令行入口：`cmd/dshell/main.go`，支持 `-f` 文件输入、`-d` 目录输入、`-i` 接口抓包、`-b` BPF 过滤、`-p` 插件选择、`-o` 输出格式、`-w` 输出文件、`-j` worker 数量、`--list-plugins`、`--plugin-info`、`--list-interfaces`。
- 数据包解析：基于 `github.com/google/gopacket` 解析 Ethernet、IPv4、IPv6、TCP、UDP，保留时间戳、帧号、长度、PCAP 来源等元数据。
- 文件处理：支持普通 PCAP 和 `.gz` 压缩 PCAP。
- 并发处理：Decoder 使用可配置 worker pool 和队列处理包流。
- 连接与流数据结构：提供 `Packet`、`Connection`、`Blob`、`ConnectionManager`，支持连接方向、字节数、包数、TCP 状态、Blob 数据重组。
- 插件体系：提供基础包级插件、连接级插件、插件注册表和插件链。
- DNS 插件：解析 DNS header、question、answer、authority、additional；支持 A/AAAA/CNAME/MX/TXT 等记录格式化；支持异常域名、白名单、超长域名、异常查询类型、错误响应告警。
- HTTP 插件：解析 HTTP 请求/响应、header、body、方法过滤、User-Agent 正则告警、HTTP 错误状态告警，形成 transaction 输出。
- 输出格式：default/text、json、csv、alert、html，统一 `OutputHandler` 接口。
- 性能组件：`WorkerPool`、`PacketBuffer`、`BatchProcessor`、`MemoryManager`。

### 相比原软件的优化和创新

- Go 静态编译，运行时依赖更少；构建后可以直接执行。
- gopacket 解析链路层/网络层/传输层，减少手写解析错误。
- Decoder 内置 worker 并发处理，适合大文件批量分析。
- 输出和插件接口强类型化，减少 Python 动态属性导致的运行期错误。
- 新增性能组件和 benchmark，便于量化处理速度、内存分配和批处理开销。
- 配置验证更严格：DNS/HTTP 插件对布尔、字符串列表和数值配置做显式校验。

## 二、重写软件测试情况

### 已覆盖测试

当前测试覆盖以下模块：

- `pkg/core`：Packet、Connection、Blob、ConnectionManager、WorkerPool、PacketBuffer、BatchProcessor、MemoryManager。
- `pkg/decode`：Decoder 创建、插件添加、统计、文件信息、接口列表、网络五元组提取、单包处理、PCAP 校验。
- `pkg/output`：json、csv、text、alert、html 输出和异常输入。
- `pkg/plugins/dns`：DNS 配置验证、DNS query/response 解析、域名压缩指针解析、UDP payload 提取、可疑域名、插件输出、benchmark。
- `pkg/plugins/http`：HTTP 配置验证、请求/响应解析、非法报文、连接事务输出、字符串摘要、benchmark。
- `test`：Decoder、插件、输出格式、性能组件、连接管理、批处理的集成测试。

### 测试命令

```powershell
cd go_Dshell
go test ./...
```

本次验证结果：

```text
?   	github.com/dshell/go_dshell/cmd/dshell	[no test files]
?   	github.com/dshell/go_dshell/examples	[no test files]
ok  	github.com/dshell/go_dshell/pkg/core
ok  	github.com/dshell/go_dshell/pkg/decode
ok  	github.com/dshell/go_dshell/pkg/output
?   	github.com/dshell/go_dshell/pkg/plugins	[no test files]
ok  	github.com/dshell/go_dshell/pkg/plugins/dns
ok  	github.com/dshell/go_dshell/pkg/plugins/http
ok  	github.com/dshell/go_dshell/test
```

### 性能实验

命令：

```powershell
go test ./pkg/core ./pkg/decode ./pkg/plugins/dns ./pkg/plugins/http -run '^$' -bench . -benchmem -benchtime=100ms -count 1
```

环境：

- OS: Windows
- Go benchmark reported arch: `windows/386`
- CPU: `13th Gen Intel(R) Core(TM) i5-13500H`

本次结果：

```text
BenchmarkWorkerPool-16         5.448 ns/op       0 B/op     0 allocs/op
BenchmarkPacketBuffer-16       15061 ns/op       0 B/op     0 allocs/op
BenchmarkBatchProcessor-16     388.8 ns/op      84 B/op     3 allocs/op
BenchmarkParseDNSMessage-16    501.2 ns/op     176 B/op     6 allocs/op
BenchmarkParseDomainName-16    171.9 ns/op      24 B/op     2 allocs/op
BenchmarkExtractUDPPayload-16  0.2728 ns/op      0 B/op     0 allocs/op
BenchmarkParseHTTPRequest-16   3204 ns/op     4512 B/op    10 allocs/op
BenchmarkParseHTTPResponse-16  3689 ns/op     4504 B/op     9 allocs/op
```

原 Python 项目的可比 benchmark 需要安装 Python 依赖并编写同等输入数据的计时脚本。当前 Go 项目已提供可复现实验入口 `scripts/verify.ps1`，后续可在同一硬件环境下补充 Python 对照结果。

## 三、文档说明

### 安装步骤

1. 安装 Go 1.21 或更高版本。
2. 安装 libpcap/Npcap：
   - Windows: 安装 Npcap，并确保 Go/cgo 能找到 pcap SDK。
   - Ubuntu/Debian: `sudo apt-get install libpcap-dev`
   - macOS: `brew install libpcap`
3. 获取依赖并构建：

```powershell
cd go_Dshell
go mod download
go build -o dshell.exe ./cmd/dshell
```

### 使用方法

列出插件：

```powershell
.\dshell.exe --list-plugins
```

分析 PCAP：

```powershell
.\dshell.exe -f sample.pcap -p dns,web -o json
```

分析目录：

```powershell
.\dshell.exe -d .\pcaps -p dns -o csv -w dns.csv
```

接口抓包：

```powershell
.\dshell.exe -i "eth0" -p web -b "tcp port 80"
```

运行验证脚本：

```powershell
.\scripts\verify.ps1
```

## 四、重写软件代码

统计命令：

```powershell
.\scripts\verify.ps1
```

本次统计：

```text
GoFiles: 20
TotalLines: 8076
NonBlankNonComment: 6194
TestCodeLines: 1841
ProductionNonBlankNonComment: 4353
```

按“非空且非注释 Go 代码行”统计，项目代码量为 6194 行，生产代码为 4353 行，满足 request 中“不少于 2000 行且不含注释和空行”的要求。

本项目为 Go 语言重写，源代码位于：

- `cmd/dshell`
- `pkg/core`
- `pkg/decode`
- `pkg/output`
- `pkg/plugins`
- `test`
- `examples`

## 五、贡献者贡献记录

当前仓库工作区未包含可核验的贡献截图。建议提交以下材料：

- Git 提交历史截图：`git log --oneline --decorate --all`
- 代码托管平台贡献者页面截图。
- Pull Request / Issue / Review 记录截图。
- 本次重写工作的文件修改统计截图：`git diff --stat`

文字说明模板：

```text
贡献者 A：负责 Go 核心数据结构、Decoder、插件链和输出模块。
贡献者 B：负责 DNS/HTTP 插件、单元测试和集成测试。
贡献者 C：负责文档、构建脚本、Dockerfile 和性能验证。
```

## 六、其他佐证材料

### 许可证

原 Dshell 项目声明使用 MIT License。Go 重写项目应保持许可证兼容，并在分发时保留原项目版权与许可证说明。

第三方依赖：

- `github.com/google/gopacket`
- `github.com/sirupsen/logrus`
- `github.com/stretchr/testify`
- `golang.org/x/net`
- `golang.org/x/sys`

这些依赖均为常见开源依赖；提交材料时建议同时附 `go.mod`、`go.sum` 和依赖许可证核查结果。

### 不引入恶意功能说明

当前 Go 重写项目定位为网络取证分析工具，功能限于：

- 读取 PCAP 或网络接口流量。
- 解析协议元数据。
- 输出检测结果和告警。
- 运行本地测试和性能验证。

项目未实现远程控制、持久化驻留、凭据窃取、绕过防护、攻击载荷投递等恶意功能。

# cmcc-multi

移动多号直连 + 主号短信 / 微信 iLink 直连控制 + 无忧行托管状态/短信来电提醒汇总。**纯本地、无第三方中转**：程序只连中国移动 5G 消息网关与腾讯微信 iLink 官方服务器，凭证只存你自己机器加密文件。

纯 Python 标准库，零第三方依赖。日志零正文、零凭证，号码脱敏。

## 准备

- 每个移动号码：短信 → 5G 消息 → 「新消息ClawBot」应用号，授权复制 Channel API Key（`ak_`/`app_` 开头），一号一 Key。
- 微信控制（可选）：微信 ClawBot 扫码绑定，程序直连 `ilinkai.weixin.qq.com`，不经任何中转服务。
- 不要把 Key / bot_token 发到聊天、Issue 或提交仓库。

## 部署方式一：云电脑 / 本机直跑

```bash
git clone <repo-url> && cd cmcc-multi
export CMCC_MULTI_PASSPHRASE='你的配置口令'   # 凭证默认口令加密，必填
./cmcc_multi.py add main 138xxxxxxxx --note 主号
./cmcc_multi.py add sub  139xxxxxxxx --note 副号
./cmcc_multi.py check --all
./cmcc_multi.py wechat-login    # 微信扫码绑定（可选）
./cmcc_multi.py wechat          # 微信控制常驻
# 或主号短信中控：
./cmcc_multi.py master main
```

只需出站联网，无公网 IP。常驻挂机：`nohup ./cmcc_multi.py wechat >> cmcc.log 2>&1 &`，云电脑记得关自动休眠。

## 部署方式二：Docker

```bash
# 改 docker-compose.yml 里的 CMCC_MULTI_PASSPHRASE / CMCC_CONTROL_CODE
# 首次导入号码取消注释 CMCC_ADD_ACCOUNTS，导入后删掉该行
docker compose up -d --build
docker compose exec cmcc-multi python3 cmcc_multi.py wechat-login  # 扫码绑微信
docker compose logs -f
```

凭证存命名卷 `cmcc-data:/data`（加密、600），容器重建不丢。`CMCC_MODE` 可选 `wechat`/`master`/`listen`。

## 部署方式三：青龙面板

1. 仓库拉到青龙 scripts 目录（保持 `qinglong/cmcc_multi_ql.py` 与 `cmcc_multi.py` 相对结构）。
2. 环境变量添加：`CMCC_MULTI_PASSPHRASE`、`CMCC_CONTROL_CODE`、`CMCC_MODE`（默认 wechat）、`CMCC_ADD_ACCOUNTS`（首次导入，格式 `别名:手机号:Key;...`，导入后删除）。
3. 青龙终端交互运行一次 `python3 cmcc_multi.py wechat-login` 扫码绑微信。
4. 新建任务运行 `qinglong/cmcc_multi_ql.py` 并常驻（手动运行保持，或守护方式；勿分钟级 cron 反复拉起，脚本带单例锁，重复拉起自动退出）。数据默认存 `/ql/data/cmcc-multi`。

## 部署方式四：PC端（Windows 免安装单文件）

本地 Web 管理界面：管理号码/备注、无忧行托管状态、微信控制状态、查看日志。

- **Windows 单文件 exe**：GitHub 仓库 Actions → `Build Windows PC (single-file exe)` → 下载 artifact `cmcc-multi-pc-windows`，解压得 `cmcc-multi-pc.exe`（附 SHA256 校验文件），双击即用，免安装、免管理员权限、无需装 Python。数据存用户目录 `~/.cmcc-multi`，与命令行版共用同一份配置。
- **源码直跑**（任意系统）：`python3 pc/cmcc_pc.py` 或 `./cmcc_multi.py pc [--port 18766] [--no-browser]`，自动打开浏览器到 `http://127.0.0.1:18766/`。
- 首次运行在控制台设置**访问密码**（至少8位，scrypt 哈希存储；也可用环境变量 `CMCC_PC_PASSWORD` 注入不落盘）。登录时再输入**配置口令**解锁本地加密凭证（与命令行 `CMCC_MULTI_PASSPHRASE` 同一个，首次即设定）。
- 安全：硬编码只绑 `127.0.0.1`（局域网/公网连不上，勿做端口映射/反代暴露）、Host 校验防 DNS 重绑定、登录失败5次锁定5分钟、会话 HttpOnly+SameSite=Strict、POST 须 CSRF 令牌+Origin 校验、CSP 锁定零第三方资源、界面永不回显 Key/令牌、审计日志 `pc.log` 零凭证零正文。
- 边界：PC端只做管理与状态查看，**不启动**微信/主号常驻（避免与已运行中控重复登录互踢）；常驻仍运行 `wechat` 或 `master <主号别名>`，无忧行验证码登录/托管开关仍用 `wyx-login`/`wyx-hosting` 命令。

## 指令（主号短信 / 微信相同）

指令须以「控制口令 + 空格」开头，如 `8888 状态`：

| 指令 | 说明 |
|---|---|
| `口令 群发：内容` | 全部号码各发给自己 |
| `口令 别名：内容` / `口令 备注名：内容` | 按名称单个执行，如 `8888 副卡1：内容`、`8888 工作：内容`；别名优先、备注其次，备注重名会提示改用别名 |
| `口令 单发 别名：内容` | 指定号码发送（也支持备注名） |
| `口令 状态` / `口令 列表` / `口令 帮助` | 在线状态 / 号码列表（脱敏）/ 帮助 |
| `口令 无忧行状态` | 无忧行托管状态（【别名·备注】显示） |

其他号收到的消息自动汇总回主号 / 微信，推送统一显示【别名·备注】（无备注只显示【别名】），如 `【汇总】【副卡1·工作】 10086: 内容`、`【主号·私人】 在线`，列表/群发/单发结果同格式。微信首次需先主动发一条（如 `口令 帮助`）建立会话。

## 命令行

| 命令 | 说明 |
|---|---|
| `add <别名> <手机号> [--note]` / `list` / `remove` / `note` | 号码管理，Key 本地输入不回显、口令加密 |
| `check <别名>\|--all` | 联网验证 Key |
| `send <别名>\|--all --text <内容> [--to]` | 单发 / 群发 |
| `listen <别名>\|--all [--once]` | 监听（日志只记类型/长度） |
| `master <主号别名>` | 主号短信中控 |
| `pc [--port] [--no-browser]` | PC端本地Web管理（仅127.0.0.1，访问密码+配置口令） |
| `wechat-login` / `wechat-check` / `wechat` | 微信 iLink 扫码绑定 / 状态 / 控制常驻 |
| `wyx-add <别名>` / `wyx-list` / `wyx-remove` / `wyx-set <别名> on\|off\|unknown` | 无忧行绑定（副卡优先）/ 状态 / 解绑 / 标记托管 |
| `wyx-status [--probe]` | 托管状态；`--probe` 只测官方接口 TLS 连通性，不发凭证 |
| `wyx-bridge-secret` / `wyx-event` | 本机事件桥密钥（只存哈希）/ 本地注入短信来电事件 |

## 隐私与安全

- 纯本地：只连移动网关与微信 iLink 官方服务器，无第三方中转、无遥测。
- 凭证默认口令加密（scrypt + 认证加密），配置目录 700、文件 600；旧明文自动迁移加密，旧第三方中转凭证自动清除。
- 防冒充：主号指令校验发送号码，微信只认扫码绑定的本人微信号，两者都须带控制口令（哈希存储）。
- 限流去重：指令串行间隔 ≥1 秒，群发/单发 2 分钟去重，单条截断 2000 字。
- 稳定性：15 秒心跳、75 秒判死重连、断线指数退避 3→60 秒，异常只记日志不崩。
- 环境变量：`CMCC_MULTI_PASSPHRASE`（配置口令）、`CMCC_CONTROL_CODE`（控制口令，部署用）、`CMCC_MULTI_HOME`（数据目录）。

## 长期保活与失效提醒

移动 Key 与微信 `bot_token` 均为长效凭证，靠保活长期在线，无需反复登录；但官方不承诺永不过期（改密、换机、风控、协议升级可能失效），失效会自动提醒重新授权：

- 移动每号：15 秒 ping 心跳维持长连接；每 5 分钟定期 check（在线看心跳，离线号独立探活认证，区分凭证失效与网络问题，错峰防突发连接）。
- 微信 iLink：长轮询本身保活；`context_token` 随你的每条微信消息自动刷新保存，超 23 小时未刷新会提醒你在 ClawBot 主动发一条，避免回复窗口过期。
- 失效判定：连续认证失败 5 次（疑似凭证失效）或离线超 10 分钟才提醒，短暂断网不刷屏；同一故障重复提醒间隔至少 6 小时，恢复后通知一次。
- 提醒通道互备：移动号失效优先推微信，微信失效改走主号短信（微信模式备用号默认第一个号，可用 `CMCC_MASTER_ALIAS` 指定）；提醒统一显示【别名·备注】并说明重新授权方法。主号短信模式下主号自身失效无可用通道时仅记日志。
- 可调环境变量：`CMCC_CHECK_INTERVAL`（定期检查秒数，默认 300）、`CMCC_AUTH_FAIL_THRESHOLD`（认证失败阈值，默认 5）、`CMCC_ALERT_INTERVAL`（重复提醒间隔秒数，默认 21600）、`CMCC_MASTER_ALIAS`（备用提醒号别名）。

## 说明

- 仅中国移动号码，需开通 5G 消息；微信 ClawBot 需微信版本支持该功能。
- 协议参考开源 cmcc-newmsg 与腾讯 openclaw-weixin iLink 实现，运营商/腾讯调整协议可能失效，先 `check` 再用。
- 请遵守运营商与微信使用规则，勿用于骚扰或营销群发。

## License

[MIT](LICENSE)

## 安全审计（2026-12-20）
- 主号来源精确校验（防后缀冒充）、控制口令5次错误锁定5分钟、认证前消息不分发。
- 别名/手机号/备注/Key严格校验防注入与汇总伪造；汇总来源号码脱敏。
- WebSocket握手校验、响应/帧大小上限；iLink禁止重定向防凭证外泄，参数URL编码。
- 配置防符号链接劫持、临时文件随机名；Docker只读根文件系统、去权限、限内存。
- 残余风险：环境变量口令同机进程可见，勿与不可信程序同机；协议为官方通道逆向实现，厂商改协议需更新；控制口令勿用弱口令。

## 无忧行整合（托管状态 + 短信/来电提醒）

独立实现，只参考 Rindt/Jochen 公开的协议事实（官方接口 `app3.jegotrip.com.cn`、Juphoon 语音栈），不含其 AGPL 代码、不引入闭源厂商库。定位是把无忧行纳入统一中控，**语音接听仍走无忧行官方 App**，本工具负责托管状态与提醒汇总：

```bash
./cmcc_multi.py wyx-add sub          # 绑定到已有别名（先副卡试，令牌本地输入、口令加密，可留空）
./cmcc_multi.py wyx-set sub on       # 官方 App 开启托管后标记
./cmcc_multi.py wyx-status --probe   # 看托管状态 + 官方接口连通性
./cmcc_multi.py wyx-bridge-secret    # 生成本机事件桥密钥（只显示一次，配置只存哈希）
```

- 事件桥：自建转发脚本/Jochen 类服务在本机 `POST http://127.0.0.1:18765/wyx/event`（头 `X-Wyx-Secret`，JSON `{alias,kind:sms|call|missed_call,from,text}`），短信/来电即以 `【无忧行】【副卡1·工作】 短信 10086: 内容` 汇总到微信/主号；微信发 `口令 无忧行状态` 随时查。收到托管事件会自动把状态置为托管中。
- 安全升级：令牌口令加密（旧明文自动迁移）；事件只记类型/时间，不存正文与来电号码，日志零正文、来源号码脱敏；**默认不开 Telegram/Bark 等第三方推送**，短信不出自家机器；事件桥硬编码只绑 `127.0.0.1`、密钥哈希校验、16KB 上限、限流，管理面不暴露公网（Docker/青龙同理，不要把 18765 端口映射出去）。
- 副卡优先：先用副卡验证托管与提醒，主号谨慎；托管后副卡可拔卡，但长期离线/欠费有风控与号码回收风险，偶尔插卡上线，保号套餐别停机。
- 边界：非官方整合，移动改接口/风控可能失效；不重实现 SIP 语音，电话接听用官方 App 或呼叫转移。

## 无忧行完全托管（验证码登录，不存密码）

手机号 + 短信验证码登录换令牌，令牌口令加密存本地，**不保存无忧行密码**；多号各自登录、各自托管，短信/来电汇总到微信/主号，备注名显示。

```bash
./cmcc_multi.py wyx-import-constants   # 首次：本地导入协议常量（口令加密，不回显）
./cmcc_multi.py wyx-login sub --hosting  # 发验证码→输入→换令牌→开启托管
./cmcc_multi.py wyx-check sub          # 保活刷新验证令牌
./cmcc_multi.py wyx-hosting sub off    # 关闭托管
./cmcc_multi.py wyx-logout sub         # 清除令牌
```

- 官方接口带私有签名 + AES 信封，常量随 App 版本轮换：本项目不内置、不复制 AGPL 项目常量，需从自己官方 App 提取后用 `wyx-import-constants` 本地加密导入，或用 `CMCC_WYX_SIGN_SALT/SECRET_KEY/SECRET_VAL/GUEST_TOKEN` 环境变量注入。发码可能触发滑块风控，此时先在官方 App 完成验证再重试。
- 首次开启托管需可信设备验证（该号码移动数据网络），未通过时命令会提示；托管后副卡可拔卡，长期离线/欠费有风控回收风险，偶尔插卡上线。
- 保活重连：常驻模式每小时 `refreshToken` 保活（`CMCC_WYX_CHECK_INTERVAL` 可调），连续失效经微信/主号提醒重新 `wyx-login`，恢复通知一次；日志零正文零令牌。
- 网页接听入口：来电事件生成 2 分钟有效的一次性链接（令牌只存哈希），页面零第三方资源、CSP 锁定；设 `CMCC_WYX_WEB_BASE=https://你的域名` 后汇总消息附链接，经自建 HTTPS 反代到本机 18765。语音媒体是 Juphoon Router 私有协议（非标准 SIP），网页接听/拒接动作回传本机桥接，由语音桥接通；不引入闭源库、不开 Telegram/Bark。
- 安全：接口域名硬编码、禁止重定向、响应限 1MB、事件桥只绑 127.0.0.1、密钥哈希、限流；令牌与常量均口令加密，配置 700/600。

# AndroidResourceDownload-Backend

Android WebDAV 文件客户端配套后端服务。负责认证、角色识别、WebDAV 凭据加密下发、App 更新 URL 加密下发。

> 来源：从 `coolzyd9107/AndroidResourceDownload` 的 `backend/` 目录独立拆出（快照拆分，不含 Android 客户端代码）。客户端契约见 `docs/FRONTEND_APPEND_V1_1.md`。

GitHub OAuth App 的 callback 必须指向后端 HTTPS 地址，例如 `https://api.example.com/api/v1/auth/github/callback`。后端回到 Android 时只携带 90 秒有效的一次性 code；session token 和 WebDAV 凭据不会写入跳转 URL。

- 语言：Go（以 `go.mod` 声明的版本为准）
- Web 框架：Gin
- 数据库：PostgreSQL（生产）/ SQLite（本地开发与单元测试）
- 缓存/限流：内存令牌桶（单进程；多副本部署时每个副本各自计数）
- API 契约：`docs/FRONTEND_APPEND_V1_1.md`（客户端）、`docs/ADMIN_API_V1.md`（管理后台）、
  `docs/APP_UPDATE_ECDH_V1.md`（更新地址加密下发）

## 快速开始（本地 SQLite）

```bash
go mod download
make run-sqlite
```

服务默认监听 `:8080`，健康检查 `GET /health`，所有业务接口前缀 `/api/v1`。

## 配置

所有配置通过环境变量覆盖；默认值见 `config.example.yaml`。常用环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `APP_ENV` | `dev` | dev / prod（prod 触发配置强校验，大小写不敏感） |
| `SERVER_PORT` | `8080` | HTTP 端口 |
| `SERVER_TRUSTED_PROXIES` | `127.0.0.1/32,::1/128` | 可信反向代理 CIDR；Gin 默认信任所有代理，会让调用方伪造限流/审计 IP，**生产必须设置** |
| `DATABASE_DRIVER` | `sqlite` | `sqlite` 或 `postgres` |
| `DATABASE_URL` | `data/dev.db` | SQLite 路径 或 PG DSN |
| `JWT_SECRET` | _required_ | access/refresh token 签名密钥（≥32 字节） |
| `CREDENTIAL_SECRET` | _required_ | WebDAV 凭据加密密钥 |
| `UPDATE_URL_SECRET` | _required_ | 更新 URL 加密/签名密钥 |
| `EMAIL_MODE` | `console` | `console`（仅 dev/test，验证码写日志）/ `smtp`（prod 强制） |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USERNAME` / `SMTP_PASSWORD` / `SMTP_FROM` / `SMTP_TLS` | 465 / 空 | `SMTP_TLS` 为 `implicit`（465）/`starttls`（587）/ `none`，留空按端口推断 |
| `GITHUB_CLIENT_ID` | _empty_ | GitHub OAuth |
| `GITHUB_CLIENT_SECRET` | _empty_ | GitHub OAuth |
| `GITHUB_REDIRECT_URI` | _required_ | 后端 HTTPS callback，例如 `/api/v1/auth/github/callback` |
| `GITHUB_APP_REDIRECT_URI` | `com.resdownload.android://oauth/callback` | callback 完成后返回 App 的固定 URI，必须与 Android 端完全一致 |
| `GITHUB_MOCK` | `false` | 仅本地/测试；prod 启动会直接报错 |
| `QQ_APP_ID` | _empty_ | QQ 互联 AppID；`POST /api/v1/auth/qq/login` 用它向 `graph.qq.com` 复核客户端上报的 access token 与 OpenID |
| `QQ_ME_URL` / `QQ_USER_INFO_URL` | graph.qq.com 对应端点 | 仅测试时覆盖；prod 必须是 `https://graph.qq.com` |
| `ADMIN_EMAIL_DOMAINS` | _empty_ | 管理员邮箱域名列表 |
| `USER_EMAIL_DOMAINS` | `qq.com` | 普通用户邮箱域名列表（邮箱验证码登录的允许名单） |
| `WEBDAV_BASE_URL` | `https://dav.example.com` | WebDAV 服务地址（prod 必须 HTTPS） |
| `WEBDAV_READONLY_USERNAME` / `WEBDAV_READONLY_PASSWORD` | _empty_ | 普通用户凭据（prod 拒绝示例值） |
| `WEBDAV_ADMIN_USERNAME` / `WEBDAV_ADMIN_PASSWORD` | _empty_ | 管理员凭据（prod 拒绝示例值） |
| `WEBDAV_ALLOW_PLAINTEXT` | `true` | 是否保留老 App 的明文凭据分支；全部客户端接入 ECDH 后设为 `false` |
| `RATELIMIT_ENABLED` | `true` | 关闭后不挂载路由级限流（服务内每邮箱限流同时失效） |

注意：服务端不会自动加载 `.env` 文件。复制 `.env.example` 为 `.env` 后，需 `set -a; source .env; set +a`（或自行 export）再启动；也可用 `CONFIG_FILE` 指向 YAML 配置文件。

## 常用命令

```bash
make help            # 查看所有命令
make build           # 编译到 bin/server
make test            # 运行单元测试
make vet             # go vet
make run-sqlite      # 以 SQLite 启动
make run-pg          # 以 PostgreSQL 启动（需 DATABASE_DRIVER=postgres）
make seed-admin ID=1234567 LOGIN=alice  # 添加 GitHub 管理员白名单
```

## 部署

```bash
cd deployments
docker compose up -d
```

包含 PostgreSQL、Redis、后端、Nginx。HTTPS 终止由 Nginx 处理。

> `SERVER_TRUSTED_PROXIES` 必须包含 nginx 容器网段（compose 默认用 `172.16.0.0/12`），
> 否则后端会把所有请求视为同一来源 IP，`login_per_ip` 等限流会退化成全局限流。
> `deployments/nginx/certs/` 需要自行提供 `fullchain.pem` / `privkey.pem`（该目录已被 `.gitignore` 忽略）。

## 目录结构

```
.
├── cmd/server/          入口
├── internal/app/        路由与 HTTP server
├── internal/config/     Viper 配置加载
├── internal/middleware/ 中间件
├── internal/handler/    HTTP handler
├── internal/service/    业务服务
├── internal/repository/ 数据访问
├── internal/model/      GORM 模型
├── internal/dto/        请求/响应 DTO
├── internal/ratelimit/  限流
├── internal/pkg/        通用工具（jwt/crypto/logger/validator/response）
├── migrations/          SQL 迁移（参考，实际启动走 GORM AutoMigrate）
├── deployments/         Docker / Nginx
└── docs/                客户端契约（FRONTEND_APPEND_V1_1.md）
```

## 已知风险

- WebDAV 静态账号：所有 USER 共用一个只读账号，管理员同理；操作无法精确到个人。经确认上游 WebDAV 服务只支持固定账号，维持共享模型不再推进动态账号；缓解措施为短期 TTL（`user/admin-credential-ttl-seconds`）加发放审计（`webdav_credential_logs` 记 `key_type` 区分明文/ECDH 分支）。
- 加密预共享密钥：`CREDENTIAL_SECRET`、`UPDATE_URL_SECRET` 需妥善保管，泄露后凭据/更新链接可被解密。
- 当前不实现真实 WebDAV 代理；后端只下发凭据，由 Android 客户端直连 WebDAV。

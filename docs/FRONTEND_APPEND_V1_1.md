# Android v1.1 追加实现说明

本文记录 Android 端追加方案的当前落地边界，配套产品原始需求见 `Dev.md`。

## 真实契约

Android 使用后端实际路由和统一响应包络：

- `POST /api/v1/auth/email/code`
- `POST /api/v1/auth/email/login`
- `GET /api/v1/auth/github/start`
- `GET /api/v1/auth/github/callback`
- `POST /api/v1/auth/github/complete`
- `POST /api/v1/auth/qq/login`
- `POST /api/v1/auth/refresh`
- `POST /api/v1/auth/logout`
- `GET /api/v1/auth/me`
- `POST /api/v1/webdav/credential`
- `GET /api/v1/update/info`
- `POST /api/v1/update/resolve`

响应形态为 `{ "code": 0, "message": "ok", "data": ... }`。**先看 `code == 0`**：任何错误（含 400/409/410/429/502）都返回非零 `code`，`data` 为 `null`。GitHub 和 QQ 的角色均以后端 `role` 为准。QQ 登录请求为 `{ "accessToken": "...", "openId": "..." }`，可选字段为 `deviceId`；后端必须向腾讯重新校验 access token、AppID 和 OpenID，不能信任客户端提交的身份字段。

### 邮箱验证码登录

- `POST /api/v1/auth/email/code`：请求 `{ "email": "user@qq.com" }`；成功 `data: { "expiresIn": 300 }`。
  邮箱域名必须在 `USER_EMAIL_DOMAINS`（普通用户）或 `ADMIN_EMAIL_DOMAINS`（管理员）内。
  限流：同一邮箱 60 秒 1 次、同一 IP 每小时 10 次，超限返回 `429` + `code=40001` + `Retry-After`。
  投递失败（`EMAIL_MODE=smtp` 时 SMTP 不可用）返回 `502` + `code=10009 email_send_failed`，
  **不会**返回成功包络；此时该验证码已作废，需重新请求。
- `POST /api/v1/auth/email/login`：请求 `{ "email": "...", "code": "123456", "deviceId": "可选" }`；
  成功返回与 QQ/GitHub 相同的 `LoginResult`（`accessToken` / `refreshToken` / `expiresIn` / `user`）。
  验证码 6 位、单次有效（并发兑换只有一个成功）、每码最多 `EMAIL_OTP_MAX_ATTEMPTS` 次尝试，
  重新发码会作废旧码。错误码：`10004 email_domain_not_allowed`、`10005 invalid_email_code`、
  `10006 email_code_expired`、`40001 rate_limited`（同一邮箱连续失败过多）。

### GitHub OAuth 参数

- `GET /api/v1/auth/github/start?code_challenge=<≥43 字符 base64url>&code_challenge_method=S256&app_state=<22–128 字符>`
  缺少 `code_challenge_method=S256` 或参数不合法直接返回 `10007 github_auth_failed`。
- `GET /api/v1/auth/github/callback` 由后端接收，只通过 deep link 回传一次性 `code`（默认 90 秒）与 `app_state`。
- `POST /api/v1/auth/github/complete`：请求 `{ "code": "...", "codeVerifier": "<43–128 字符>", "deviceId": "可选" }`，
  `code` 单次有效、PKCE verifier 必须与 start 时的 challenge 匹配。


## 安全边界

本期凭据下发有两条分支：老 App 走 HTTPS 明文 JSON（兼容保留），新 App
走 ECDH 加密分支（`keyType=x25519-xchacha20poly1305-v1`，见本文 §ECDH
与 `APP_UPDATE_ECDH_V1.md`）。Android 将 WebDAV 用户名和密码限制在进程内存中，过期、401、角色变化和登出时清除；不写入 Room、DataStore、普通文件或日志。QQ provider token 仅用于一次后端换取应用会话，并在回调后同步清除 OpenSDK 会话。后端当前是静态共享 WebDAV 账号（`expiresAt` 不能撤销密码）；经确认上游只支持固定账号，维持该模型，以短期 TTL 加发放审计为缓解，不再推进动态临时账号。

加密分支用临时 X25519（每次请求新生成、用完清零，不内置长期密钥、不进
Keystore）+ HKDF-SHA256 域隔离 + XChaCha20-Poly1305（AAD 绑 `keyType`），
Android 侧用 BouncyCastle 轻量 API 实现（禁手写原语，见 `AGENTS.md`
§Crypto Rules）。具体字段与向量见 `APP_UPDATE_ECDH_V1.md`。

## 构建配置

真实模式通过未提交的 Gradle 属性注入：

```properties
apiBaseUrl=https://api.example.com/
demoMode=false
```

仓库不保存真实后端地址、GitHub Client Secret、QQ AppKey 或 WebDAV 密码。QQ AppID `1905483457` 是必须内置 APK 和 `tencent<AppID>` 回调 scheme 的公开标识，不属于 secret。Debug 默认使用显式 Demo 模式；真实网络错误不会自动显示 Mock 数据。

## 仓库版本检查

设置页手动读取仓库根目录 `latest_version.txt`，格式为 `latest_version=x.x.x` 和 `update_url=https://...`。客户端使用 `BuildConfig.VERSION_NAME` 的完整三段数字版本逐段比较，不使用 `versionCode`；仅当远端版本更高时显示下载提示，并通过系统浏览器打开经过 HTTPS 校验的更新地址。本地版本大于或等于远端版本时只提示已是最新版本。（过渡方案：App 接入后端 `GET /update/info` + `POST /update/resolve` 加密下发后，改从后端取更新地址，本节作废，见 `APP_UPDATE_ECDH_V1.md`。）

## Android 直连 WebDAV

凭据拿到后，Android 使用独立的 OkHttp WebDAV 客户端直接执行：

- `PROPFIND`：目录列表，`Depth: 1`，流式 XML 解析
- `HEAD`：长度、ETag、Last-Modified、Range 能力
- `GET`：普通和 Range 下载，校验 `206` 的 `Content-Range`
- `PUT`、`MKCOL`、`DELETE`、`MOVE`、`COPY`：仅 `READ_WRITE` 凭据允许构造请求

Basic Auth 按请求附加，不使用全局拦截器；跨源重定向被禁止。所有路径以解码后的安全 segment 表示，拒绝 `.`、`..`、斜线、反斜线、控制字符、编码分隔符和越过 credential root 的 href。

WebDAV `401` 只允许一次：失效当前 credential generation，单飞重新获取，重建请求后重试；第二次仍为 401 即返回未授权错误，禁止循环。

## 后续阶段

GitHub OAuth callback 由后端 HTTPS 接收，后端只通过 App deep link 返回短期一次性 code；App 以 PKCE verifier 兑换会话 token。QQ 登录仅在用户同意隐私政策且已安装支持 SSO 的手机 QQ 或 TIM 时，通过官方 Android OpenSDK 拉起对应客户端，不提供 H5 登录入口；SDK 返回的 provider token 和 OpenID 立即交给后端校验并换取应用会话。随后 App 再请求短期 WebDAV 凭据。URL 中禁止放应用 access/refresh token、WebDAV 地址、账号或密码。

下载 Room 仅持久化任务所有者、远程安全路径、进度、状态和续传校验信息；上传 Room 另行持久化任务所有者、批次、远端路径、SAF `content://` 来源 URI、进度和状态。WebDAV 地址、用户名、密码及短期解析 URL 均不进入数据库。下载前台服务按用户最多同时传输三个文件，超过限制的任务保持等待并在任一槽位释放后立即补位；文件先写入应用内部目录的 `.part`，仅在强 ETag 或原始 Last-Modified 匹配且 `206 Content-Range` 有效时追加，完成后通过 FileProvider 打开。

管理员账号可通过系统文件选择器一次选择一个或多个文件，也可选择完整文件夹，可输入名称新建文件夹，并可重命名、移动、复制、删除云端文件或目录。上传使用独立 Room 队列和前台服务，最多同时传输三个文件；超过限制的文件保持等待，任一文件完成、失败或取消后立即领取下一个。文件夹先展开为安全相对路径并按父级顺序创建远端目录，目录创建不占文件并发槽位，文件夹根目录、子目录、文件和空目录均保留；单个文件各占一个并发槽位。上传先写入同目录任务专属临时名，完成后用 `MOVE` 提交，成功任务在同一 Room 事务中自动从队列清除，失败和取消任务继续保留供重试或删除。默认禁止覆盖同名文件；远端已有同名目录时复用该目录并继续按原相对路径创建内容，取消或失败后的重试从零开始。SAF 只读授权可随未完成任务持久化，WebDAV 凭据仍仅驻留进程内存。重命名固定在原父目录通过 `MOVE` 完成，校验新名称且不允许覆盖同名目标；移动和复制通过云端目录选择器确定目标位置并保留原名称。复制先在目标父目录的唯一临时目录中执行原生 `COPY`，再通过 `MOVE` 提交；服务端对 `COPY` 返回兼容性错误时，客户端改用条件 `GET` 与流式 `PUT` 递归复制到新的临时目录，不写入本地持久存储，失败或取消只清理临时目录。普通用户不显示上传页及其他写操作，READ_ONLY 凭据也会在网络请求构造前拒绝写入。

支持的文件可通过凭据化 WebDAV `GET` 直接在内存中预览，不创建下载任务、不写入文件或缓存。纯文本、常见代码/配置、RTF、DOCX/ODT 文本内容以及 JPEG、PNG、WebP、BMP、静态 GIF 受支持；旧版二进制 DOC、PDF、SVG、APK 和压缩包不显示预览入口。文本使用有限前缀，图片与文档使用完整编码大小上限；Range 被忽略时仍由流读取边界兜底，Office 容器同时限制 ZIP 解压量和 XML 复杂度。

管理员可在线编辑完整加载的纯文本预览。保存使用保留原编码和 BOM 的 WebDAV `PUT`，并且仅在本次预览 GET 返回有效强 ETag 时开放编辑，通过 `If-Match` 防止覆盖并发修改。普通用户、截断文本、未知或无法无损写回的编码、缺少强 ETag 的文件，以及 RTF、DOCX、ODT 和图片均隐藏编辑入口。

## ECDH 加密下发（v1，`keyType=x25519-xchacha20poly1305-v1`）

新 App 在以下两个接口携带临时 X25519 公钥即进入加密分支；不带则走原明文字段（兼容老 App）：

- `POST /api/v1/webdav/credential`：请求 `{ "clientPublicKey": "<base64url 裸 32B>", "keyType": "x25519-xchacha20poly1305-v1" }`，响应 `data.encryptedCredential = { serverPublicKey, nonce, ciphertext, keyType }`，明文字段省略。
- `POST /api/v1/update/resolve`：请求在 `encryptedUrl` 之外加 `clientPublicKey/keyType`，响应 `data.encryptedUrl` 为同形 envelope，明文 `url` 省略。

构造（与后端 `internal/pkg/crypto/ecdh.go` 头注释保持一致）：`shared = X25519(己方私钥, 对方公钥)`，`salt = serverPub || clientPub`（固定顺序），`info = "webdavbox-ecdh-v1|" + scope`（`credential` / `update`），`key = HKDF-SHA256(salt, shared, info, 32)`，`密文 = XChaCha20-Poly1305(key, 随机 24B nonce, 明文 JSON, AAD=keyType)`。密钥对每次临时生成、不持久化；解密只驻进程内存，遵守既有“不写 Room/文件/日志”边界。`update/resolve` 的兑换为单次有效：同一 `encryptedUrl` 第二次兑换返回 `update_url_expired`（30001）。App 端实现细节（BC 类用法、测试向量、联调清单）见 `APP_UPDATE_ECDH_V1.md`。

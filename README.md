# Cloudflare Email Worker 收件箱

把发到你域名邮箱的邮件路由到 Cloudflare Worker，自动解析并存入 KV，再用一个网页显示出来——一个极简版的个人收件箱。

功能：

- 接收邮件：`email()` 处理器解析发件人、主题、正文、邮件头、附件信息
- 网页收件箱：列表、全文查看、关键词搜索、删除；列表 15 秒自动刷新，并可手动刷新
- 邮件保留：最多保留最新 100 封，超出部分自动删除最旧的（见下方「邮件保留策略」）
- 域名邮箱设置页（`/settings`）：登录后可通过 Cloudflare API 检查并配置收信域名（Email Routing、收信路由规则、Worker 自定义域名）
- JSON API：给程序化调用留了口子
- 可选密码保护：设置 `INBOX_PASSWORD` 后打开网页先跳 `/login` 登录页，登录状态用 HttpOnly Cookie 保持，并可退出登录
- 可选转发：同时把邮件转发一份到你已验证的邮箱

## 部署步骤

### 0. 前提

- 一个 Cloudflare 账户
- 一个 DNS 托管在 Cloudflare 的域名（例如 `example.com`）
- 本地装好 Node.js 22+（当前版 Wrangler 要求 Node ≥ 22.19，低版本 Node 请先升级，否则 `wrangler` 会拒绝运行并提示升级）

### 1. 创建 KV 命名空间

```bash
npm install
npx wrangler login
npx wrangler kv namespace create MAILBOX
npx wrangler kv namespace create MAILBOX --preview
```

把输出的 `id` 和 `preview_id` 填入 `wrangler.jsonc` 中对应的位置（替换 `REPLACE_WITH_KV_ID` 等占位符）。

### 2.（可选）设置网页密码

```bash
npx wrangler secret put INBOX_PASSWORD
```

设置后，打开收件箱网页会先跳到 `/login` 登录页，输入你设的密码才能进入收件箱；登录状态通过 HttpOnly Cookie 保持（HMAC-SHA256 签名、7 天有效期），页面右上角有「退出登录」。**强烈建议设置**，否则任何人都能看到你的邮件。或者在第 5 步用 Cloudflare Access 保护，二选一即可，不要裸奔。

登录相关行为：

- **未设置** `INBOX_PASSWORD`：保持原行为，网页不要求登录。
- **未登录**访问 `/` 或 `/mail/*`：303 跳转到 `/login`（带 `?next=` 原地址）；`/api/*` 返回 401。
- **登录成功**：写入名为 `inbox_session` 的 Cookie，值为 `过期时间.HMAC签名`，不含明文密码；Cookie 带 `HttpOnly`、`SameSite=Lax`，HTTPS 下自动加 `Secure`。
- **退出登录**：页面右上角按钮或访问 `/logout`，清除 Cookie 并跳回登录页。注意这是无服务端会话存储的方案，被清除的 Cookie 在到期前本身仍有效；如需让所有会话立即失效，改一次 `INBOX_PASSWORD` 再重新部署。
- **HTTP Basic Auth 仍然兼容**：任何用户名 + 该密码即可通过（如 `admin` + 密码），方便脚本或旧客户端调用 `/api/*`。
- **设置页需要密码**：`/settings` 只在设置了 `INBOX_PASSWORD` 并登录后开放。未设置密码时设置页被禁用，因为它能修改域名的 DNS。

### 2.5（可选）配置域名邮箱（设置页）

设置页 `/settings` 可以在浏览器里检查并配置收信域名，不必手动去控制台逐项设置。默认值为：

| 项目 | 默认值 |
| ---- | ---- |
| 域名 | `xx.com` |
| 收信地址本地部分 | `ems`（收信地址即 `ems@xx.com`，本地部分可在页面修改） |
| 收件箱访问地址 | `https://ems.xx.com/`（会绑定为本 Worker 的自定义域名） |

页面上有两个按钮：

- **检查状态**（只读）：查找域名 zone；查看 Email Routing 是否开启；查看收信地址是否已有路由规则、规则是否发送到本 Worker；查看收件箱域名是否已绑定到本 Worker。每一项都会显示结果，失败时显示 Cloudflare 返回的错误信息。
- **一键配置**：按顺序执行：
  1. 开启该域名的 Email Routing（会添加并锁定 MX、SPF 记录）；
  2. 创建 Custom address 规则：收信地址 `ems@xx.com` → Send to a Worker → 本 Worker；
  3. 把 `ems.xx.com` 绑定为本 Worker 的自定义域名。

  任一步失败就停止，并显示 Cloudflare 的错误信息。已经存在的规则如果指向其他目标，**不会被覆盖**，页面会提示你去控制台处理。

> ⚠️ **一键配置会修改域名的 MX 记录。** 如果该域名原本在用其他邮箱服务（Google Workspace、企业邮箱等），开启 Email Routing 后这些邮件的收发可能中断。页面要求勾选确认后才会执行。如需撤销，可在 Cloudflare 控制台的 **Email → Email Routing** 中关闭。

#### 2.5.1 创建 API Token

1. 登录 Cloudflare 控制台，进入 **My Profile → API Tokens → Create Token**，选择 **Create Custom Token**。
2. 添加以下权限（控制台中的分类名称可能略有不同，以实际显示为准）：

   | 范围 | 权限 | 用途 |
   | ---- | ---- | ---- |
   | Zone | Zone · Read | 按域名查找 zone |
   | Zone | Zone Settings · Read | 读取 Email Routing 是否开启 |
   | Zone | Zone Settings · Edit | 开启 Email Routing |
   | Zone | DNS · Edit | 写入 MX / SPF 记录 |
   | Zone | Email Routing Rules · Read | 列出收信路由规则与 catch-all 规则 |
   | Zone | Email Routing Rules · Edit | 创建、删除收信路由规则 |
   | Account | Workers Scripts · Edit | 绑定 Worker 自定义域名 |

3. **Zone Resources** 选择该域名（如 `xx.com` 所在的 zone）；**Account Resources** 选择你的账户。
4. 创建后复制 token（只显示一次）。

#### 2.5.2 设置 secret 与变量

```bash
npx wrangler secret put CF_API_TOKEN      # 粘贴上一步的 token
```

`CF_ACCOUNT_ID` 和 `CF_ZONE_ID` 是非机密变量，已在 `wrangler.jsonc` 的 `vars` 中声明且默认留空：
- `MAIL_DOMAIN`（可选）：设置页默认域名；不填则按访问域名自动推导（如 ems.xx.com → xx.com），设置页里也可手动改成任意域名。

- `CF_ZONE_ID`：留空时按域名自动查找。若填写，必须是该域名的 zone ID，否则设置页会拒绝。
- `CF_ACCOUNT_ID`：留空时从 zone 信息中读取。

修改变量后执行 `npm run deploy` 生效。

**安全说明**：token 只从 Worker 的 secret 读取，设置页和日志中都不会显示。Worker 名称在代码中固定为 `cloudflare-email-inbox`，必须与 `wrangler.jsonc` 中的 `name` 一致。

**限制**：设置页只支持 zone 本身（如 `xx.com` 必须是 Cloudflare 中的一个 zone）。路由规则只检查第一页的结果；如果账户规则很多，请到控制台确认。

### 3. 部署 Worker

```bash
npm run deploy
```

部署成功后会得到一个 `https://cloudflare-email-inbox.<你的子域>.workers.dev` 网址。

### 4. 开启 Email Routing 并绑定地址

1. 进入 Cloudflare 控制台 → 打开你的域名 → **Email**（电子邮件）→ **Email Routing**，按引导启用（会自动添加所需的 MX / TXT 记录）。
2. 进入 **Routing Rules**（路由规则）→ **Create rule**（不同界面版本措辞略有差异）。
3. 选择 **Custom address**，填一个地址，例如 `hello@example.com`（也可以启用 catch-all）。
4. 动作选择 **Send to a Worker**，选中部署好的 `cloudflare-email-inbox`，保存。

之后给这个地址发邮件，内容会自动出现在收件箱网页里。

### 5.（可选）绑定自己的子域名看收件箱

例如想用 `inbox.example.com` 打开收件箱：

- 在 `wrangler.jsonc` 里取消 `routes` 那几行的注释，把 `inbox.example.com` 改成你的子域名，重新 `npm run deploy`；或
- 在控制台 Worker 设置 → **Domains & Routes** 里手动添加。

若使用自有子域名，建议同时在 Cloudflare Access 里为该域名建一个应用并限制登录邮箱，效果比 Basic Auth 更友好。

### 6.（可选）同时转发到 Gmail 等邮箱

在 `wrangler.jsonc` 的 `vars.FORWARD_TO` 填一个**已在 Cloudflare 中验证过**的邮箱地址（如你的 Gmail），邮件会一边存入收件箱、一边转发过去；留空则不转发。改完重新部署生效。

## 本地开发与测试

```bash
npm run dev        # 启动本地 Worker（KV 使用本地模拟）
npm test           # 运行单元测试（收信解析 / 页面渲染 / XSS 转义 / 登录 / 列表缓存 / 设置页与 Cloudflare API mock）
```

> 说明：`wrangler.jsonc` 中的 `compatibility_date` 设为 2026-12-01，需要较新的 Wrangler（≥4.177）支持；若你的 Wrangler 报 "newest date supported" 错误，说明版本太旧，运行 `npm install` 用项目锁定的版本（需 Node ≥22），或把日期改低到报错信息里提示的上限。

本地用一条 curl 模拟投递邮件（需带 `Message-ID` 头，且 Wrangler 需为支持本地邮件端点的版本）：

```bash
curl --request POST 'http://localhost:8787/cdn-cgi/local/email' \
  --url-query 'from=alice@example.com' \
  --url-query 'to=hello@example.com' \
  --data-raw 'From: Alice <alice@example.com>
To: hello@example.com
Subject: Test Email
Message-ID: <test-1@example.com>
Content-Type: text/plain; charset=utf-8

Hello from local test.'
```

然后打开 `http://localhost:8787` 就能看到这封邮件。

本地测试登录：若设置了 `INBOX_PASSWORD`，访问 `http://localhost:8787/login` 用密码登录；未设置则直接进收件箱。

### 邮箱地址管理

设置页下半部分列出并管理该域名（默认 `xx.com`，可在页面输入其他域名）的收信地址：

- **列表**：打开设置页或点击「刷新列表」时，调用 `GET /zones/{zone_id}/email/routing/rules` 分页（每页 50 条）读取全部规则，直到 `result_info.total_count` 读完为止，不只读第一页。每条显示收信地址、规则名、启用/停用状态与动作（发送到 Worker、转发到邮箱、丢弃等）。catch-all 规则单独用「catch-all」标签标出，读取接口为 `GET /zones/{zone_id}/email/routing/rules/catch_all`。
- **新建**：填写本地部分（默认 `ems`）和域名，创建一条 Custom address 规则（`matchers: literal to=<地址>`，`actions: worker=cloudflare-email-inbox`）。
  - 地址已存在时直接提示，**不覆盖**已有规则；
  - Email Routing 未开启时提示先使用「一键配置」开启（需勾选 MX 修改确认）。
- **删除**：每条普通规则都有「删除」按钮，点击后进入确认页，写明将删除的地址（如 `ems@xx.com`），再次点击「确认删除」才会调用 `DELETE /zones/{zone_id}/email/routing/rules/{rule_id}`。
  - 删除前会重新读取规则，只允许删除本域名（地址以 `@域名` 结尾）下的规则；
  - 删除失败时原样显示 Cloudflare 返回的错误码与信息；
  - **catch-all 规则不提供删除按钮**，直接提交其 ID 也会被拒绝。社区反馈显示规则接口删除 catch-all 会返回错误（code 2020），因此这里不提供删除，如需更改请在 Cloudflare 控制台处理。
- 每次新建或删除后会重新读取列表，显示最新状态。所有操作都需要登录并通过 CSRF 校验，API Token 不会在页面中显示。

### 验证码自动提取

收信时，从主题和正文中提取关键词附近的 4–8 位数字作为验证码（关键词如 `验证码`、`校验码`、`code`、`OTP`、`verification`）。只有关键词附近有数字才会提取，不会把随机数字当作验证码。日期、时长、年份和 11 位手机号不会被识别为验证码。

提取结果保存在邮件记录和摘要索引中。列表卡片和详情页会醒目显示验证码，并提供「复制验证码」按钮。旧邮件没有这个字段，页面会直接跳过，不影响显示。识别结果有误时，以原邮件为准。

### 登录页 Turnstile 人机验证（可选）

默认关闭。只有同时配置 `TURNSTILE_SITE_KEY`（变量）和 `TURNSTILE_SECRET_KEY`（secret）时，登录页才会显示 Turnstile 组件，并在服务端校验 token。校验失败、token 缺失或校验请求出错，都会拒绝登录，且不会检查密码。两者缺一个时，登录页与之前完全一致。

开通步骤：

1. 打开 Cloudflare 控制台 → **Turnstile** → **Add widget**。Hostname 填写收件箱的域名，例如 `ems.[xx.com]`。Widget mode 选择 Managed。
2. 复制 **Site Key**，设置为变量 `TURNSTILE_SITE_KEY`。可以写在 `wrangler.jsonc` 的 `vars` 中，也可以在 Workers 控制台的 Variables 中设置。
3. 复制 **Secret Key**，在项目目录执行 `npx wrangler secret put TURNSTILE_SECRET_KEY` 并粘贴。
4. 执行 `npx wrangler deploy` 重新部署，然后打开 `https://ems.[xx.com]/login`，确认出现验证组件。

注意：Turnstile 只作用于网页登录表单。Basic Auth（用于 `/api/*`）不经过 Turnstile。

## 邮件保留策略

收件箱最多保留**最新 100 封**邮件。每封新邮件存入 KV 后，Worker 会检查总数，超出部分按收信时间从旧到新删除。

- **KV 消耗**：每封新邮件固定做 1 次 `list`（只取 key 名，不逐封读取内容）。正常情况下超出的只有 1 封，因此只多 1 次 `delete`。
- **一次性清理**：如果部署前已经存了超过 100 封，第一封新邮件到达时会一次性删到 100 封。若数量很大，Free 计划单次请求的子请求上限（50 次）可能不够，此时会记录错误，并在之后每封新邮件到达时继续清理，直到降到 100 封。
- **删除失败**：某次删除失败不会让邮件投递失败（邮件已经存好），会记录日志并在下一封邮件到达时重试。
- **顺序依据**：KV key 以收信时的毫秒时间戳开头，按 key 排序即按收信时间排序。
- **可见性**：KV 列表是最终一致的，刚写入的 key 偶尔要稍后才能被列出，所以清理可能晚一封生效，但不会丢失最新邮件。

## 接口一览

| 方法 | 路径 | 说明 |
| ---- | ---- | ---- |
| GET | `/` | 收件箱网页（支持 `?q=关键词` 搜索） |
| GET | `/mail/<id>` | 查看邮件全文 |
| POST | `/mail/<id>` | 删除邮件（页面表单用） |
| GET | `/api/emails` | JSON 列表（字段：id、from、to、subject、preview、code（验证码，可能为 null）…；支持 `?q=` 搜索；`fetchedAt` 为缓存生成时间） |
| GET | `/api/emails/<id>` | JSON 全文（含 text / html / headers / attachments 信息） |
| DELETE | `/api/emails/<id>` | 删除邮件 |
| GET | `/settings` | 域名邮箱设置页（需登录；未设置 `INBOX_PASSWORD` 时禁用） |
| POST | `/settings` | 检查状态（`action=check`）、一键配置（`action=apply`，需 `confirm=1`）、新建邮箱（`action=create_address`）、删除邮箱（`action=delete_ask` 出确认页，`action=delete_rule` 且 `confirmDelete=1` 才真正删除）；需表单 CSRF 令牌 |
| GET | `/login` | 登录页（未登录时跳转目标，支持 `?next=`、`?error=1`） |
| POST | `/login` | 提交密码，成功后写入会话 Cookie 并跳转（启用 Turnstile 时需先通过人机验证） |
| GET/POST | `/logout` | 清除会话 Cookie 并跳转登录页 |
| GET | `/health` | 健康检查（无需登录） |

## 项目结构

```
cloudflare-email-inbox/
├── src/
│   └── index.js          # Worker 全部逻辑（收信 + 网页 + API）
├── test/
│   └── worker.test.js    # 单元测试
├── wrangler.jsonc        # Worker / KV 配置
├── package.json
└── README.md
```

## 已知限制与升级方向

这个版本主打简单，面向个人小流量使用：

- **存储用 KV**：KV 是最终一致性的。邮件数量被限制在最新 100 封（见「邮件保留策略」），因此列表扫描总能覆盖全部邮件。如果你需要保留更多邮件或做全文检索，请换成 D1 或 Durable Object SQLite。
- **列表缓存 15 秒**：列表页与 `/api/emails` 的列表结果用 Cache API 缓存 15 秒，自动刷新命中缓存、不消耗 KV 读取次数。收到新邮件、清理旧邮件或删除邮件时，所有缓存（包括各个 `?q=` 搜索结果）会立即失效，下一次刷新就能看到最新状态。手动点「刷新」（`?force=1`）会强制绕过缓存。
- **附件只存信息不存内容**：列表里能看到附件名、类型和大小，但不能下载。需要下载时，把附件存入 R2 并在记录里存 key，是自然的升级路径。
- **正文只显示纯文本**：HTML 正文会被转成纯文本显示，避免邮件里的脚本和钓鱼内容在你的收件箱里执行；完整 HTML 留在 API 的 `html` 字段里。
- **单封邮件上限 25 MiB**：这是 Cloudflare 入站邮件的限制。

## 安全提醒

- 收件箱网页默认**不要**裸露公网：要么设 `INBOX_PASSWORD`（启用 `/login` 登录页 + HttpOnly 会话 Cookie），要么用 Cloudflare Access 保护。
- 设置页的 `POST` 操作同时校验：登录会话、`Origin` 头必须与当前站点一致、表单中的 CSRF 令牌（由 `INBOX_PASSWORD` 派生）。
- `CF_API_TOKEN` 只放在 secret 中，权限按上表最小化配置；不再需要时可在控制台吊销。
- 页面对所有邮件内容做了 HTML 转义并设置了严格 CSP，邮件里的脚本不会执行。
- 不要把收件地址公开撒到论坛等地方，这个邮箱没有垃圾邮件过滤，公开后很快会被刷爆（KV 里很快堆满广告）。

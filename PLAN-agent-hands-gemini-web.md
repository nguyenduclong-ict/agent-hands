# Plan: muse-device-agent → agent-hands (cắm được cho Gemini web)

- Lập: 2026-12-21. Đại ca duyệt 09:46, 09:50 ra lệnh nguyên văn:
  **"làm full toàn bộ 4 phase, gộp chung 1 đợt release"** — một PR
  duy nhất (`feat/agent-hands-full`), Phase 4 trong PR chỉ chuẩn bị
  release; merge/tag/release/rename GitHub/cài GPU-VM-1/cập nhật
  connector chờ Đại ca duyệt PR + screenshot rồi làm một đợt.
- Trạng thái: **đã release v0.5.0 ngày 2026-12-21** — Đại ca duyệt
  PR #5 10:47, merge commit `2ce48a0`, repo đổi tên
  `nguyenduclong-ict/agent-hands` (URL cũ redirect), tag `v0.5.0`,
  workflow Release success 18m4s, asset
  `agent-hands_0.5.0_x64-setup.exe` 4,966,451 bytes, SHA-256
  `a6d29d4b35322faac2485cd8a40c7cbbaba7f695af056dbb18940f13a219fba2`
  (NSIS thật, FileVersion/ProductVersion 0.5.0). Chưa kiểm chứng:
  cài/nâng cấp trên GPU-VM-1 (Đại ca tự cài), tài khoản Gemini/
  ChatGPT của Đại ca, DCR thật qua tunnel, Credential Manager/
  autostart sau rename.
- Baseline của mình: `main` @ `290054e`, v0.4.2, 22 tools, checkout `~/workspace/muse-agent`,
  repo `nguyenduclong-ict/muse-device-agent`, đang chạy thật trên GPU-VM-1.
- Tham chiếu: https://github.com/luckfu/gemini-hands @ `7ebd83f` (README, 17 tools).
  Chỉ học danh sách tool/cơ chế auth; không chép code (repo đó Go + MIT, mình Rust/Tauri).

## Mục tiêu

1. Đổi tên repo/app thành **agent-hands** — một MCP "hands" trung lập, không gắn với Muse.
2. Cắm được cho **Gemini web** (custom connector) dùng thật, đồng thời Emi vẫn dùng như cũ
   qua Bearer API key. Hai đường auth song song trên cùng một server/hostname.
3. Bổ sung các tool còn thiếu so với gemini-hands.
4. Đổi tên tool: `run_background` → `run_task`, thêm `manage_task` quản lý task,
   `file_link` → `get_file_link`.

Ngoài phạm vi đợt này: stdio mode/headless CLI, Tailscale Funnel mode, OS sandbox
(Windows của gemini-hands cũng `sandbox: none`; mình giữ permission mode + approval hiện có,
vốn chặt hơn), đổi mô hình multi-project thành single-workspace.

## Hiện trạng đã kiểm chứng

### Đối chiếu tool (gemini-hands 17 ↔ mình 22)

| gemini-hands | Mình hiện có | Kết luận |
|---|---|---|
| `read_file` | `read_file` (+ ảnh MCP, sha256, offset/limit) | Đủ, mình hơn |
| `write_file` | `write_file` | Đủ |
| `edit_file` | `edit_file` + `undo_edit` | Đủ, mình hơn |
| `list_dir` | `list_dir` | Đủ |
| `grep_search` | `grep` | Tương đương, khác tên |
| `find_by_name` | `glob` | Tương đương, khác tên |
| `run_command` | `run_command` | Gần đủ; thiếu cơ chế chờ rồi trả task id (xem dưới) |
| `manage_task` (list/status/send_input/kill) | `list_jobs`/`get_job_output`/`kill_job` | Thiếu `send_input` (job đang chạy stdin = null); cần gộp thành `manage_task` |
| `code_outline` | — | **Thiếu** |
| `execute` + `poll_execution` + `cancel_execution` (Code Mode) | `batch_call` (một phần) | **Thiếu** |
| `session_memory` | — | **Thiếu** |
| `manage_plan` | — | **Thiếu** |
| `workspace_context` | `get_project_context` (rộng hơn) | Tương đương về vai trò, khác tên/shape |
| `list_skills` | nằm trong `get_project_context` | Thiếu bản standalone |
| `server_info` | `system_status` (rộng hơn) | Tương đương, khác tên |

Mình có mà họ không: `list_projects`, `upload_*` (5 tool chunked binary), `get_file_link`
(sau đổi tên), `batch_call`, `undo_edit`, MCP proxy theo project (`mcp__<server>__<tool>`).
Giữ nguyên tất cả.

Hành vi họ có mà mình chưa, đáng lấy:

- `initialize` trả `instructions` (tool guide + workspace root + AGENTS.md/CLAUDE.md +
  index skills) và `serverInfo.title`/`icons`. Mình hiện chỉ trả name/version.
- Tool annotations (`readOnlyHint`/`destructiveHint`) — Gemini dùng để hỏi xác nhận
  trước tool phá hủy.
- `run_command` chờ tối đa `holdMs` (45s) rồi trả task id thay vì giết lệnh;
  `IsDaemon` cho lệnh chạy nền ngay.
- Session scope: Gemini mở MCP session mới cho mỗi batch tool call, nên
  `session_memory`/`manage_plan`/execution handle phải scope theo **OAuth client**,
  không theo MCP session; hết hạn sau 2 giờ không hoạt động.

### Auth: Gemini web dùng gì, mình thiếu gì

Gemini web (custom connector) là OAuth client: nhập MCP URL `https://…/mcp`, để trống
Client ID/Secret thì Gemini tự đăng ký client qua **Dynamic Client Registration
(RFC 7591)**, rồi chạy **Authorization Code + PKCE S256**; trang authorize của server
là nơi chủ máy nhập owner password (không phải mật khẩu Google). Server phải publish
metadata discovery và allowlist các redirect URI của Google
(`https://oauth-redirect*.googleusercontent.com/…`, 6 biến thể r/a × prod/sandbox/test).
Google gắn connector theo hostname — hai connector test trên cùng một host sẽ 401.

Mình hiện chỉ có: `Authorization: Bearer <api-key>` (constant-time, khóa 60s sau
10 lần sai), Host guard, và các route `/health`, `/file`, `/projects`, `/mcp`
(`crates/muse-device-agent-core/src/server.rs`). **Chưa có bất kỳ mảnh OAuth nào**
(không `.well-known`, không `/register`, `/authorize`, `/token`) nên Gemini web
hiện không cắm vào được. Bearer API key vẫn giữ cho Emi và client MCP thường
(gemini-hands cũng giữ bearer token song song OAuth).

## Quyết định mặc định (Đại ca phủ quyết thì sửa plan)

1. **Tên tool cũ**: tên mới là canonical trong `tools/list`; tên cũ
   (`run_background`, `file_link`, `list_jobs`, `get_job_output`, `kill_job`)
   giữ làm alias ẩn (không liệt kê, ghi history kèm cảnh báo deprecated) trong
   đúng 1 release để cron/agent/connector của Emi không gãy, xóa ở release kế.
2. **Không nhân đôi tool tương đương** (`grep_search`, `find_by_name`, `server_info`):
   giữ `grep`/`glob`/`system_status`. Gemini đọc schema là dùng được; thêm alias
   chỉ làm phình tools/list và rối model. Riêng `workspace_context` + `list_skills`
   thì thêm thật, vì Gemini không có `params.cwd` như client của Emi — hai tool này
   nhận `cwd` tùy chọn trong arguments và mặc định vào project mặc định (mục 4).
3. **Tauri identifier giữ `com.muse.agent`** để bản agent-hands nâng cấp tại chỗ
   thay bản cũ, không cài song song hai app. Đổi: productName, title, crate
   (`agent-hands-core`), package name, installer/asset name, `serverInfo.name/title`,
   `/health.service`, thư mục dữ liệu (`agent-hands-data`, migrate từ
   `muse-device-agent-data` → `muse-agent-data` theo chuỗi legacy sẵn có),
   credential service name (đọc fallback service cũ như cơ chế rename lần trước).
   File key giữ nguyên giá trị (link `/file` cũ không chết); prefix `mf_` chỉ áp
   cho key mint mới nếu đổi, key cũ vẫn verify được.
4. **Project mặc định cho client OAuth**: thêm cài đặt trong UI "Project mặc định"
   (mặc định: project đầu tiên đã đăng ký). Tool gọi không kèm `cwd`/path tuyệt đối
   thì resolve vào project này — Gemini vào là làm việc được ngay, vẫn gọi
   `list_projects` để chuyển project bằng `cwd` trong arguments.
5. **Owner password riêng cho OAuth**, sinh tự động, hiện/đổi trong UI tab Kết nối,
   lưu dạng hash. Không dùng chung API key (API key là full-control cho Emi;
   owner password chỉ để approve trang authorize).
6. **Scope phiên** cho `session_memory`/`manage_plan`/`execute`: theo principal
   (OAuth `client_id`, hoặc fingerprint của API key), TTL 2 giờ idle, trần như
   gemini-hands (64 keys, 256 KB/entry, 2 MB/scope; plan 25 steps + 25 findings).
7. **Version**: đợt này là v0.5.0 (đổi tên + breaking tool names + OAuth).

## Các phase

### Phase 0 — Kiểm chứng trước khi code (nửa buổi)

- [ ] Đại ca mở Gemini web → Customize/Settings → Connectors/Connected Apps →
      + Custom, xác nhận tài khoản của anh thêm được custom connector
      (tính năng có giới hạn tài khoản/khu vực; không có thì dừng, khỏi xây OAuth).
- [x] Spike chọn engine — **chọn Rhai 1.27** (dependency mới ghi rõ):
      pure Rust, nhẹ hơn Boa/deno_core (V8 phình installer/build
      Windows); `Engine::new_raw()` + feature `no_module`/`no_time`
      + shadow `sleep` ⇒ không import/fs/network/clock ngoài
      `tools.*`; giới hạn operations/call levels/depth/size +
      progress callback cho deadline/cancel. Đã dùng thật ở Phase 3. cho `execute` (Code Mode) trên Rust: ứng viên Rhai / Boa /
      deno_core. Tiêu chí: không import, không fs/network ngoài `tools.*`,
      `gather` song song có trần, timeout + hủy được, build Windows không phình
      quá mức. Kết quả spike quyết định Phase 3 làm kiểu gì; không đạt thì
      `execute` thu về DSL cấu trúc (danh sách call + biến) và báo lại Đại ca.
- [ ] Chốt hostname test riêng cho Gemini (không dùng hostname production
      `gpuvm1.…` để thử, tránh Google gắn connector test vào host thật).

### Phase 1 — Đổi tên + tool rename + OAuth (Gemini cắm được) → v0.5.0-rc

Đổi tên:

- [ ] GitHub repo `muse-device-agent` → `agent-hands` (GitHub tự redirect URL cũ);
      cập nhật remote ở checkout local, đổi tên thư mục checkout khi tiện.
- [x] Code/UI/release theo quyết định 3; README/SPEC viết lại định vị
      "local MCP hands for AI agents (Gemini web, Muse, …)".
- [x] Migration dữ liệu + credential có test (nâng cấp từ v0.4.2 giữ nguyên
      config, projects, API key, file key, history, jobs).

Tool rename:

- [x] `run_background` → `run_task` (giữ `idempotency_key`, trả `task_id`;
      vẫn nhận `job_id` trong response chuyển tiếp 1 release).
- [x] `manage_task {action: list|status|output|send_input|kill, task_id?, …}`
      gộp `list_jobs`/`get_job_output`/`kill_job`; `send_input` cần job spawn
      với stdin pipe thay vì null + ghi được nhiều lần, đóng stdin tùy chọn;
      permission gate như kill (Normal mode: send_input vào task đang chạy
      là Allow, kill giữ nguyên luật cũ).
- [x] `file_link` → `get_file_link`.
- [x] Alias ẩn cho 5 tên cũ + test alias không xuất hiện trong `tools/list`.
- [x] `run_command` thêm `wait_ms_before_async` + `is_daemon`: quá thời gian chờ
      thì promote thành task và trả `task_id` thay vì giết lệnh (timeout cứng
      vẫn giữ làm trần tổng).

OAuth 2.1 cho Gemini web (module mới `oauth.rs` trong core):

- [x] `GET /.well-known/oauth-protected-resource` (RFC 9728) và
      `GET /.well-known/oauth-authorization-server` (RFC 8414): issuer = origin
      HTTPS public từ hostname đã cấu hình; quảng bá `registration_endpoint`,
      `authorization_endpoint`, `token_endpoint`, `code_challenge_methods: [S256]`,
      grant types `authorization_code` + `refresh_token`.
- [x] `POST /register` (RFC 7591 DCR): chỉ chấp nhận redirect URI thuộc allowlist
      Google (`oauth-redirect`, `oauth-redirect-sandbox`, `oauth-redirect-test`
      trên `googleusercontent.com`, path `/r/…` hoặc `/a/…`); rate-limit;
      client lưu bền trong data dir, secret (nếu cấp) chỉ lưu hash.
- [x] `GET /authorize`: trang approve tối giản (HTML tĩnh, cùng phong cách UI app),
      nhập owner password → cấp authorization code dùng 1 lần, hết hạn ≤ 5 phút,
      gắn PKCE challenge + redirect_uri + resource. Sai password: rate-limit +
      khóa như auth API key.
- [x] `POST /token`: đổi code (verify PKCE S256, redirect khớp, code chưa dùng)
      lấy access token (hạn ngắn, vd 1 giờ) + refresh token xoay vòng
      (rotation + phát hiện reuse thì thu hồi cả family). Token chỉ lưu hash.
      Chấp nhận client auth cả HTTP Basic lẫn form body (Gemini dùng cả hai kiểu).
- [x] `/mcp` chấp nhận cả OAuth access token lẫn Bearer API key; 401 kèm
      `WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource"`.
      History/audit ghi principal (`oauth:<client_id>` hoặc `api-key`), không ghi token.
- [x] UI tab Kết nối: hiện MCP URL cho Gemini, owner password (hiện/đổi),
      danh sách OAuth client đã kết nối + nút thu hồi (disconnect), project mặc định.
- [ ] Static client fallback: **quyết định không làm đợt này** (DCR là
      đường chính); chỉ bổ sung nếu Gemini thật trục trặc DCR.
- [x] Test bảo mật: PKCE sai, redirect lệch, code dùng lại/hết hạn, refresh reuse,
      DCR redirect ngoài allowlist, token hết hạn/bị thu hồi, Host lạ, và
      Bearer API key cũ vẫn qua.

Nghiệm thu Phase 1 (phần trong PR): OAuth toàn flow + tool mới/alias/
promote/send_input có integration test HTTP localhost; screenshot
MOCK tab Kết nối + authorize + plan trong `screenshots/`. Phần cài
rc/Gemini thật chuyển xuống Phase 4 sau duyệt. Gốc: cài bản rc lên GPU-VM-1 (nâng cấp tại chỗ, dữ liệu còn nguyên);
Emi gọi đủ tool bằng tên mới qua connector đã cập nhật; Gemini web thêm connector
bằng hostname test → authorize bằng owner password → `tools/list` đủ →
`list_projects`, đọc 1 file, chạy 1 lệnh, `run_task` + `manage_task status/kill`
thật trên máy. Chụp màn hình UI mới cho Đại ca duyệt trước release chính thức.

### Phase 2 — Tool còn thiếu (trừ Code Mode)

- [x] `workspace_context {cwd?}`: root, AGENTS.md/CLAUDE.md inline (trần 16 KB/file),
      index skills, JSON ≤ 56 KB — dùng lại `context.rs` của `get_project_context`.
- [x] `list_skills {cwd?}`: index skills standalone (name/description/path), ≤ 56 KB,
      phần thừa vào `omitted`.
- [x] `code_outline {path, max_depth?, max_files?, include_private?}`: outline xác định
      không LLM cho Rust/TS/JS/Python/Go/C/C++/Java/C#/Ruby/PHP/Shell/Markdown
      (scanner dòng + regex, không thêm tree-sitter ở đợt này), trần output 48 KB,
      bỏ qua `.git`/`node_modules`/`target`/`dist`/…, tôn trọng allowed roots.
- [x] `session_memory {action: get|set|delete|list|clear, key?, value?}` theo
      quyết định 6.
- [x] `manage_plan {action: set|get|clear, goal?, steps?, findings?}` theo quyết định 6;
      hiện plan đang chạy trong UI app (thay cho trang `/web` của họ).
- [x] `initialize` trả `instructions` (tool guide ngắn + project mặc định +
      AGENTS.md/CLAUDE.md của project mặc định + index skills, ≤ 8 KB) và
      `serverInfo.title`/`icons` (phục vụ `/icon.png` tĩnh).
- [x] Tool annotations cho mọi tool (`readOnlyHint`, `destructiveHint`,
      `idempotentHint` khi đúng).

Sau Phase 2, `tools/list` = 22 − 5 tên cũ gộp/đổi + 3 tên mới + 5 tool mới = **25 tool**
(alias ẩn không tính).

### Phase 3 — Code Mode `execute`

- [x] `execute {code}` theo engine đã chốt ở Phase 0: gọi `tools.*` (cùng guard +
      permission classifier như call thường; `Confirm`/approval không bypass được),
      `gather` tối đa 8 call song song, trần 64 tool call / 120s / 6 execution
      đồng thời, `mem.*` dùng chung `session_memory`, log/result/error có trần
      (8/24/4 KB).
- [x] `poll_execution` / `cancel_execution` theo execution id, scope theo principal.
- [x] Test: script chạm file ngoài allowed roots bị chặn, vòng lặp vô hạn bị
      timeout/hủy, gather song song không đua ghi cùng file (serialize theo path
      hoặc báo lỗi rõ), tool phá hủy trong execute vẫn qua approval.

Sau Phase 3: **28 tool**.

### Phase 4 — Release + chuyển giao

- [x] Bump v0.5.0, merge PR #5 (`2ce48a0`), rename GitHub repo
      `nguyenduclong-ict/agent-hands`, tag `v0.5.0`, CD release success
      (18m4s), installer NSIS đã tải về kiểm chứng size/SHA-256/version.
- [ ] Đại ca cài trên GPU-VM-1, verify live: `/health`
      service=agent-hands, tools/list đủ 28, Emi regression
      (đọc file, edit, run_task, get_file_link mở được video), Gemini web connector
      chuyển sang hostname production, dùng thử 1 việc thật.
- [ ] Cập nhật phía Emi: connector doc + `client.py` allowlist tên tool mới,
      `~/AGENTS.md` mục 7, `~/MEMORY.md` + file chi tiết device-agent,
      đổi tên thư mục connector `custom.muse-device-agent` → `custom.agent-hands`
      (credential provider id giữ nguyên tới khi đăng ký lại, như lần rename trước).
- [x] README hướng dẫn cắm Gemini web (URL, để trống Client ID/Secret,
      owner password, lưu ý 1 connector/hostname) + cắm client MCP thường bằng API key.
- [ ] Release kế (v0.5.1+): xóa alias tên tool cũ sau khi rà log không còn ai gọi.

### Bổ sung 21/12 10:15 — ChatGPT plugin (cùng PR #5, một đợt release)

Đại ca duyệt bổ sung hỗ trợ ChatGPT vào PR #5, gộp một đợt v0.5.0.
ChatGPT plugin dùng cùng MCP + OAuth 2.1 (discovery/DCR/PKCE đã có);
chỉ thiếu 2 chỗ, đã patch:

- [x] Redirect allowlist DCR thêm ChatGPT:
      `https://chatgpt.com/connector_platform_oauth_redirect` (exact)
      và `https://chatgpt.com/connector/oauth/{callback_id}` (một
      segment, không query/fragment/userinfo); host/path khác reject.
      Allowlist Google cho Gemini giữ nguyên.
- [x] Issuer identification RFC 9207: metadata quảng bá
      `authorization_response_iss_parameter_supported: true`; mọi
      authorization response redirect (code và error) kèm
      `iss=<issuer khớp metadata>` — điều kiện để ChatGPT dùng
      redirect ổn định. Không làm CIMD (DCR được OpenAI hỗ trợ).
- [x] UI tab Kết nối + README ghi cả Gemini và ChatGPT
      (chatgpt.com/plugins → Add custom MCP server → OAuth, để
      trống client credentials); screenshot connection cập nhật.
- [ ] Chưa kiểm chứng: ChatGPT thật qua tunnel, tài khoản/plugin
      của Đại ca, Cloudflare có chặn egress OpenAI hay không.

## Rủi ro / điểm cần để mắt

- **OAuth là bề mặt tấn công mới** trên hostname public: DCR mở cho ai cũng đăng ký
  được client, nhưng authorize bắt buộc owner password + redirect chỉ về Google;
  vẫn phải rate-limit `/register`, `/authorize`, `/token` và audit mọi lần cấp token.
  Permission mode + allowed roots vẫn là lớp chặn cuối cho mọi tool call.
- **Hai client cùng ghi một repo** (Emi + Gemini): chưa làm write-claim theo session
  như gemini-hands ở đợt này; quy ước vận hành: một agent ghi một repo tại một thời
  điểm (luật sẵn có). Nếu thực tế đụng nhau, bổ sung claim ở đợt sau.
- **Gemini cache `initialize`/`tools/list`**: đổi tool xong phải reconnect connector
  mới thấy; `workspace_context` là đường lấy context tươi không cần reconnect.
- **Đổi tên app** có thể làm shortcut/autostart cũ trỏ sai; migration phải kiểm tra
  autostart + tray + single-instance sau nâng cấp trên máy thật.
- Execute engine là phần nặng nhất; nếu spike Phase 0 không đạt tiêu chí an toàn,
  Phase 3 tách thành đợt riêng, Phase 1–2 vẫn release độc lập được.

## Việc chờ Đại ca chốt

1. ~~Duyệt plan~~ — đã duyệt 09:46, lệnh full 4 phase một đợt 09:50.
2. Xác nhận tài khoản Gemini web thêm được custom connector + chốt
   hostname test/production (chưa xác nhận).
3. ~~Duyệt PR + screenshot~~ — đã duyệt 10:47; merge → rename
   GitHub repo → tag/release v0.5.0 đã xong 21/12. Còn: cài
   GPU-VM-1 → cập nhật connector phía Emi.

### Patch v0.5.1 — folder picker + UI full width (21/12 10:49–10:52)

Đại ca yêu cầu sau release v0.5.0:

- [x] Màn Cài đặt: ô đường dẫn thư mục (Thêm project — ô path thư mục
      duy nhất trong UI) có nút "Chọn thư mục…" mở system folder
      dialog qua `tauri-plugin-dialog` (dependency mới, capability
      `dialog:default`, command Rust `pick_folder`); hủy thì giữ
      nguyên giá trị, mock mode báo rõ chỉ dùng trong app.
- [x] Bỏ `max-width` fix cứng của layout (`.layout` 1180px,
      `section.tab` 880px, mô tả Settings 720px) — UI giãn full
      chiều ngang cửa sổ. Giữ max-width của toast/ellipsis và
      media query responsive.
- [x] Bổ sung khi cắm thử Gemini/ChatGPT 21/12: log auth phân loại
      lý do + sửa lockout, discovery route aliases, client thủ công
      cho Gemini, tunnel protocol mặc định http2.
- [x] Đại ca duyệt PR #6 11:46 21/12; merge `dfbe88e`, tag/release
      v0.5.1 đã xong (workflow success, asset NSIS kiểm chứng
      SHA-256 khớp GitHub).
- [ ] Chưa kiểm chứng: dialog thật trên Windows, tunnel http2 và
      Gemini/ChatGPT cắm thật (chờ Đại ca cài v0.5.1 lên GPU-VM-1).
      Widget UI nhúng ChatGPT (MCP Apps) chưa chốt, không làm đợt này.

### Patch v0.5.2 — cache CI + widget ChatGPT + mã ghép nối (21/12)

Đại ca duyệt merge cả ba PR và release v0.5.2 một đợt 12:40 21/12:

- [x] PR #7: workflow hâm rust-cache trên main (shared-key
      `windows-release`), bỏ sccache khỏi release, modal confirm
      trong trang sửa bug thu hồi client (window.confirm async).
- [x] PR #8: MCP Apps UI widget plan/task/system_status cho
      ChatGPT (`ui://agent-hands/plan-task.html`).
- [x] PR #9: mã ghép nối 6 số mỗi lần connect thay owner
      password (sống 5 phút, sai 5 lần hủy, client đã duyệt giữ
      token). Trim owner password của PR #7 thành thừa, đã bỏ khi
      gỡ conflict.
- [ ] Chưa kiểm chứng: cài v0.5.2 lên GPU-VM-1, widget render thật
      trong ChatGPT, connect Gemini bằng mã ghép nối, cache hit
      của release sau khi hâm trên main.

### Patch v0.5.3 — dọn cloudflared mồ côi (21/12)

Đại ca duyệt PR #10 merge + release v0.5.3 lúc 13:08 21/12:

- [x] PR #10: dọn cloudflared mồ côi đúng binary app-managed trước
      khi spawn, Windows Job Object KILL_ON_JOB_CLOSE, generation
      guard + stop chờ thoát, Dashboard hiện PID/cảnh báo replica
      trùng. Merge `1dd5169`.
- [ ] Chưa kiểm chứng: Windows thật (Job Object, End task app xem
      cloudflared chết theo, dọn replica hiện tại trên GPU-VM-1),
      cài v0.5.3 lên GPU-VM-1.

# PLAN — muse-device-agent thành coding-agent host: Projects + cwd + MCP proxy

Trạng thái: phase 1 UI được Đại ca duyệt 20/12; phase 2 (cwd) + phase 3 (MCP proxy stdio + trust/hash) đã code cùng branch, test fake MCP server pass; phase 4 (MCP server HTTP streamable, session id, SSE response) đã code + test fake HTTP server pass; get_project_context đã code. Chưa merge/release.
Repo: `nguyenduclong-ict/muse-device-agent`, checkout `~/workspace/muse-agent`, branch hiện tại `feat/jobs-running-visible`.

## 1. Mục tiêu

Nâng muse-device-agent từ "MCP server cố định 20 tool trong allowed roots" thành host kiểu coding agent:

1. **Quản lý project folder**: đăng ký, liệt kê, tin cậy (trust) các project trên device.
2. **Endpoint list project**: client hỏi được device có project nào, ở đâu, trạng thái ra sao.
3. **Tham số `cwd`** khi lấy danh sách tool và khi chạy lệnh/gọi tool: ngữ cảnh làm việc theo project, không còn mặc định root đầu tiên.
4. **Ánh xạ tool từ MCP config global + project**: đọc `~/.agents/mcp.json` (global) và `<project>/.agents/mcp.json` (project), gộp tool của các MCP server đó vào `tools/list` theo `cwd`, và proxy `tools/call` xuống đúng server.

Ngoài phạm vi đợt này: tự chạy vòng lặp agent/LLM trong app, sửa file `mcp.json` từ xa, đồng bộ project giữa các máy.

## 2. Hiện trạng (đã kiểm tra code)

- `tools/list` trả danh sách tĩnh 20 tool built-in (`server.rs::tool_definitions`), không nhận tham số ngữ cảnh.
- `run_command`/`run_background` **đã có** `cwd`, resolve qua `guard::resolve_in_roots`. Nhưng tool file (`read_file`, `write_file`, `glob`...) resolve đường dẫn tương đối theo **allowed root đầu tiên**, không theo project đang làm.
- Config (`config.rs`) chỉ có `allowed_roots: Vec<String>` + permission mode; chưa có khái niệm project, chưa có MCP client, chưa đọc `mcp.json` ở đâu cả.
- UI là một file `dist/index.html`; Tauri commands trong `src-tauri/src/main.rs`; core Rust ở `crates/muse-device-agent-core`.
- Chuẩn đã chốt từ trước (áp dụng lại): không dùng `.claude`; global ở `~/.agents/mcp.json`, project ở `<project>/.agents/mcp.json`; project thắng global khi trùng tên server; skill lazy-load (chỉ name/description/path trước).

## 3. Thiết kế đề xuất

### 3.1 Project registry

Thêm vào `Config`:

```rust
pub struct Project {
    pub id: String,          // slug ổn định, sinh từ tên thư mục + hậu tố khi trùng
    pub name: String,
    pub path: String,        // đường dẫn tuyệt đối, canonicalize khi lưu
    pub trusted: bool,       // được phép chạy MCP server khai trong project
    pub added_at: String,
    pub last_opened_at: Option<String>,
}
pub projects: Vec<Project>   // #[serde(default)] để config cũ load được
```

- Project phải nằm trong một allowed root (giữ nguyên hàng rào bảo mật hiện tại). UI thêm project: chọn thư mục → nếu ngoài allowed roots thì hỏi có thêm làm allowed root không, mặc định không tự thêm.
- `list_projects` trả cả project đã đăng ký và project **phát hiện tự động** (quét allowed roots sâu 1 cấp, dấu hiệu: `.git`, `AGENTS.md`, `package.json`, `Cargo.toml`...), đánh dấu `registered: false`. Project tự phát hiện chưa đăng ký thì chưa trusted, không chạy MCP server của nó.
- Mỗi project trong danh sách kèm metadata rẻ: `path`, `git_branch`/`git_dirty` (nếu là repo), `has_agents_md`, `has_mcp_config`, danh sách MCP server (tên, scope, trạng thái) — không kèm env/secret.

### 3.2 Endpoint list project

Hai đường, cùng một nguồn dữ liệu:

- **HTTP `GET /projects`** — cùng auth bearer + Host validation như `/mcp`; chỉ đọc.
- **MCP tool `list_projects`** — để client MCP thuần (Emi) gọi được không cần HTTP riêng.

Quản lý (thêm/xóa/trust) chỉ làm trong UI của app ở đợt này, không mở endpoint ghi từ xa. Lý do: thêm project = mở thêm bề mặt thực thi code, nên là hành động của người ngồi máy. (Quyết định D2 bên dưới nếu Đại ca muốn khác.)

### 3.3 Tham số `cwd`

- `tools/list` nhận `params.cwd` (mở rộng ngoài chuẩn MCP; client của mình gửi được, client lạ không gửi thì hành vi như cũ).
- `tools/call` nhận `params.cwd` làm ngữ cảnh cho cả lần gọi; `run_command`/`run_background` giữ `arguments.cwd` như hiện tại để tương thích ngược, `params.cwd` là mặc định khi arguments không có.
- `cwd` chấp nhận **project id** hoặc **đường dẫn** (tuyệt đối trong allowed roots, hoặc tương đối theo allowed root). Resolve + canonicalize + kiểm tra blocked path như guard hiện tại; ngoài allowed roots là lỗi rõ ràng, không âm thầm rơi về root đầu tiên.
- Không có `cwd`: giữ hành vi cũ (root đầu tiên) để client cũ không vỡ.
- Tool file resolve đường dẫn tương đối theo `cwd` thay vì root đầu tiên (sửa `guard` thành `resolve_with_base(roots, base, input)`). `batch_call` thừa hưởng `cwd` của lần gọi, từng item được override riêng.
- History ghi thêm `cwd` và nguồn tool (built-in hay server nào, scope nào).

### 3.4 Ánh xạ MCP config global + project

- Đọc hai file: `~/.agents/mcp.json` (global) và `<cwd>/.agents/mcp.json` (project). Định dạng chuẩn phổ biến:

```json
{ "mcpServers": { "ten-server": { "command": "...", "args": [], "env": {}, "cwd": "...", "disabled": false } } }
```

  Chấp nhận thêm khóa `servers` làm alias. Server HTTP (`url` + `headers`) để phase sau (D3).
- Gộp: global trước, project sau; trùng **tên server** thì project thắng toàn bộ định nghĩa đó (không merge từng trường).
- Tool proxy được namespace hóa `mcp__<server>__<tool>` để không đụng tên built-in và không đụng nhau giữa các server; kèm annotation mở rộng `_meta: {source: "mcp", server, scope: "global"|"project"}` trong `tools/list`.
- `tools/list(cwd)` = 20 tool built-in + `list_projects` + tool của mọi server global và server của project tại `cwd`. Không có `cwd` thì chỉ built-in + global (không đoán project).
- **MCP client manager** mới trong core (`mcp_client.rs`): spawn server stdio lười (lazy) khi cần list/call lần đầu, bắt tay `initialize`, cache theo khóa (scope, tên server, cwd, hash config), timeout riêng từng server, kill khi config đổi hoặc idle lâu. Trên Windows phải kill cả cây tiến trình như jobs hiện tại.
- Một server hỏng/chậm không được làm hỏng `tools/list`: chạy song song, timeout ~5s/server, server lỗi thì bỏ tool của nó và báo trong trường mở rộng `mcp_errors` + trạng thái ở `list_projects`.
- Cache danh sách tool theo hash của hai file config; file đổi thì spawn lại server liên quan. Client tự gọi lại `tools/list` mỗi phiên nên chưa cần `notifications/tools/list_changed` (server hiện không có SSE).

### 3.5 Bảo mật — điểm quan trọng nhất

`mcp.json` trong project là **khai báo lệnh sẽ chạy trên máy**. Repo lạ clone về có thể chứa config độc. Vì vậy:

- Server **global** (`~/.agents/mcp.json`): tin cậy mặc định, vì Đại ca tự đặt ở home.
- Server **project**: chỉ spawn khi project đã đăng ký **và** `trusted = true`. Lần đầu trust, UI hiện nguyên văn command/args/env-keys (không hiện giá trị env) để Đại ca duyệt. Hash của config được lưu; config đổi sau khi trust thì quay về chưa duyệt, hỏi lại (approval trong app, cùng cơ chế approval hiện có).
- Permission mode áp cho tool proxy như tool built-in: ReadOnly chặn tool proxy trừ khi được đánh dấu an toàn trong UI; Normal hỏi approval cho lần gọi đầu của mỗi server trong phiên; Full chạy thẳng. Annotation `readOnlyHint` từ server con **không** tự động tin.
- Giá trị `env` trong config chỉ nằm trên device: không trả trong `tools/list`, `list_projects`, history hay log. Hỗ trợ cú pháp `${VAR}` lấy từ môi trường của device để không phải ghi secret thẳng vào file project.
- Server con chạy với `cwd` = project folder (hoặc `cwd` khai trong config, vẫn phải trong allowed roots), không chạy elevated.

### 3.6 UI

- Không thêm tab mới (Đại ca chốt 20/12): tab **Quyền & thư mục** đổi thành **Cài đặt**; chỗ quản lý thư mục (textarea allowed roots) thay bằng quản lý project — danh sách project (tên, đường dẫn, branch, dấu hiệu AGENTS.md/mcp.json, trạng thái trust), thêm/xóa project, bật/tắt trust, xem MCP server của từng project. Allowed roots suy ra từ project, chỉ hiển thị đọc.
- Mục **MCP global** trong tab Cài đặt: liệt kê server trong `~/.agents/mcp.json` và trạng thái (phase MCP proxy).
- Theo quy tắc giao diện đã chốt: mockup trước, screenshot mọi trạng thái để Đại ca duyệt, không AI-slop. UI vẫn một file `dist/index.html`, Tauri commands mới: `list_projects`, `add_project`, `remove_project`, `set_project_trust`, `mcp_servers_status`.

### 3.7 Client phía Emi

- Cập nhật helper `client.py` trong connector: `list-tools --cwd <project-id|path>`, `call-tool --cwd ...`, thêm lệnh `list-projects`.
- Cập nhật connector doc + mục hướng dẫn muse-device-agent trong `~/AGENTS.md` và skill `project_agent_workflow`: quy trình mới là `list_projects` → chọn project → `tools/list(cwd)` → gọi tool kèm `cwd`.

## 4. Kế hoạch triển khai theo phase (mỗi phase một PR, test local, screenshot nếu chạm UI)

| Phase | Nội dung | Kiểm chứng |
|---|---|---|
| 0 | Chốt các quyết định D1–D6, mockup tab Projects | Đại ca duyệt mockup |
| 1 | Project registry trong config + `GET /projects` + tool `list_projects` + quét phát hiện tự động + tab Projects (chưa trust/MCP) | Unit test config cũ load được, project ngoài allowed roots bị từ chối; integration test endpoint có/không auth; screenshot UI |
| 2 | `cwd` cho `tools/list`/`tools/call`, file tool resolve theo cwd, batch thừa hưởng cwd, history ghi cwd | Test escape khỏi allowed roots, tương thích ngược khi không có cwd, đường dẫn tương đối theo project |
| 3 | MCP client manager (stdio): parse/merge config global+project, namespace tool, proxy call, trust + approval, cache/invalidate, cô lập server lỗi | Fake MCP server fixture trong test; trùng tên server project thắng; server hỏng không vỡ list; config đổi thì hỏi trust lại; env không lọt vào history |
| 4 | Server HTTP (`url`/`headers`), trạng thái server trong UI, client.py `--cwd` + docs | Test với MCP HTTP giả lập; gọi thật từ VM của Emi qua tunnel |
| 5 (tùy chọn) | Tool `get_project_context(cwd)`: AGENTS.md gộp (global + project + nested), skill metadata (name/description/path), MCP server — đúng hướng coding agent đã chốt trước đây | Đối chiếu nội dung trả về với file thật trên device |

Phát hành theo quy trình hiện tại: không CI trên push/PR, test local ghi trong PR, release theo tag khi Đại ca chốt version.

## 5. Tiêu chí nghiệm thu

1. Từ VM của Emi: `list-projects` thấy đúng các project trên device; chọn một project, `tools/list(cwd)` trả built-in + tool global + tool của project đó, tool proxy gọi được và chạy đúng thư mục project.
2. Project chưa trust: tool của nó không xuất hiện hoặc xuất hiện kèm trạng thái chờ duyệt, và **không tiến trình nào bị spawn**.
3. Đổi `mcp.json` của project đã trust: hệ thống hỏi duyệt lại trước khi chạy config mới.
4. Không truyền `cwd`: mọi client cũ hoạt động như trước.
5. Một MCP server cấu hình sai không làm hỏng `tools/list` hay các tool còn lại.
6. Không secret/env nào xuất hiện trong response, history hay log.

## 6. Rủi ro và cách giảm

- **Thực thi code từ config trong repo** → trust theo project + hash config + approval khi đổi (mục 3.5).
- **Tiến trình con rò rỉ/zombie trên Windows** → quản lý vòng đời tập trung, kill cây tiến trình, idle timeout, hiện trạng thái trong UI.
- **`cwd` trong `tools/list` là mở rộng ngoài chuẩn MCP** → client lạ bỏ qua vẫn dùng được built-in; ghi rõ trong docs là extension của muse-device-agent.
- **Định dạng config nhiều biến thể** (`mcpServers`/`servers`, stdio/HTTP, env/headers) → parse khoan dung, lỗi từng server báo riêng, không sập toàn bộ.
- **Độ trễ spawn server khi list** → lazy + cache theo hash config + timeout song song.

## 7. Quyết định cần Đại ca chốt

- **D1. Project**: chỉ project đăng ký thủ công, hay kèm quét phát hiện tự động trong allowed roots? *Đề xuất: cả hai, tự phát hiện chỉ để liệt kê, muốn dùng MCP phải đăng ký + trust.*
- **D2. Quản lý project từ xa**: chỉ UI trên device, hay mở cả endpoint ghi (POST/DELETE /projects) cho Emi? *Đề xuất: chỉ UI ở đợt này.*
- **D3. Loại MCP server**: stdio trước, HTTP phase sau? *Đề xuất: đúng vậy.*
- **D4. Trust**: duyệt theo project + hash config, config đổi hỏi lại? *Đề xuất: đúng vậy; global tin cậy mặc định.*
- **D5. Namespace tool proxy**: `mcp__<server>__<tool>`? *Đề xuất: đúng vậy.*
- **D6. `cwd` nhận project id** ngoài đường dẫn? *Đề xuất: nhận cả hai, id tiện và ít lộ đường dẫn.*

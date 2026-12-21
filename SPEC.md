# agent-hands — Đặc tả gốc v0.1 (lịch sử; trạng thái hiện tại ở phụ lục cuối file + README)

Ngày: 2026-12-19
Thư mục đích trên máy boss / máy ảo: `C:\Users\ADMIN\Desktop\Code\muse-agent` (đổi tên thư mục khi boss chốt)
Ngôn ngữ: Rust. UI: Tauri 2 (tái dùng kinh nghiệm muse-coding-agent). Server MCP: axum + tokio, transport Streamable HTTP.

## 1. Mục đích

`muse-agent` (nay là agent-hands) là agent chạy thường trú trong máy ảo GPU (hoặc máy riêng) của Emi.
Emi gọi nó qua MCP/HTTPS để làm các thao tác hệ thống hiện tại bị giới hạn:
chạy lệnh, render, encode, job nền, đọc/ghi file project, quản lý Chrome profile kênh.

Đây KHÔNG phải muse-coding-agent: không chat UI, không cookie Muse, không WSS bootstrap.
Chỉ là một MCP server có UI quản trị nhỏ, chạy nền, tự khởi động.

## 2. Yêu cầu của boss (đã chốt)

1. Tên app: `agent-hands`, viết bằng Rust, đặt trong `C:\Users\ADMIN\Desktop\Code\agent-hands`.
2. UI để dán Cloudflare Tunnel token.
3. Cho phép đổi port local, để map đúng với Cloudflare Tunnel khi một tunnel dùng cho nhiều agent.
4. Hiển thị API key, cho phép generate lại.
5. Hiển thị các thông số để cài đặt MCP (endpoint, transport, header xác thực, JSON cấu hình mẫu, nút copy).
6. Chạy khi khởi động máy.
7. Giao diện xem thông tin các lệnh thao tác MCP (lịch sử gọi tool).

## 3. Mô hình triển khai: một máy một agent, nhiều máy dùng chung một tunnel

Boss chốt 2026-12-19: **mỗi máy chỉ chạy một agent**. Trường hợp nhiều agent là
nhiều máy/máy ảo, và khi đó dùng chung một tunnel để tiết kiệm.

- Một Cloudflare Tunnel token định danh đúng MỘT tunnel. Ingress của tunnel đó map
  từng public hostname -> một địa chỉ đích `<ip>:<port>`.
- Cách dùng chung đúng: chỉ MỘT máy đóng vai **gateway** chạy cloudflared với token
  đó. Trên Cloudflare dashboard, mỗi agent có một public hostname riêng, trỏ về
  IP LAN + port của máy chứa agent đó (ví dụ
  `gpu-vm-1.example.com -> 192.168.100.136:8765`,
  `gpu-vm-2.example.com -> 192.168.100.137:8765`). Các máy agent còn lại KHÔNG chạy
  cloudflared, chỉ nghe port của mình trong LAN. Điều kiện: máy gateway phải tới
  được IP LAN của các máy agent (cùng mạng LAN/mạng ảo Hyper-V, hoặc nối bằng
  Tailscale/VPN nếu khác mạng).
- KHÔNG chạy cùng một token trên nhiều máy: Cloudflare coi đó là các replica của
  cùng một tunnel và phân tải request ngẫu nhiên giữa các máy, request có thể rơi
  vào sai máy/agent.
- Hệ quả cho UI: cần trường **Agent name/ID**, **Public hostname**, **chế độ tunnel**
  (Gateway — máy này chạy cloudflared / Behind shared tunnel — không chạy
  cloudflared, được gateway trỏ tới) và **địa chỉ bind**, bên cạnh port và token.
  Ở chế độ Behind shared tunnel, UI hiển thị sẵn dòng ingress cần khai trên
  Cloudflare (`<hostname> -> <ip-lan>:<port>`) để boss copy.

## 4. Tính năng đề xuất thêm

### 4.1 Bắt buộc có ngay từ v0.1 (thiếu là không dùng thật được)

- **Địa chỉ bind cấu hình được, mặc định 127.0.0.1**: máy gateway bind localhost,
  ra ngoài chỉ qua tunnel. Máy agent ở chế độ Behind shared tunnel cần bind IP LAN
  của nó để gateway trỏ tới được; UI phải cảnh báo rõ khi bind ngoài localhost và
  hướng dẫn đặt Windows Firewall chỉ cho phép đúng IP của máy gateway gọi vào port
  đó. Tắt CORS, kiểm tra Host header chống DNS rebinding, xác thực API key vẫn bắt
  buộc ở mọi chế độ.
- **Lưu secret an toàn**: Cloudflare token và API key lưu bằng Windows DPAPI /
  Credential Manager, không lưu plain text trong file cấu hình. UI hiển thị dạng
  che (••••), có nút hiện/copy; gen lại API key phải xác nhận và khóa cũ mất hiệu
  lực ngay.
- **Xác thực**: `Authorization: Bearer <api-key>`, so sánh constant-time,
  giới hạn số lần sai (rate limit + khóa tạm), ghi log mọi lần xác thực thất bại.
- **Job bất đồng bộ cho lệnh dài**: `run_background` trả `job_id` ngay,
  `get_job_output(job_id, offset)` lấy log theo đoạn, `list_jobs`, `kill_job`
  (giết cả cây tiến trình). Job và log lưu xuống đĩa (SQLite) để app khởi động
  lại vẫn xem được job cũ; job đang chạy dở khi app chết được đánh dấu interrupted.
  Mỗi job có idempotency key chống chạy trùng khi gọi lại.
- **Giới hạn lệnh**: timeout cho `run_command`, giới hạn dung lượng output trả về,
  cắt ngắn và ghi rõ đã cắt.
- **Phạm vi thư mục được phép (allowed roots)**: cấu hình danh sách thư mục agent
  được đọc/ghi; chặn path traversal, chặn thư mục hệ thống và thư mục chứa
  credential. Đây là hàng rào quan trọng nhất khi agent có quyền chạy lệnh.
- **Chế độ quyền**: Read-only / Normal / Full.
  Normal: lệnh đọc, render, encode trong allowed roots chạy tự do; lệnh nguy hiểm
  (xóa file, cài phần mềm, đổi cấu hình hệ thống, đụng profile kênh) bật popup
  xin duyệt trên máy ảo, quá thời gian chờ thì tự từ chối.
  Full chỉ dùng trong máy ảo riêng của Emi.
- **Nút dừng khẩn cấp**: Pause MCP (từ chối mọi tool call) và Stop tunnel,
  ngay trên UI và menu khay hệ thống.
- **Trạng thái trực tiếp**: server đang nghe port nào, tunnel connected/disconnected,
  hostname công khai, lần gọi tool gần nhất, uptime, phiên bản app.
- **cloudflared tự tải** (boss chốt 2026-12-19 thay cho đóng gói sẵn): chỉ máy
  Gateway mới tải; khi bật tunnel mà chưa có binary, app tự tải bản chính thức
  ghim phiên bản từ GitHub cloudflare/cloudflared, kiểm tra SHA-256 theo digest
  chính thức trước khi cài/chạy (sai checksum thì xóa file, báo lỗi, không chạy),
  hiện tiến độ/lỗi/nút thử lại trên UI, lưu vào thư mục bin của app kèm sidecar
  xác thực. App tự chạy/giám sát/tự khởi động lại cloudflared khi nó chết, xem
  được log trong UI. Boss không phải tự cài; máy Behind shared tunnel không tải.
- **Chạy khi khởi động đúng cách**: đăng ký autostart cho user hiện tại
  (không cần admin), khởi động thu nhỏ xuống khay hệ thống, đóng cửa sổ là
  thu xuống khay chứ không thoát, chống chạy hai bản cùng lúc (single instance).
  Không chạy dạng Windows Service ở v0.1 vì service không có phiên desktop,
  sau này sẽ không chụp màn hình / mở Chrome profile được.
- **Kiểm tra kết nối một chạm**: nút Test gọi thử `tools/list` qua chính hostname
  công khai + API key hiện tại, báo rõ lỗi ở tầng nào (server local, tunnel,
  DNS, xác thực).

### 4.2 Nên có sớm (v0.2)

- **Trang Jobs**: danh sách job nền đang chạy/đã xong, xem log trực tiếp,
  nút kill, mã thoát, thời gian chạy.
- **Lịch sử thao tác đầy đủ**: thời gian, tên tool, tóm tắt tham số (đã che secret),
  thời lượng, trạng thái, job_id; lọc/tìm kiếm, bấm vào xem chi tiết
  stdout/stderr, xuất log, tự xoay vòng log theo dung lượng/ngày.
- **Nhiều API key có tên**: mỗi client một key (ví dụ "emi-main"), thu hồi từng
  key, xem lần dùng gần nhất. Tốt hơn một key duy nhất khi cần thu hồi.
- **Truyền file theo chunk**: upload/download file lớn (video, project) qua
  endpoint HTTP riêng có xác thực, kèm checksum SHA-256 và khả năng resume;
  không nhồi file lớn qua MCP tool call.
- **Thông báo Windows**: khi cần duyệt lệnh nguy hiểm, job dài xong,
  tunnel mất kết nối.
- **Trang chẩn đoán**: GPU/VRAM, CPU, RAM, ổ đĩa còn trống, phiên bản
  cloudflared/ffmpeg/node nếu có, nút copy báo cáo chẩn đoán (không chứa secret).
- **Xuất/nhập cấu hình** không kèm secret, để cài sang máy ảo mới nhanh.

### 4.3 Để sau (v0.3+)

- Tool `screenshot`, mở Chrome theo profile kênh, kiểm tra trạng thái profile.
- Tự cập nhật app (kiểm tra bản mới, boss duyệt mới cài).
- Lịch sử duyệt lệnh nguy hiểm và quy tắc "luôn cho phép loại lệnh này".
- Nhiều agent trên cùng máy quản lý từ một UI.

## 5. Bộ tool MCP v0.1 đề xuất

- `system_status` — máy, GPU/VRAM, RAM, ổ đĩa, uptime, job đang chạy.
- `run_command` — lệnh ngắn, có timeout, trả stdout/stderr/mã thoát.
- `run_background`, `get_job_output`, `list_jobs`, `kill_job` — lệnh dài/render.
- `read_file`, `write_file`, `list_dir`, `glob`, `grep` — trong allowed roots.
- `edit_file` — sửa file theo đoạn khớp duy nhất (thêm ở v0.2 nếu cần).

Mọi tool call đều qua xác thực API key, kiểm tra allowed roots và chế độ quyền,
và được ghi vào lịch sử thao tác.

## 6. Màn hình UI đề xuất

1. **Dashboard**: trạng thái server/tunnel/hostname, nút Pause/Resume, Test kết nối,
   job đang chạy, lần gọi gần nhất.
2. **Cài đặt kết nối**: Agent name, port local, public hostname, dán/xóa
   Cloudflare token, chế độ tunnel (Gateway / Behind shared tunnel), địa chỉ bind,
   dòng ingress mẫu để khai trên Cloudflare, API key (hiện/copy/gen lại).
3. **Thông số MCP**: endpoint `https://<hostname>/mcp`, transport Streamable HTTP,
   header xác thực, JSON cấu hình mẫu, nút copy từng mục và copy tất cả.
4. **Lịch sử thao tác**: bảng log các lệnh MCP như mục 4.2.
5. **Jobs**: job nền và log trực tiếp.
6. **Quyền & thư mục**: chế độ quyền, allowed roots, danh sách lệnh chờ duyệt.
7. **Chẩn đoán**: thông số máy và log cloudflared.

## 7. Cách phát triển và cài đặt

- Code phát triển trên máy của Emi (`~/workspace/muse-agent`), kiểm tra bằng
  `cargo check` / `cargo test` và chụp màn hình UI để boss duyệt theo đúng
  quy ước hiện tại, rồi mới đồng bộ source sang
  `C:\Users\ADMIN\Desktop\Code\agent-hands` trên máy boss/máy ảo.
- Đóng gói installer NSIS một file .exe; boss cài và chạy lần đầu,
  dán token, đặt port/hostname, bật autostart.
- Emi đăng ký endpoint + API key thành custom connector phía Emi,
  kiểm tra bằng một lệnh đọc vô hại (`system_status`) trước khi dùng thật.
- API key và token không đi qua chat; boss dán token trực tiếp vào UI,
  API key do app sinh và boss đưa vào két an toàn của Emi theo quy trình riêng.

## 8. Cần boss chốt trước khi code

1. Đặc tả này đã đủ chưa, hay cắt/thêm mục nào?
2. ~~Nhiều agent trên cùng một máy hay nhiều máy?~~ Đã chốt 2026-12-19: một máy
   một agent; nhiều máy dùng chung một tunnel theo mô hình gateway ở mục 3.
3. Chế độ quyền mặc định khi mới cài: Normal (đề xuất) hay Full trong máy ảo?
4. Source chỉ để trong thư mục trên máy boss, hay tạo thêm repo GitHub riêng
   như muse-coding-agent để có lịch sử và bản phát hành?

## Phụ lục 2026-12-20 — đổi tên muse-device-agent + upload nhị phân

Boss chốt: đổi tên sản phẩm `muse-agent` thành `muse-device-agent`
(khái niệm device thay cho agent; máy chạy Muse app gọi là local-vm)
và bổ sung tool push file nhị phân từ VM của Emi vào local-vm:
`upload_begin` / `upload_chunk` / `upload_status` / `upload_complete`
/ `upload_abort` — chunked, resume được sau restart, SHA-256 toàn file
+ từng chunk, ghi file tạm cạnh đích rồi rename nguyên tử, mặc định
không ghi đè (`overwrite=true` cần duyệt ở Normal mode), chỉ trong
allowed roots, trần 4 GiB/file và 64 KiB–2 MiB/chunk. Migration đổi
tên (data dir, Credential Manager, config `device_name`, workspace)
phải giữ nguyên settings/API key/token/history của bản đang chạy;
chi tiết và thứ tự chuyển đổi ở README mục "Rename migration".
Repo GitHub, tag/release và cài đè local-vm là các bước riêng chờ
boss duyệt.

## Phụ lục 2026-12-21 — agent-hands v0.5 (Gemini web + 28 tools + Code Mode)

Đại ca duyệt plan `PLAN-agent-hands-gemini-web.md` 09:46 và ra lệnh
09:50 cùng ngày: làm full 4 phase, gộp một đợt release. Nội dung
đặc tả gốc ở trên giữ làm lịch sử; các điểm sau thay thế/cập nhật:

- **Định vị**: local MCP hands for AI agents (Gemini web, Muse,
  Emi…), đổi tên muse-device-agent → agent-hands, version 0.5.0,
  identifier Tauri giữ `com.muse.agent` để nâng cấp tại chỗ.
- **Auth hai đường**: Bearer API key (client MCP thường) + OAuth 2.1
  cho Gemini web (discovery, DCR RFC 7591 chỉ redirect Google,
  authorize bằng mã ghép nối 6 số mỗi lần connect (5 phút, dùng một lần, sai 5 lần hủy, chỉ ở RAM), PKCE S256,
  access 1h + refresh rotation/reuse thu hồi family, revoke trong
  UI). Principal `api-key`/`oauth:<client_id>` vào history.
- **28 tool canonical** (danh sách đầy đủ trong README): thêm
  `workspace_context`, `list_skills`, `code_outline`,
  `session_memory`, `manage_plan`, `execute`, `poll_execution`,
  `cancel_execution`; đổi `run_background`→`run_task`,
  `file_link`→`get_file_link`, gộp job tools vào `manage_task`
  (list/status/output/send_input/kill, stdin tương tác). 5 tên cũ
  là alias ẩn một release. Mọi tool có annotations.
- **run_command promote**: `wait_ms_before_async`/`is_daemon` spawn
  qua task manager, quá wait thì trả task handle, `timeout_secs`
  là deadline cứng.
- **execute Code Mode**: engine Rhai (dependency mới `rhai` 1.27,
  pure Rust, không import/fs/network/clock ngoài `tools.*`),
  gather ≤8 song song, trần 64 tool call/120s/6 execution,
  `mem.*` chung session_memory, tool trong script qua cùng
  guard/classifier/approval như call thường.
- **Project mặc định** cho client không gửi cwd (Gemini); resolve
  cwd: arguments → params → default → hành vi cũ.
- **Migration**: data dir `agent-hands-data` copy từ
  muse-device-agent-data → muse-agent-data → muse-agent (gồm
  oauth.json, không xóa bản cũ); credential service agent-hands
  fallback hai tên cũ; file key mới prefix `ah_`, key/link cũ sống.
- Chưa kiểm chứng: Gemini DCR thật qua tunnel, tài khoản Gemini
  của Đại ca có custom connector hay không, NSIS upgrade +
  Credential Manager + autostart trên Windows, cài GPU-VM-1.

# NETWORK SWITCH 1291 v1.1.9 — Bàn giao PICKFACE DAMAGE 1291
## Phạm vi
Nền v1.1.8 commit 3c09994f433a6d9b9ceeb940abdc5984baeb19d3; nhánh dev/v1.1.9-cloud-run-compat. Chỉ thay Network Switch. Không thay Pickface, Cloud Run hay cấu hình mạng.
Endpoint: https://pfd1291-netprobe-78092201115.asia-southeast1.run.app/.
## Thay đổi
- SELFTEST chỉ xác nhận listener localhost qua HTTP 204 có header nhận diện. Không kiểm tra Microsoft hoặc dịch vụ ngoài, không gửi request đến Cloud Run lúc khởi chạy. TLS và HTTP nghiệp vụ chưa kiểm thử khi log LOCAL_READY.
- Giữ nguyên mode Windows mặc định, Proxy riêng, Proxy dùng chung, cổng đã lưu, Chrome flags, biến proxy của tiến trình con và UI. Proxy riêng vẫn mặc định.
- Khi nhận CONNECT đến đúng host Cloud Run trên 443, Switch dùng WinHTTP đọc cấu hình Windows và phân giải PAC theo URL gốc. Nếu kết quả DIRECT được cho phép, dùng đường Wi-Fi hiện có. Nếu proxy HTTP được chỉ định, kết nối chính upstream đó bằng Wi-Fi và gửi CONNECT; chỉ sau HTTP 2xx mới chuyển tunnel. Không gửi credential, không MITM, không tắt TLS, không đổi DNS/route/registry/firewall. Không tự chuyển Ethernet hoặc DIRECT khi upstream từ chối. Chính sách không xác định hoặc xung đột, yêu cầu xác thực, loại proxy không hỗ trợ: ghi log rõ, từ chối thay vì tự suy đoán.
- Phạm vi nhánh PAC mới chỉ đúng host trên, các đích khác theo lõi v1.1.8. Không có chứng nhận hay token attestation tự tạo. CONNECT không nhìn được path HTTPS, vì vậy phân giải PAC theo origin/root đã nêu.
## Tiếp nhận tại Pickface
1. Sử dụng cùng EXE của Pickface, không cần Shared Proxy. Khởi chạy từ Switch, đọc proxy được thừa kế bằng cơ chế hiện có. Không đặt biến proxy cho toàn hệ thống.
2. Dự án Pickface thực hiện request HTTPS thực tế đến endpoint được phép bằng HTTP client của mình, xác minh TLS đầy đủ và tách trạng thái policy, TCP/CONNECT, TLS, HTTP, nghiệp vụ.
3. Đối chiếu log Network Switch: SELFTEST LOCAL_READY (chỉ localhost); Cloud Run route=WINDOWS_DIRECT hoặc WINDOWS_REQUIRED_HTTP_PROXY; upstream CONNECT 2xx (chỉ tunnel); upstream TCP OK hoặc CLOUD_ROUTE_*/UPSTREAM_PROXY_* (nguyên nhân lỗi). Không coi các dòng này là HTTP 200 của Cloud Run.
4. Nếu công cụ Pickface báo PAC_PROXY_REQUIRED hoặc SWITCH_UPSTREAM_POLICY_NOT_ATTESTED trước khi request được gửi, đây không phải mã lỗi của Switch v1.1.8/v1.1.9; cần đối chiếu logic xác minh hợp lệ bên Pickface. Không giả mạo attestation, bỏ qua PAC bắt buộc, chứng chỉ hoặc quyền truy cập.
## Giới hạn
- Chưa xác minh PAC thật, proxy authentication, kết nối Cloud Run thật, hiệu năng và GUI trên máy công ty. Proxy HTTPS/SOCKS, PAC yêu cầu credential, IPv6-only upstream hoặc đường proxy không tới được qua Wi-Fi chưa hỗ trợ. Không dùng Ethernet làm fallback.
- Kiểm thử CI dùng mock nội bộ, không truy cập endpoint Cloud Run, không cần secret.
- Đây là ứng viên RC; nghiệm thu production theo rust/ACCEPTANCE.md. Giữ EXE cũ và config backup.
## Tham chiếu
- Microsoft: https://learn.microsoft.com/en-us/windows/win32/api/winhttp/nf-winhttp-winhttpgetproxyforurl
- Microsoft: https://learn.microsoft.com/en-us/windows/win32/api/winhttp/ns-winhttp-winhttp_proxy_info

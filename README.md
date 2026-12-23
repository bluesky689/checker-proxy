# EarnApp Proxy Checker (Desktop)

Ứng dụng GUI chạy trên Windows 10/11 và Ubuntu Desktop, Python 3.9+; không cần pip package.

## Chức năng
- Nhập danh sách từ file TXT/CSV hoặc dán trực tiếp.
- Hỗ trợ `IP`, `IP:PORT`, `IP:PORT:USER:PASS`, `http://user:pass@host:port`, `https://...`.
- Với proxy có endpoint: thử kết nối qua proxy, lấy IP thoát qua api.ipify.org, sau đó hỏi endpoint public check IP của EarnApp.
- Với dòng chỉ có IP: chỉ kiểm tra đánh giá IP, không kiểm tra khả năng kết nối proxy.
- Phân loại CLEAN / FLAGGED / UNKNOWN; xuất CSV, CLEAN TXT, FLAGGED TXT.
- Điều chỉnh số luồng và timeout; egress proxy tùy chọn cho yêu cầu tới EarnApp.

## Chạy trên Windows
Cài Python 3.9+ (đánh dấu Add Python to PATH), giải nén, chạy `run_windows.bat`.

## Chạy trên Ubuntu Desktop
```bash
chmod +x run_linux.sh
./run_linux.sh
```
Nếu thiếu Tkinter:
```bash
sudo apt update && sudo apt install -y python3-tk
```

## Định dạng proxy
```text
# IP đơn: chỉ tra cứu reputation
1.2.3.4

# Proxy endpoint: kiểm tra kết nối + IP thoát
1.2.3.4:8000
1.2.3.4:8000:user:pass
http://user:pass@1.2.3.4:8000
```

## Lưu ý quan trọng
- Công cụ gọi `https://earnapp.com/dashboard/api/check_ip/{ip}` như repository tham chiếu. Đây là endpoint công khai nhưng không có cam kết ổn định; EarnApp có thể thay đổi, giới hạn tốc độ hoặc chặn truy cập.
- `UNKNOWN` không có nghĩa proxy xấu; có thể do timeout, rate-limit, Cloudflare hoặc egress bị chặn.
- Kết quả CLEAN không bảo đảm tài khoản/thiết bị EarnApp được chấp nhận; các giới hạn tài khoản, thiết bị, subnet và điều khoản dịch vụ là vấn đề riêng.
- Với VPS/datacenter, có thể cần đặt egress proxy residential/ISP hợp pháp trong ô Egress.
- Không đưa proxy credentials cho người khác; file đầu vào và CSV có thể chứa thông tin đăng nhập.

## Privacy hardening (v1.1)
- No telemetry, analytics, remote logging, or upload of the input proxy list is implemented.
- For endpoint proxies, the tool sends a request through that proxy to `api.ipify.org` to learn its exit IP. The proxy provider necessarily receives the proxy authentication credentials as part of normal proxy authentication; ipify sees the request and exit IP, not the local proxy-list file.
- The EarnApp check request contains only the target exit IP in the URL. It does not include the input proxy username/password.
- The optional egress proxy is used as a transport route for the EarnApp check. Its credentials are used to authenticate to that egress proxy, not added to the EarnApp URL.
- Proxy credentials are masked in the results table and in CSV exports by default.
- CLEAN/FLAGGED TXT export preserves the original proxy strings so they remain reusable. The app asks for confirmation first. Protect those files as secrets.
- The tool uses only Python standard-library networking and does not contact a developer-controlled server.

# Chia sẻ Proxy (ProxyShare iOS)

Ứng dụng VPN iOS gọn nhẹ chỉ tập trung vào tính năng **Chia sẻ Proxy (HTTP + SOCKS5)** và **Giải mã HTTPS**, được thiết kế tối ưu để chia sẻ trực tiếp mạng 4G của iPhone cho thiết bị khác qua **Điểm truy cập cá nhân (Personal Hotspot)**.

## Tính năng chính
- **Đường hầm VPN nền (`NEPacketTunnelProvider`)**: Giữ máy chủ proxy chạy ổn định dưới nền mà không chặn hay chuyển hướng lưu lượng 4G/Hotspot của iPhone.
- **Tự động nhận diện giao thức HTTP & SOCKS5** trên cùng một cổng (mặc định `1082`).
- **Tự động nhận diện IP chia sẻ**: Ưu tiên IP Điểm truy cập cá nhân (`172.20.10.1` trên `bridge100`), sau đó đến Wi-Fi (`en0`), chạm vào dòng IP để sao chép nhanh.
- **Tùy chọn Xác thực**: Hỗ trợ tài khoản/mật khẩu cho cả HTTP (`Proxy-Authorization: Basic`) và SOCKS5 (RFC 1929).
- **Giải mã HTTPS (MITM)**: Tự sinh chứng chỉ gốc Root CA (ECDSA P-256), cho phép xuất file `.mobileconfig` (cho iPhone/iPad/Mac) hoặc `.crt` (cho Windows/Android) và xem nhật ký yêu cầu đã giải mã.

---

## Cách build file `.ipa` trực tiếp trên điện thoại bằng GitHub Actions

1. Tạo một kho lưu trữ (**Repository**) ở chế độ **Public** trên GitHub (để dùng miễn phí máy chủ `macos-latest`).
2. Giải nén tệp `ProxyShare-iOS.zip` trên điện thoại, sau đó tải toàn bộ các thư mục (`ProxyShare`, `ProxyShareTunnel`, `Shared`, `.github`, `project.yml`, `README.md`) lên nhánh `main` của kho lưu trữ.
   - *Mẹo trên điện thoại*: Bật chế độ **Trang web cho máy tính (Desktop Site)** trên Safari/Chrome để tải thư mục lên dễ dàng hơn.
   - Nếu GitHub web không cho tải thư mục ẩn `.github`, hãy tạo thủ công file `.github/workflows/build-ipa.yml` trên giao diện web và dán nội dung từ file `build-ipa.yml` trong gói zip.
3. Mở tab **Actions** trên kho lưu trữ -> chọn **Build Unsigned iOS IPA** -> chờ khoảng 2–3 phút để chạy xong.
4. Nhấn vào lần chạy vừa hoàn thành -> kéo xuống mục **Artifacts** -> tải về **`ProxyShare-unsigned-ipa`** (giải nén để lấy file `ProxyShare-unsigned.ipa`).

---

## Cách ký và cài đặt `.ipa` bằng chứng chỉ hỗ trợ VPN

Khi ký file `ProxyShare-unsigned.ipa` bằng công cụ ký của bạn (ESign, Feather, KSign...):
- **Quan trọng về Bundle ID**: Ứng dụng tự động tìm phần mở rộng VPN theo quy tắc `<BundleID_AppChính>.tunnel`.
  - Ví dụ: Nếu bạn giữ nguyên mặc định (`com.proxyshare.app` và `com.proxyshare.app.tunnel`) hoặc đổi Bundle ID thành `com.ban.proxy`, hãy đảm bảo phần mở rộng `ProxyShareTunnel` có Bundle ID là `com.ban.proxy.tunnel`.
- Cả **App chính** và **Extension (`ProxyShareTunnel`)** đều phải được ký bằng chứng chỉ/hồ sơ cấp phép (`.mobileprovision`) có quyền **Network Extensions (`packet-tunnel-provider`)**.

---

## Cách chia sẻ 4G qua Điểm truy cập cá nhân

1. Trên iPhone: Bật **Dữ liệu di động (4G/5G)** và bật **Điểm truy cập cá nhân**.
2. Kết nối thiết bị thứ 2 (điện thoại khác hoặc máy tính) vào Wi-Fi Điểm truy cập cá nhân của iPhone.
3. Mở app **Chia sẻ Proxy** -> nhấn biểu tượng làm mới cạnh dòng **IP** (thường sẽ hiện `172.20.10.1`) -> bật **Bật Chia sẻ** -> bấm **Cho phép** khi iOS hỏi thêm cấu hình VPN.
4. Trên thiết bị thứ 2: Cấu hình Proxy HTTP hoặc SOCKS5 với IP vừa hiện (ví dụ `172.20.10.1`) và Cổng `1082` (nhập Tài khoản/Mật khẩu nếu bạn bật mục **Xác thực**).

---

## Cách dùng tùy chọn Giải mã HTTPS

1. Bật công tắc **Giải mã HTTPS** trong ứng dụng.
2. Nhấn **Cài / Chia sẻ chứng chỉ gốc (.mobileconfig)** (nếu thiết bị thứ 2 là iPhone/iPad/Mac) hoặc **Xuất chứng chỉ định dạng PEM (.crt)** (nếu là Android/Windows) để gửi sang thiết bị thứ 2.
3. Trên thiết bị thứ 2:
   - **iOS**: Mở file `.mobileconfig` -> vào *Cài đặt > Đã tải về hồ sơ* để cài đặt -> sau đó vào *Cài đặt > Cài đặt chung > Giới thiệu > Cài đặt tin cậy chứng chỉ* và bật tin cậy cho **ProxyShare Root CA**.
   - **Android / Windows**: Cài đặt file `.crt` vào kho chứng chỉ CA gốc đáng tin cậy của hệ thống.
4. Mở mục **Nhật ký kết nối & giải mã** trong app để xem các yêu cầu HTTPS đang đi qua.

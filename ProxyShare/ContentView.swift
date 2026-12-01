import SwiftUI
import UIKit

struct ContentView: View {
    @EnvironmentObject private var vpn: VPNManager

    @State private var portText: String = "1082"
    @State private var copiedBanner: Bool = false
    @State private var shareFileURL: URL?
    @State private var showShareSheet: Bool = false
    @State private var showLogsSheet: Bool = false
    @State private var showRegenerateAlert: Bool = false

    var body: some View {
        NavigationView {
            List {
                // MARK: - Section 1: Main Toggle
                Section {
                    Toggle(isOn: Binding(
                        get: { vpn.isShareEnabled },
                        set: { newValue in
                            applyPortText()
                            vpn.setShareEnabled(newValue)
                        }
                    )) {
                        HStack(spacing: 10) {
                            Text("Bật Chia sẻ")
                            if vpn.isTransitioning {
                                ProgressView()
                                    .scaleEffect(0.8)
                            }
                        }
                    }
                    .tint(.blue)
                } footer: {
                    if vpn.isActivelyRunning {
                        let count = vpn.tunnelStats?.activeConnections ?? 0
                        let modeLabel = vpn.config.useVPNExtension ? "VPN" : "Trực tiếp"
                        Text("Đang hoạt động (\(modeLabel)) trên \(vpn.shareAddress.label) (\(vpn.shareAddress.ip):\(String(vpn.config.port))) • \(count) kết nối")
                            .foregroundColor(.green)
                    } else if let err = vpn.lastErrorMessage {
                        Text(err)
                            .foregroundColor(.red)
                    } else {
                        Text("Bật Điểm truy cập cá nhân (4G) rồi bật công tắc này để chia sẻ proxy cho thiết bị khác.")
                    }
                }

                // MARK: - Section 2: IP, Port, Auth (matching Shadowrocket layout)
                Section {
                    // IP Row
                    Button {
                        UIPasteboard.general.string = "\(vpn.shareAddress.ip):\(String(vpn.config.port))"
                        withAnimation { copiedBanner = true }
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) {
                            withAnimation { copiedBanner = false }
                        }
                    } label: {
                        HStack {
                            Text("IP")
                                .foregroundColor(.primary)
                            Spacer()
                            if copiedBanner {
                                Text("Đã sao chép")
                                    .font(.caption)
                                    .foregroundColor(.green)
                                    .padding(.trailing, 4)
                            }
                            Text(vpn.shareAddress.ip)
                                .foregroundColor(.secondary)
                                .monospacedDigit()
                            Button {
                                vpn.refreshIP()
                            } label: {
                                Image(systemName: "arrow.clockwise")
                                    .font(.caption)
                                    .foregroundColor(.blue)
                            }
                            .buttonStyle(.borderless)
                            .padding(.leading, 4)
                        }
                    }

                    // Port Row
                    HStack {
                        Text("Cảng")
                        Spacer()
                        TextField("1082", text: $portText)
                            .keyboardType(.numberPad)
                            .multilineTextAlignment(.trailing)
                            .foregroundColor(.secondary)
                            .monospacedDigit()
                            .frame(width: 90)
                            .onChange(of: portText) { _ in
                                applyPortText()
                            }
                    }

                    // Authentication Toggle
                    Toggle("Xác thực", isOn: Binding(
                        get: { vpn.config.authEnabled },
                        set: { enabled in
                            vpn.config.authEnabled = enabled
                            vpn.saveConfig(restartIfRunning: true)
                        }
                    ))
                    .tint(.blue)

                    if vpn.config.authEnabled {
                        HStack {
                            Text("Tài khoản")
                            Spacer()
                            TextField("proxy", text: Binding(
                                get: { vpn.config.username },
                                set: {
                                    vpn.config.username = $0
                                    vpn.saveConfig(restartIfRunning: false)
                                }
                            ))
                            .multilineTextAlignment(.trailing)
                            .autocapitalization(.none)
                            .disableAutocorrection(true)
                            .foregroundColor(.secondary)
                        }

                        HStack {
                            Text("Mật khẩu")
                            Spacer()
                            SecureField("123456", text: Binding(
                                get: { vpn.config.password },
                                set: {
                                    vpn.config.password = $0
                                    vpn.saveConfig(restartIfRunning: false)
                                }
                            ))
                            .multilineTextAlignment(.trailing)
                            .foregroundColor(.secondary)
                        }
                    }
                } footer: {
                    Text("Dịch vụ này hỗ trợ cả giao thức SOCKS5 và HTTP.")
                }

                // MARK: - Section 3: HTTPS Decryption
                Section {
                    Toggle("Giải mã HTTPS", isOn: Binding(
                        get: { vpn.config.httpsDecryptEnabled },
                        set: { enabled in
                            vpn.config.httpsDecryptEnabled = enabled
                            vpn.saveConfig(restartIfRunning: true)
                        }
                    ))
                    .tint(.blue)

                    if vpn.config.httpsDecryptEnabled {
                        Button {
                            exportRootCA(asMobileConfig: true)
                        } label: {
                            Label("Cài / Chia sẻ chứng chỉ gốc (.mobileconfig)", systemImage: "checkmark.shield")
                        }

                        Button {
                            exportRootCA(asMobileConfig: false)
                        } label: {
                            Label("Xuất chứng chỉ định dạng PEM (.crt)", systemImage: "doc.badge.gearshape")
                        }

                        Button(role: .destructive) {
                            showRegenerateAlert = true
                        } label: {
                            Label("Tạo lại chứng chỉ gốc CA", systemImage: "arrow.triangle.2.circlepath")
                        }
                    }
                } footer: {
                    Text("Nếu kích hoạt, các yêu cầu từ các thiết bị khác trong mạng cục bộ cũng sẽ trải qua giải mã HTTPS (Lưu ý: Để thực hiện giải mã HTTPS, thiết bị truy cập cần cài đặt đúng chứng chỉ gốc được cấu hình bởi ứng dụng này và được thiết bị đó tin cậy).")
                }

                // MARK: - Section 4: Engine Mode & Diagnostics
                Section {
                    Toggle("Chạy trong VPN Extension", isOn: Binding(
                        get: { vpn.config.useVPNExtension },
                        set: { vpn.switchMode(useVPNExtension: $0) }
                    ))
                    .tint(.blue)

                    if vpn.isActivelyRunning {
                        Button {
                            vpn.requestTunnelStats()
                            showLogsSheet = true
                        } label: {
                            HStack {
                                Label("Nhật ký & Kiểm tra Proxy", systemImage: "list.bullet.rectangle")
                                Spacer()
                                if let total = vpn.tunnelStats?.totalConnections {
                                    Text("\(total)")
                                        .foregroundColor(.secondary)
                                }
                                Image(systemName: "chevron.right")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                        }
                    }
                } footer: {
                    Text("Tắt tùy chọn này (mặc định) để chạy trực tiếp trong ứng dụng chính với quyền Mạng cục bộ, tránh bị iOS chặn kết nối từ Điểm truy cập cá nhân.")
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Chia sẻ Proxy")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                portText = String(vpn.config.port)
                vpn.refreshIP()
            }
            .sheet(isPresented: $showShareSheet) {
                if let url = shareFileURL {
                    ActivityShareSheet(items: [url])
                }
            }
            .sheet(isPresented: $showLogsSheet) {
                LogsSheetView(vpn: vpn)
            }
            .alert("Tạo lại chứng chỉ gốc?", isPresented: $showRegenerateAlert) {
                Button("Hủy", role: .cancel) {}
                Button("Tạo mới", role: .destructive) {
                    vpn.regenerateRootCA()
                }
            } message: {
                Text("Các thiết bị khác sẽ cần cài đặt và tin cậy lại chứng chỉ mới nếu bạn thay đổi.")
            }
        }
        .navigationViewStyle(.stack)
    }

    private func applyPortText() {
        let filtered = portText.filter(\.isNumber)
        if filtered != portText {
            portText = filtered
        }
        if let val = UInt16(filtered), val >= 1024 {
            if vpn.config.port != val {
                vpn.config.port = val
                vpn.saveConfig(restartIfRunning: false)
            }
        }
    }

    private func exportRootCA(asMobileConfig: Bool) {
        guard let bundle = vpn.currentRootCABundle() else { return }
        let tempDir = FileManager.default.temporaryDirectory
        let fileURL: URL
        let data: Data
        if asMobileConfig {
            fileURL = tempDir.appendingPathComponent("ProxyShareRootCA.mobileconfig")
            data = bundle.mobileConfigData()
        } else {
            fileURL = tempDir.appendingPathComponent("ProxyShareRootCA.crt")
            data = Data(bundle.certPEM.utf8)
        }
        do {
            try data.write(to: fileURL, options: .atomic)
            shareFileURL = fileURL
            showShareSheet = true
        } catch {
            vpn.lastErrorMessage = "Không thể xuất chứng chỉ: \(error.localizedDescription)"
        }
    }
}

struct LogsSheetView: View {
    @ObservedObject var vpn: VPNManager
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationView {
            List {
                Section("Kiểm tra nhanh trên iPhone") {
                    Button {
                        vpn.runSelfTest()
                    } label: {
                        Label("Kiểm tra Proxy (\(vpn.shareAddress.ip):\(String(vpn.config.port)))", systemImage: "network")
                    }
                    if let testResult = vpn.selfTestResult {
                        Text(testResult)
                            .font(.caption)
                            .foregroundColor(testResult.hasPrefix("Thành công") ? .green : .orange)
                            .textSelection(.enabled)
                    }
                }

                if let ipcErr = vpn.ipcStatusMessage {
                    Section("Cảnh báo") {
                        Text(ipcErr)
                            .font(.caption)
                            .foregroundColor(.red)
                    }
                }

                if let stats = vpn.tunnelStats {
                    Section("Thống kê") {
                        HStack {
                            Text("Kết nối đang mở")
                            Spacer()
                            Text("\(stats.activeConnections)").foregroundColor(.secondary)
                        }
                        HStack {
                            Text("Tổng kết nối")
                            Spacer()
                            Text("\(stats.totalConnections)").foregroundColor(.secondary)
                        }
                        HStack {
                            Text("Dữ liệu nhận / gửi")
                            Spacer()
                            Text("\(formatBytes(stats.bytesIn)) / \(formatBytes(stats.bytesOut))")
                                .foregroundColor(.secondary)
                        }
                    }

                    Section("Yêu cầu gần đây") {
                        if stats.recentLogs.isEmpty {
                            Text("Chưa có yêu cầu nào.")
                                .foregroundColor(.secondary)
                        } else {
                            ForEach(stats.recentLogs.reversed(), id: \.self) { entry in
                                Text(entry)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                            }
                        }
                    }
                } else {
                    Text("Chưa nhận được dữ liệu thống kê.")
                        .foregroundColor(.secondary)
                }
            }
            .navigationTitle("Nhật ký Proxy")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Làm mới") { vpn.requestTunnelStats() }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Đóng") { dismiss() }
                }
            }
            .onAppear { vpn.requestTunnelStats() }
        }
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        let formatter = ByteCountFormatter()
        formatter.countStyle = .binary
        return formatter.string(fromByteCount: Int64(bytes))
    }
}

struct ActivityShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

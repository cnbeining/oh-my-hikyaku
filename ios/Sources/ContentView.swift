import HikyakuMobile
import SwiftUI
import UIKit

final class TunnelController: ObservableObject {
    @Published var isRunning = false
    @Published var isReloading = false
    @Published var activeSocksAddr = ""
    @Published var activeHTTPAddr = ""
    @Published var errorMessage = ""
    @Published var logs = ""

    private var tunnel: MobileTunnel?
    private let keepAlive = KeepAliveAudio()
    private var logTimer: Timer?

    func makeConfig(
        socksListen: String,
        httpListen: String,
        server: String,
        psk: String,
        transport: String,
        sni: String,
        verifyName: String,
        pin: String,
        insecure: Bool,
        wsPath: String,
        wsHost: String
    ) -> MobileConfig {
        let cfg = MobileConfig()
        cfg.socksListen = socksListen.trimmingCharacters(in: .whitespacesAndNewlines)
        cfg.httpListen = httpListen.trimmingCharacters(in: .whitespacesAndNewlines)
        cfg.server = server.trimmingCharacters(in: .whitespacesAndNewlines)
        cfg.psk = psk
        cfg.carriers = 1
        cfg.transport = transport
        cfg.sni = sni.trimmingCharacters(in: .whitespacesAndNewlines)
        cfg.verifyName = verifyName.trimmingCharacters(in: .whitespacesAndNewlines)
        cfg.pin = pin.trimmingCharacters(in: .whitespacesAndNewlines)
        cfg.insecure = insecure
        cfg.wsPath = wsPath.trimmingCharacters(in: .whitespacesAndNewlines)
        cfg.wsHost = wsHost.trimmingCharacters(in: .whitespacesAndNewlines)
        return cfg
    }

    func start(cfg: MobileConfig, enableKeepAlive: Bool) {
        stop()
        errorMessage = ""
        do {
            var err: NSError?
            let t = MobileStart(cfg, &err)
            if let err {
                throw err
            }
            guard let t else {
                throw NSError(domain: "OhMyHikyaku", code: 1, userInfo: [NSLocalizedDescriptionKey: "Failed to start tunnel"])
            }
            tunnel = t
            isRunning = true
            activeSocksAddr = t.socksAddr()
            activeHTTPAddr = t.httpAddr()
            if enableKeepAlive {
                keepAlive.start()
            }
            startLogPolling()
            refreshLogs()
        } catch {
            errorMessage = error.localizedDescription
            isRunning = false
            activeSocksAddr = ""
            activeHTTPAddr = ""
            keepAlive.stop()
        }
    }

    func reload(cfg: MobileConfig) {
        guard let tunnel else { return }
        errorMessage = ""
        isReloading = true
        DispatchQueue.global(qos: .userInitiated).async {
            var reloadErr: Error?
            do {
                try tunnel.reload(cfg)
            } catch {
                reloadErr = error
            }
            DispatchQueue.main.async {
                self.isReloading = false
                if let reloadErr {
                    self.errorMessage = "Reload failed: \(reloadErr.localizedDescription)"
                } else {
                    self.errorMessage = ""
                }
                self.activeSocksAddr = tunnel.socksAddr()
                self.activeHTTPAddr = tunnel.httpAddr()
                self.refreshLogs()
            }
        }
    }

    func stop() {
        logTimer?.invalidate()
        logTimer = nil
        if let t = tunnel {
            try? t.stop()
            logs = t.recentLogs()
        }
        tunnel = nil
        keepAlive.stop()
        isRunning = false
        isReloading = false
        activeSocksAddr = ""
        activeHTTPAddr = ""
    }

    func updateKeepAlive(_ enabled: Bool) {
        guard isRunning else { return }
        if enabled {
            keepAlive.start()
        } else {
            keepAlive.stop()
        }
    }

    private func startLogPolling() {
        logTimer?.invalidate()
        logTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            self?.refreshLogs()
        }
    }

    func refreshLogs() {
        guard let tunnel else { return }
        logs = tunnel.recentLogs()
    }
}

struct ContentView: View {
    @StateObject private var controller = TunnelController()

    @AppStorage("hk_server") private var server = ""
    @AppStorage("hk_psk") private var psk = ""
    @AppStorage("hk_transport") private var transport = "tls"
    @AppStorage("hk_sni") private var sni = ""
    @AppStorage("hk_verify_name") private var verifyName = ""
    @AppStorage("hk_pin") private var pin = ""
    @AppStorage("hk_insecure") private var insecure = false
    @AppStorage("hk_ws_path") private var wsPath = "/ws/"
    @AppStorage("hk_ws_host") private var wsHost = ""
    @AppStorage("hk_socks_listen") private var socksListen = "127.0.0.1:1080"
    @AppStorage("hk_http_listen") private var httpListen = "127.0.0.1:8080"
    @AppStorage("hk_keep_alive") private var keepAlive = true
    @State private var copiedLabel = ""

    private func currentConfig() -> MobileConfig {
        controller.makeConfig(
            socksListen: socksListen,
            httpListen: httpListen,
            server: server,
            psk: psk,
            transport: transport,
            sni: sni,
            verifyName: verifyName,
            pin: pin,
            insecure: insecure,
            wsPath: wsPath,
            wsHost: wsHost
        )
    }

    private func copyAddress(_ value: String, label: String) {
        UIPasteboard.general.string = value
        copiedLabel = label
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            if copiedLabel == label {
                copiedLabel = ""
            }
        }
    }

    var body: some View {
        NavigationView {
            Form {
                Section("Status") {
                    HStack {
                        Circle()
                            .fill(controller.isRunning ? Color.green : Color.secondary)
                            .frame(width: 10, height: 10)
                        Text(controller.isReloading ? "Reloading SNI..." : (controller.isRunning ? "Running" : "Stopped"))
                            .font(.headline)
                    }

                    if controller.isRunning {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text("SOCKS5")
                                    .font(.caption.bold())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.blue.opacity(0.18))
                                    .foregroundColor(.blue)
                                    .cornerRadius(5)
                                Text(controller.activeSocksAddr)
                                    .font(.subheadline.monospaced())
                                Spacer()
                                Button(copiedLabel == "SOCKS5" ? "Copied" : "Copy") {
                                    copyAddress(controller.activeSocksAddr, label: "SOCKS5")
                                }
                                .font(.caption)
                                .buttonStyle(.borderless)
                            }
                            if !controller.activeHTTPAddr.isEmpty {
                                HStack {
                                    Text("HTTP")
                                        .font(.caption.bold())
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.orange.opacity(0.18))
                                        .foregroundColor(.orange)
                                        .cornerRadius(5)
                                    Text(controller.activeHTTPAddr)
                                        .font(.subheadline.monospaced())
                                    Spacer()
                                    Button(copiedLabel == "HTTP" ? "Copied" : "Copy") {
                                        copyAddress(controller.activeHTTPAddr, label: "HTTP")
                                    }
                                    .font(.caption)
                                    .buttonStyle(.borderless)
                                }
                            }
                        }
                        .padding(.vertical, 2)
                    }

                    if !controller.errorMessage.isEmpty {
                        Text(controller.errorMessage)
                            .font(.footnote)
                            .foregroundColor(.red)
                    }

                    HStack(spacing: 12) {
                        Button(controller.isRunning ? "Stop Tunnel" : "Start Tunnel") {
                            if controller.isRunning {
                                controller.stop()
                            } else {
                                controller.start(cfg: currentConfig(), enableKeepAlive: keepAlive)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(controller.isRunning ? .red : .accentColor)

                        if controller.isRunning {
                            Button("Apply SNI") {
                                controller.reload(cfg: currentConfig())
                            }
                            .buttonStyle(.bordered)
                            .disabled(controller.isReloading)
                        }
                    }

                    Toggle("Background Keep-Alive (Silent Audio)", isOn: $keepAlive)
                        .onChange(of: keepAlive) { newValue in
                            controller.updateKeepAlive(newValue)
                        }
                }

                Section("Server & SNI") {
                    TextField("Server (e.g. relay.example.net:443)", text: $server)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Picker("Transport", selection: $transport) {
                        Text("Native TLS (tls)").tag("tls")
                        Text("WebSocket + TLS (ws)").tag("ws")
                        Text("Raw TCP (raw)").tag("raw")
                    }
                    TextField("TLS SNI / server_name (optional)", text: $sni)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Pre-Shared Key (PSK)", text: $psk)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                if transport == "ws" {
                    Section("WebSocket") {
                        TextField("Path (e.g. /ws/)", text: $wsPath)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("HTTP Host (optional)", text: $wsHost)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                }

                if transport != "raw" {
                    Section("TLS Verification") {
                        Toggle("Allow Insecure (skip cert check)", isOn: $insecure)
                        if !insecure {
                            TextField("Verify Name (optional)", text: $verifyName)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                            TextField("SPKI Pin (sha256/...)", text: $pin)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                    }
                }

                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("SOCKS5 Proxy (TCP + UDP — use this in Shadowrocket)")
                            .font(.caption.bold())
                            .foregroundColor(.blue)
                        TextField("127.0.0.1:1080", text: $socksListen)
                            .font(.body.monospaced())
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text("HTTP / HTTPS Proxy (optional — for Wi-Fi manual proxy)")
                            .font(.caption.bold())
                            .foregroundColor(.orange)
                        TextField("127.0.0.1:8080 (blank to disable)", text: $httpListen)
                            .font(.body.monospaced())
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                } header: {
                    Text("Local Proxy Ports")
                } footer: {
                    Text("Match the protocol type to the port: point Shadowrocket's Socks5 node at the SOCKS5 port, or iOS Wi-Fi HTTP Proxy at the HTTP port.")
                }

                Section("Logs") {
                    ScrollView {
                        Text(controller.logs.isEmpty ? "No logs yet." : controller.logs)
                            .font(.caption.monospaced())
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                    }
                    .frame(minHeight: 140, maxHeight: 220)
                }
            }
            .navigationTitle("Oh My Hikyaku")
        }
        .navigationViewStyle(.stack)
    }
}

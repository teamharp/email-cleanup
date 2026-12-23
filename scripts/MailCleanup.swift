// Native window for Mail Cleanup. `install-app` compiles this file on the Mac that will run it.
//
// It starts the local server through the bundled launcher script, shows it in a WKWebView, and shuts the
// server down when the window closes. All mail work stays in the Python server.

import AppKit
import WebKit

let appName = Bundle.main.object(forInfoDictionaryKey: "CFBundleName") as? String ?? "Mail Cleanup"

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate,
    WKScriptMessageHandler
{
    var window: NSWindow!
    var webView: WKWebView!
    let spinner = NSProgressIndicator()
    var server: URL?
    var token = ""
    var starting = false
    var quitting = false
    var colorWatch: NSKeyValueObservation?
    var termSignal: DispatchSourceSignal?
    lazy var session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.connectionProxyDictionary = [:]
        c.timeoutIntervalForRequest = 3
        return URLSession(configuration: c)
    }()

    // MARK: Start

    func applicationDidFinishLaunching(_ note: Notification) {
        buildMenu()
        buildWindow()
        signal(SIGTERM, SIG_IGN)
        termSignal = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        termSignal?.setEventHandler { NSApp.terminate(nil) }
        termSignal?.resume()
        NSApp.activate(ignoringOtherApps: true)
        startServer()
    }

    func buildWindow() {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(self, name: "appQuit")
        config.userContentController.add(self, name: "appCopy")
        // WebKit refuses clipboard writes that follow a network call, so hand the text to the app instead
        config.userContentController.addUserScript(WKUserScript(
            source: """
                Object.defineProperty(navigator, "clipboard", { value: {
                  writeText: async (t) => { window.webkit.messageHandlers.appCopy.postMessage(String(t)); } } });
                """,
            injectionTime: .atDocumentStart, forMainFrameOnly: true))
        webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.isHidden = true

        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1240, height: 860),
            styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = appName
        window.titleVisibility = .hidden  // the page has its own heading
        window.titlebarAppearsTransparent = true
        window.isReleasedWhenClosed = false
        window.minSize = NSSize(width: 760, height: 520)
        window.tabbingMode = .disallowed
        window.delegate = self

        let content = NSView()
        window.contentView = content
        spinner.style = .spinning
        spinner.startAnimation(nil)
        for v in [webView!, spinner] as [NSView] {
            v.translatesAutoresizingMaskIntoConstraints = false
            content.addSubview(v)
        }
        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: content.topAnchor),
            webView.bottomAnchor.constraint(equalTo: content.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            spinner.centerXAnchor.constraint(equalTo: content.centerXAnchor),
            spinner.centerYAnchor.constraint(equalTo: content.centerYAnchor),
        ])
        // Keep the title bar the same color as the page's own light, dark, or warm theme
        colorWatch = webView.observe(\.underPageBackgroundColor) { [weak self] view, _ in
            guard let self, !view.isHidden else { return }
            self.window.backgroundColor = view.underPageBackgroundColor
        }
        window.center()
        window.setFrameAutosaveName("MailCleanupMain")
        window.makeKeyAndOrderFront(nil)
    }

    /// The launcher reuses a running server or starts one, then prints its address.
    func startServer() {
        guard let script = Bundle.main.url(forResource: "mail-cleanup-launcher", withExtension: nil) else {
            return fail("This copy of \(appName) is incomplete. Create it again with install-app.")
        }
        starting = true
        DispatchQueue.global(qos: .userInitiated).async {
            let proc = Process()
            let pipe = Pipe()
            proc.executableURL = URL(fileURLWithPath: "/bin/zsh")
            proc.arguments = [script.path]
            proc.standardOutput = pipe
            do { try proc.run() } catch {
                return self.onMain { self.starting = false; self.fail(error.localizedDescription) }
            }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            self.onMain {
                self.starting = false
                guard proc.terminationStatus == 0, let url = URL(string: text), url.host == "127.0.0.1",
                    let query = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems,
                    let tok = query.first(where: { $0.name == "token" })?.value
                else {
                    // The launcher has already shown its own alert
                    if self.quitting { return NSApp.reply(toApplicationShouldTerminate: true) }
                    return NSApp.terminate(nil)
                }
                self.server = url
                self.token = tok
                if self.quitting { return self.stopServer() }  // closed while it was starting
                self.webView.load(URLRequest(url: url))
            }
        }
    }

    func fail(_ message: String) {
        let a = NSAlert()
        a.alertStyle = .critical
        a.messageText = "\(appName) could not open"
        a.informativeText = message
        a.runModal()
        NSApp.terminate(nil)
    }

    // MARK: Quit

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        NSApp.terminate(nil)
        return false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if quitting { return .terminateLater }
        if server == nil && !starting { return .terminateNow }
        quitting = true
        if starting {
            window.orderOut(nil)
            return .terminateLater
        }
        call("/api/busy", "GET") { reply in
            if reply?["busy"] as? Bool == true, !self.confirmQuitWhileBusy() {
                self.quitting = false
                return NSApp.reply(toApplicationShouldTerminate: false)
            }
            self.stopServer()
        }
        return .terminateLater
    }

    func stopServer() {
        window.orderOut(nil)
        call("/api/shutdown", "POST") { _ in self.waitUntilStopped(tries: 30) }
    }

    /// Common modes, so this still runs while a dialog is open or a quit is pending.
    func onMain(_ work: @escaping () -> Void) {
        RunLoop.main.perform(inModes: [.common, .modalPanel], block: work)
        CFRunLoopWakeUp(CFRunLoopGetMain())
    }

    func confirmQuitWhileBusy() -> Bool {
        let a = NSAlert()
        a.messageText = "Mail Cleanup is still working"
        a.informativeText =
            "A scan or cleanup is running. Quitting now stops it partway, and mail it has already moved stays moved."
        a.addButton(withTitle: "Keep Working")
        a.addButton(withTitle: "Quit Anyway")
        return a.runModal() == .alertSecondButtonReturn
    }

    /// Leave only once the server is gone, so reopening right away cannot attach to one that is closing.
    func waitUntilStopped(tries: Int) {
        call("/api/busy", "GET") { reply in
            if reply == nil || tries == 0 { return NSApp.reply(toApplicationShouldTerminate: true) }
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.1) {
                self.onMain { self.waitUntilStopped(tries: tries - 1) }
            }
        }
    }

    /// nil means the server did not answer.
    func call(_ path: String, _ method: String, done: @escaping ([String: Any]?) -> Void) {
        guard let base = server, let url = URL(string: path, relativeTo: base) else { return done(nil) }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue(token, forHTTPHeaderField: "X-CSRF-Token")
        if method == "POST" {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = Data("{}".utf8)
        }
        session.dataTask(with: req) { data, response, _ in
            let json = data.flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any]
            self.onMain { done(response == nil ? nil : json ?? [:]) }
        }.resume()
    }

    // MARK: Page

    func userContentController(_ c: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame else { return }
        if message.name == "appQuit" {
            NSApp.terminate(nil)
        } else if message.name == "appCopy", let text = message.body as? String {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
        }
    }

    func webView(_ view: WKWebView, didFinish navigation: WKNavigation!) {
        spinner.stopAnimation(nil)
        spinner.isHidden = true
        view.isHidden = false
        window.backgroundColor = view.underPageBackgroundColor
        window.makeFirstResponder(view)
    }

    func webView(_ view: WKWebView, didFailProvisionalNavigation nav: WKNavigation!, withError error: Error) {
        let code = (error as NSError).code
        if code == NSURLErrorCancelled || code == 102 { return }  // 102: handed to the browser below
        server = nil
        fail("Its local server stopped answering. Open \(appName) again to restart it.")
    }

    func webViewWebContentProcessDidTerminate(_ view: WKWebView) { reload(nil) }

    /// Only our own server loads in this window. Links in mail open in the default browser.
    func webView(
        _ view: WKWebView, decidePolicyFor action: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        guard let url = action.request.url else { return decisionHandler(.cancel) }
        if url.scheme == "http", url.host == server?.host, url.port == server?.port {
            return decisionHandler(.allow)
        }
        if action.targetFrame?.isMainFrame == false, url.scheme == "about" { return decisionHandler(.allow) }
        if action.navigationType == .linkActivated { openOutside(url) }
        decisionHandler(.cancel)
    }

    func webView(
        _ view: WKWebView, createWebViewWith config: WKWebViewConfiguration, for action: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        if let url = action.request.url { openOutside(url) }
        return nil
    }

    func openOutside(_ url: URL) {
        if ["http", "https", "mailto"].contains(url.scheme?.lowercased() ?? "") { NSWorkspace.shared.open(url) }
    }

    func webView(
        _ view: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping () -> Void
    ) {
        let a = NSAlert()
        a.messageText = appName
        a.informativeText = message
        a.beginSheetModal(for: window) { _ in completionHandler() }
    }

    func webView(
        _ view: WKWebView, runJavaScriptConfirmPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping (Bool) -> Void
    ) {
        let a = NSAlert()
        a.messageText = appName
        a.informativeText = message
        a.addButton(withTitle: "OK")
        a.addButton(withTitle: "Cancel")
        a.beginSheetModal(for: window) { completionHandler($0 == .alertFirstButtonReturn) }
    }

    func webView(
        _ view: WKWebView, runJavaScriptTextInputPanelWithPrompt prompt: String, defaultText: String?,
        initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (String?) -> Void
    ) {
        let a = NSAlert()
        a.messageText = appName
        a.informativeText = prompt
        a.addButton(withTitle: "OK")
        a.addButton(withTitle: "Cancel")
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 280, height: 24))
        field.stringValue = defaultText ?? ""
        a.accessoryView = field
        a.window.initialFirstResponder = field
        a.beginSheetModal(for: window) { completionHandler($0 == .alertFirstButtonReturn ? field.stringValue : nil) }
    }

    // MARK: Menu

    @objc func reload(_ sender: Any?) { if let url = server { webView.load(URLRequest(url: url)) } }
    @objc func zoomIn(_ sender: Any?) { webView.pageZoom = min(2.5, webView.pageZoom + 0.1) }
    @objc func zoomOut(_ sender: Any?) { webView.pageZoom = max(0.5, webView.pageZoom - 0.1) }
    @objc func zoomReset(_ sender: Any?) { webView.pageZoom = 1 }
    @objc func openSettings(_ sender: Any?) {
        webView.evaluateJavaScript("document.querySelector('.tab-btn[data-tab=\"settings\"]').click()")
    }

    func buildMenu() {
        let bar = NSMenu()
        func menu(_ title: String, _ items: [(String, Selector, String)?]) -> NSMenu {
            let m = NSMenu(title: title)
            for item in items {
                if let (name, action, key) = item {
                    m.addItem(withTitle: name, action: action, keyEquivalent: key)
                } else {
                    m.addItem(.separator())
                }
            }
            let holder = NSMenuItem()
            holder.submenu = m
            bar.addItem(holder)
            return m
        }
        let app = menu(appName, [
            ("About \(appName)", #selector(NSApplication.orderFrontStandardAboutPanel(_:)), ""), nil,
            ("Settings…", #selector(openSettings(_:)), ","), nil,
            ("Hide \(appName)", #selector(NSApplication.hide(_:)), "h"),
            ("Hide Others", #selector(NSApplication.hideOtherApplications(_:)), "h"),
            ("Show All", #selector(NSApplication.unhideAllApplications(_:)), ""), nil,
            ("Quit \(appName)", #selector(NSApplication.terminate(_:)), "q"),
        ])
        app.item(withTitle: "Hide Others")?.keyEquivalentModifierMask = [.command, .option]
        _ = menu("Edit", [
            ("Undo", Selector(("undo:")), "z"), ("Redo", Selector(("redo:")), "Z"), nil,
            ("Cut", #selector(NSText.cut(_:)), "x"), ("Copy", #selector(NSText.copy(_:)), "c"),
            ("Paste", #selector(NSText.paste(_:)), "v"), ("Select All", #selector(NSText.selectAll(_:)), "a"),
        ])
        _ = menu("View", [
            ("Reload", #selector(reload(_:)), "r"), nil,
            ("Actual Size", #selector(zoomReset(_:)), "0"), ("Zoom In", #selector(zoomIn(_:)), "+"),
            ("Zoom Out", #selector(zoomOut(_:)), "-"),
        ])
        NSApp.windowsMenu = menu("Window", [
            ("Close", #selector(NSWindow.performClose(_:)), "w"),
            ("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"),
            ("Zoom", #selector(NSWindow.performZoom(_:)), ""),
        ])
        NSApp.mainMenu = bar
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()

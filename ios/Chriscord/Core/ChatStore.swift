import Foundation
import SwiftUI
import Observation
import UIKit
import Photos
import PhotosUI
import Chriscord   // the Go core, built by scripts/build-core.sh

/// The Go client is goroutine-safe; this just lets it cross actor lines.
final class Core: @unchecked Sendable {
    let c: ChriscordClient
    init(c: ChriscordClient) { self.c = c }
}

/// Receives events from Go (on a background goroutine) and hands them to the
/// store on the main queue, in order.
final class EventBridge: NSObject, ChriscordEventHandlerProtocol {
    weak var store: ChatStore?

    func onEvent(_ kind: String?, payload: String?) {
        let k = kind ?? "", p = payload ?? "{}"
        DispatchQueue.main.async { [weak self] in
            MainActor.assumeIsolated { self?.store?.handle(kind: k, payload: p) }
        }
    }
}

/// Go methods that return a value *and* an error come into Swift as
/// `foo(args, error: NSErrorPointer)` rather than `throws`; this turns them
/// back into a throwing call: `try goCall { core.c.rooms($0) }`.
func goCall<T>(_ body: (NSErrorPointer) -> T) throws -> T {
    var err: NSError?
    let value = body(&err)
    if let err { throw err }
    return value
}

/// Runs a blocking Go call off the main thread.
func background<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await Task.detached(priority: .userInitiated) { try work() }.value
}

@MainActor
@Observable
final class ChatStore {
    enum Phase: Equatable {
        case loading
        case needsAccount
        case locked(username: String)
        case ready
    }

    var phase: Phase = .loading
    var username = ""
    var servers: [SavedServer] = []

    var connectedDomain: String?
    var connecting = false
    var rooms: [Room] = []

    var currentBoard: Board?
    var messages: [Message] = [] { didSet { messageRows = ChatRow.rows(messages) } }
    /// The messages as the chat shows them (whether each starts a group),
    /// worked out once when they change — not on every redraw of the chat,
    /// which with a long scroll back was thousands of rows each time.
    private(set) var messageRows: [ChatRow] = []
    var historyLoaded = false
    var loadingOlder = false
    var reachedTop = false
    /// The last try at loading older messages failed (the network): the
    /// top of the list offers to try again, and it does when the network's back.
    var olderFailed = false
    /// Bumped each time older messages go in above: the chat keeps your
    /// place, so the new ones don't move what you're looking at.
    var olderPrepended = 0
    /// Called just before older messages go in above (ChatView notes where
    /// you are, to keep you there).
    @ObservationIgnored var beforeOlderPrepend: (() -> Void)?
    @ObservationIgnored var beforeOlderPrependBoard: String?
    /// What's showing came from the phone's kept history, and the server's
    /// latest is still on its way.
    @ObservationIgnored private var showingCached = false
    var typingUsers: Set<String> = []

    /// A short message shown as a banner (errors, "denied", …).
    var notice: String?
    /// The server's plugins (Plugins.swift), for commands in the message box.
    var plugins: [ServerPlugin] = []
    /// What a plugin answered you (the box above the message box).
    var pluginReply: PluginReply?
    @ObservationIgnored private var pluginReplyHide: Task<Void, Never>?
    /// Each plugin's panels: plugin id → channel ("" everyone) → panel.
    var pluginPanels: [String: [String: ShownPanel]] = [:]
    /// The plugin whose panel is open (its answers show in it).
    var openPluginPanel: String?
    /// Where you last asked a plugin something: its panel, or the box.
    @ObservationIgnored private var lastPluginAsk: (plugin: String, inPanel: Bool, at: Date)?

    /// While a chriscord.app sign-in waits for its emailed confirmation.
    var cloudApproval: CloudApproval?

    /// Bumped when someone's picture changes, so AvatarView refetches it.
    var avatarVersions: [String: Int] = [:]

    // The look (see Theme.swift). Like the desktop: on a server with its own
    // theme you see the server's, unless "Use my own theme" is on.
    private(set) var appearance = Appearance.default
    private(set) var palette = Palette.standard
    var ownAppearance = Appearance.default
    var useOwnTheme = false
    var serverAppearance: Appearance?
    var serverBanner: UIImage?

    /// Who's on the server (the members sheet), and each person's highest
    /// "shown separately" role.
    var members = MembersInfo()
    var hoistRoles: [String: HoistRole] = [:]

    // The server's custom emoji and stickers (by lowercase id).
    var customEmojis: [String: CustomEmoji] = [:]
    var stickers: [String: CustomSticker] = [:]

    /// The message the long-press menu is open for.
    var actionTarget: Message?
    /// When the drawer was last swiped (started or let go). A tap that
    /// lands as a swipe ends isn't a tap: letting go over the voice channel
    /// you're in opened the call screen instead of going to the chat.
    @ObservationIgnored var drawerSwipedAt = Date.distantPast
    /// The drawer (servers and channels) is out, or being swiped out. The
    /// floating call tile only shows over the chat: in the drawer, the
    /// call's in its voice channel's row.
    var drawerShowing = false
    var justSwipedDrawer: Bool { Date().timeIntervalSince(drawerSwipedAt) < 0.35 }
    /// Asks that message's row to open its media viewer (from the menu).
    var openMediaRequest: String?
    /// Asks the server screen to open this channel (from a search result).
    var navigateRequest: Board?
    /// The channel the chat shows (it stays put while the drawer's open).
    var activeBoard: Board?
    /// The server joined by itself when the app opens: one at most, like
    /// the desktop's bolt. Saved per account on this iPhone.
    var autoJoinDomain: String?
    /// The server being joined from the rail (its icon spins).
    var joiningDomain: String?
    @ObservationIgnored private var resumeTried = false

    /// false while looking at an older stretch of a channel (after jumping
    /// to a search result): new messages wait, and "Jump to present" shows.
    var viewingLive = true
    /// The message to scroll to and flash (after a jump).
    var highlightID: String?
    var loadingNewer = false
    /// Bumped to scroll the chat to the newest message (after sending).
    var scrollToLatest = 0
    @ObservationIgnored private var scrollAfterHistory = false
    /// A jump waiting for its channel to open.
    @ObservationIgnored private var pendingJump: String?

    /// Reactions you've used lately, newest first (the menu's quick row).
    var recentReactions: [String] = UserDefaults.standard.stringArray(forKey: "recentReactions")
        ?? ["👍", "❤️", "😂", "😮", "😢", "🔥"]

    /// Attachments being prepared/uploaded for the next message (the strip
    /// above the message box).
    var pending: [PendingAttachment] = []

    // Roles: what you're allowed to do, and name colours.
    var myPermissions = Perm.defaults
    /// Each person's highest role's position (not @everyone), for who can
    /// moderate whom; and whether the server has per-role permissions.
    var topRolePositions: [String: Double] = [:]
    var permsV2 = false
    var nameColors: [String: Color] = [:]
    /// Everyone's roles, most senior first (for their profile card).
    var userRoles: [String: [RoleTag]] = [:]
    /// Set to a username to open their profile card over the chat.
    var profileRequest: String?
    /// Set to open the reactions on a message: who reacted with what.
    var reactionsRequest: ReactionsTarget?
    /// Bumped when a message is pinned or unpinned (the Pins tab reloads).
    var pinsVersion = 0
    /// @mentions of you in channels you weren't looking at: board id →
    /// how many (the desktop's red @ count). Cleared when you open it.
    var mentionCounts: [String: Int] = [:]
    /// Mention alerts silenced on the connected server (the desktop's bell).
    var mentionsMuted = false

    let core: Core
    /// Calls: who's in the voice channels, and the one you're in.
    let call: CallStore
    /// The phone's network: Wi-Fi, mobile data or none, and when it changes.
    let network = NetworkMonitor()
    /// Settings → Storage & Data: what's kept, and what loads on mobile data.
    let data = DataSettings()
    /// Where message history is kept.
    @ObservationIgnored private let historyDir: String
    /// Lost the server connection and getting it back (the banner).
    var reconnecting = false
    private let bridge = EventBridge()
    @ObservationIgnored private var wantConnected = false
    @ObservationIgnored private var reconnectTask: Task<Void, Never>?
    /// Which reconnect run is current (a cancelled one mustn't clear the next).
    @ObservationIgnored private var reconnectRun = 0
    /// Try again now instead of finishing the back-off (the network changed).
    @ObservationIgnored private var reconnectKick = false
    @ObservationIgnored private var typingTimers: [String: Task<Void, Never>] = [:]
    @ObservationIgnored private var fileTasks: [String: Task<URL, Error>] = [:]

    init() {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        historyDir = caches.appendingPathComponent("history", isDirectory: true).path
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("chriscord", isDirectory: true)
        core = Core(c: ChriscordNewClient(dir.path)!)
        call = CallStore(core: core)
        bridge.store = self
        core.c.setHandler(bridge)
        call.chat = self
        // Message history is kept on the phone (core/historycache.go).
        // Attachments aren't: they can be any size. Opened ones live in a
        // small scratch folder for this run of the app only (openDir).
        core.c.setHistoryCacheDir(historyDir)
        Self.clearOpenFiles()
        network.onChange = { [weak self] iface, cameBack in self?.networkChanged(iface, cameBack: cameBack) }
        data.onChange = { [weak self] in self?.applyDataPolicy() }
        network.onReady = { [weak self] in self?.applyDataPolicy() }
        network.start()
        applyDataPolicy()
    }

    // MARK: - Storage & data

    /// What to load by itself on the network the phone's on now.
    var dataPolicy: DataSettings.Policy { data.policy(network) }

    /// Tells the Go core how to keep history, from the settings and the
    /// network (again whenever either changes).
    func applyDataPolicy() {
        let p = data.policy(network)
        let core = self.core, keep = data.keepHistory, hl = data.historyLimitMB
        Task.detached {
            core.c.setHistoryPolicy(keep, limitMB: hl, prefetchPages: p.prefetchPages, revalidateSecs: p.revalidateSecs)
        }
    }

    // MARK: Opened pictures and files (scratch, not a cache)

    /// Attachments aren't kept on the phone: they can be any size. A
    /// picture or file that's opened (to show it, Quick Look, share or
    /// save) is written here, decrypted, and only for as long as this run
    /// of the app — the folder's emptied at launch, and kept under
    /// `openLimit` meanwhile, losing what was used longest ago (anything
    /// bigger than that on its own goes as soon as something else is opened).
    /// Videos stream and are never written at all.
    nonisolated private static var openDir: URL {
        URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("open", isDirectory: true)
    }

    nonisolated private static let openLimit: Int64 = 200 << 20

    /// Empties the scratch folder, and anything earlier versions kept in
    /// Caches (pictures, and videos' encrypted chunks). The folders are
    /// moved aside at once (so nothing new lands in them) and deleted in
    /// the background (there may be a lot in them).
    nonisolated private static func clearOpenFiles() {
        let fm = FileManager.default
        let caches = fm.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        let trash = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("trash-\(UUID().uuidString)", isDirectory: true)
        try? fm.createDirectory(at: trash, withIntermediateDirectories: true)
        for (i, dir) in [openDir, caches.appendingPathComponent("files", isDirectory: true),
                         caches.appendingPathComponent("chunks", isDirectory: true)].enumerated() {
            try? fm.moveItem(at: dir, to: trash.appendingPathComponent("\(i)"))
        }
        DispatchQueue.global(qos: .background).async {
            // This one, and any an earlier launch didn't finish. (Its own
            // FileManager: the shared one isn't Sendable to capture.)
            let fm = FileManager.default
            let tmp = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            for f in (try? fm.contentsOfDirectory(at: tmp, includingPropertiesForKeys: nil)) ?? []
            where f.lastPathComponent.hasPrefix("trash-") {
                try? fm.removeItem(at: f)
            }
        }
    }

    /// Keeps the scratch folder under openLimit, except for `keeping` (just opened).
    nonisolated private static func trimOpenFiles(keeping: URL) {
        let fm = FileManager.default
        let keys: [URLResourceKey] = [.contentModificationDateKey]
        guard let folders = try? fm.contentsOfDirectory(at: openDir, includingPropertiesForKeys: keys) else { return }
        var items: [(url: URL, size: Int64, used: Date)] = []
        var total: Int64 = 0
        for f in folders {
            let size = folderSize(f)
            let used = (try? f.resourceValues(forKeys: Set(keys)).contentModificationDate) ?? .distantPast
            items.append((f, size, used))
            total += size
        }
        guard total > openLimit else { return }
        for item in items.sorted(by: { $0.used < $1.used }) where total > openLimit {
            if item.url.standardizedFileURL == keeping.standardizedFileURL { continue }
            if (try? fm.removeItem(at: item.url)) != nil { total -= item.size }
        }
    }

    /// Whether an attachment's already open in the scratch folder (so
    /// showing it again costs no data).
    func isOnPhone(_ att: Attachment) -> Bool {
        guard let id = att.id, !id.isEmpty else { return false }
        return FileManager.default.fileExists(atPath: cachedFileURL(for: att, id: id).path)
    }

    /// How much space kept history takes now.
    func refreshCacheUsage() async {
        let core = self.core
        let h = await Task.detached { () -> Int64 in
            struct Usage: Decodable { var history: Int64 }
            return Usage.decode(core.c.cacheUsage())?.history ?? 0
        }.value
        data.historyBytes = h
    }

    func clearHistoryCache() async {
        let core = self.core
        await Task.detached { core.c.clearHistoryCache() }.value
        await refreshCacheUsage()
    }

    nonisolated private static func folderSize(_ url: URL) -> Int64 {
        guard let e = FileManager.default.enumerator(at: url, includingPropertiesForKeys: [.fileSizeKey]) else { return 0 }
        var n: Int64 = 0
        for case let f as URL in e {
            n += Int64((try? f.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
        }
        return n
    }

    private func cachedFileURL(for att: Attachment, id: String) -> URL {
        Self.openDir
            .appendingPathComponent(ChatStore.safeName(id), isDirectory: true)
            .appendingPathComponent(ChatStore.safeName(att.name.isEmpty ? "file" : att.name))
    }

    // MARK: - Account

    func start() async {
        guard core.c.hasAccount() else { phase = .needsAccount; return }
        if let seed = Keychain.loadSeed() {
            let core = self.core
            if let name = try? await background({ try goCall { core.c.unlockSeed(seed, error: $0) } }) {
                didUnlock(name)
                return
            }
            Keychain.deleteSeed()
        }
        phase = .locked(username: core.c.storedUsername())
    }

    func importAccount(data: Data, passphrase: String, remember: Bool) async throws {
        let core = self.core
        let name = try await background { try goCall { core.c.importAccount(data, passphrase: passphrase, error: $0) } }
        if remember { Keychain.saveSeed(core.c.exportSeedHex()) }
        didUnlock(name)
    }

    func createAccount(username: String, passphrase: String, remember: Bool) async throws {
        let core = self.core
        let name = try await background { try goCall { core.c.createAccount(username, passphrase: passphrase, error: $0) } }
        if remember { Keychain.saveSeed(core.c.exportSeedHex()) }
        didUnlock(name)
    }

    /// Signs in with a chriscord.app account (username + password). The
    /// first time on this phone it waits for the emailed confirmation link
    /// (cloudApproval is set meanwhile).
    func cloudSignIn(username: String, password: String, remember: Bool) async throws {
        let core = self.core
        let device = UIDevice.current.name
        defer { cloudApproval = nil }
        let name = try await background {
            try goCall { core.c.cloudSign(in: username, password: password, deviceName: device, error: $0) }
        }
        if remember { Keychain.saveSeed(core.c.exportSeedHex()) }
        didUnlock(name)
    }

    func cancelCloudSignIn() {
        core.c.cancelCloudSignIn()
    }

    /// Crops to a square, shrinks to 512px, and saves it as your picture
    /// (the server asks for it and passes it on to everyone).
    func setProfilePicture(_ image: UIImage) async {
        guard let data = ChatStore.avatarJPEG(image) else { notice = "Couldn't read that picture"; return }
        let core = self.core
        do {
            try await background { try core.c.setProfilePicture(data) }
            AvatarCache.shared.invalidate(username)
            avatarVersions[username, default: 0] += 1
        } catch {
            notice = error.localizedDescription
        }
    }

    static func avatarJPEG(_ image: UIImage, side: CGFloat = 512) -> Data? {
        let w = image.size.width, h = image.size.height
        guard w > 0, h > 0 else { return nil }
        let crop = min(w, h)
        let scale = min(1, side / crop)
        let out = CGSize(width: crop * scale, height: crop * scale)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let img = UIGraphicsImageRenderer(size: out, format: format).image { _ in
            image.draw(in: CGRect(x: -(w - crop) / 2 * scale, y: -(h - crop) / 2 * scale,
                                  width: w * scale, height: h * scale))
        }
        return img.jpegData(compressionQuality: 0.85)
    }

    func unlock(passphrase: String, remember: Bool) async throws {
        let core = self.core
        let name = try await background { try goCall { core.c.unlock(passphrase, error: $0) } }
        if remember { Keychain.saveSeed(core.c.exportSeedHex()) }
        didUnlock(name)
    }

    func forgetAccount() {
        resumeTried = false
        wantConnected = false
        Keychain.deleteSeed()
        Self.clearOpenFiles()
        core.c.forgetAccount()
        resetServerState()
        connectedDomain = nil
        phase = .needsAccount
    }

    func lock() {
        resumeTried = false
        wantConnected = false
        Keychain.deleteSeed()
        core.c.disconnect()
        resetServerState()
        connectedDomain = nil
        phase = .locked(username: core.c.storedUsername())
    }

    private func didUnlock(_ name: String) {
        username = name
        autoJoinDomain = UserDefaults.standard.string(forKey: placeKey("autoJoin"))
        reloadServers()
        loadOwnAppearance()
        phase = .ready
    }

    // MARK: - Look

    /// Your theme from the desktop (client-settings.json, which comes with
    /// the account key and with chriscord.app sign-in).
    func loadOwnAppearance() {
        let raw = core.c.clientSettings()
        guard let data = raw.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            ownAppearance = .default
            refreshLook()
            return
        }
        ownAppearance = (obj["appearance"] as? [String: Any]).map { Appearance(settings: $0) } ?? .default
        useOwnTheme = (obj["appearanceOverride"] as? Bool) ?? false
        print("theme: own — base \(ownAppearance.base ?? "default"), accent \(ownAppearance.accent ?? "default"), background \(ownAppearance.image == nil ? "none" : "yes"), use own on servers: \(useOwnTheme)")
        refreshLook()
    }

    /// The connected server's theme, background and banner.
    func loadServerLook() async {
        guard let domain = connectedDomain else { return }
        let core = self.core
        guard let json = try? await background({ try goCall { core.c.serverInfo(domain, error: $0) } }),
              let data = json.data(using: .utf8),
              let info = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              connectedDomain == domain else { return }
        var bg: UIImage?
        var server: Appearance?
        if let t = info["theme"] as? [String: Any] {
            if ((t["bg_updated_at"] as? Double) ?? 0) > 0,
               let d = try? await background({ try core.c.serverThemeBackground() }) {
                bg = UIImage(data: d)
            }
            let a = Appearance(serverTheme: t, image: bg)
            // A server still on the default look doesn't override yours.
            if a.base != nil || a.accent != nil || a.image != nil { server = a }
        }
        var banner: UIImage?
        if ((info["banner_updated_at"] as? Double) ?? 0) > 0,
           let d = try? await background({ try core.c.serverBanner() }) {
            banner = UIImage(data: d)
        }
        guard connectedDomain == domain else { return }
        print("theme: server — \(server == nil ? "default look" : "base \(server?.base ?? "default"), background \(server?.image == nil ? "none" : "yes")"), banner \(banner == nil ? "none" : "yes")")
        serverAppearance = server
        serverBanner = banner
        refreshLook()
    }

    func refreshLook() {
        let a = (connectedDomain != nil && !useOwnTheme) ? (serverAppearance ?? ownAppearance) : ownAppearance
        guard a != appearance else { return }
        appearance = a
        palette = Palette(a)
    }

    /// One line for the account menu: where the look you're seeing comes from.
    var themeSource: String {
        if core.c.clientSettings().isEmpty {
            return "No desktop theme on this iPhone yet — import your account key or sign in again to bring it over"
        }
        let showingServer = connectedDomain != nil && !useOwnTheme && serverAppearance != nil
        let a = showingServer ? serverAppearance! : ownAppearance
        let bg = a.image == nil ? "no background" : "with background"
        return showingServer ? "Showing this server's theme (\(bg))" : "Showing your desktop theme (\(bg))"
    }

    func setUseOwnTheme(_ on: Bool) {
        useOwnTheme = on
        refreshLook()
    }

    // MARK: - Roles

    func loadRoles() async {
        let core = self.core
        guard let json = try? await background({ try goCall { core.c.roles($0) } }),
              let data = json.data(using: .utf8),
              let d = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return }
        let roles = ((d["roles"] as? [[String: Any]]) ?? [])
            .sorted { (($0["position"] as? Double) ?? 0) > (($1["position"] as? Double) ?? 0) }
        let members = (d["members"] as? [String: [String]]) ?? [:]
        var colors: [String: Color] = [:]
        for (user, ids) in members {
            if let r = roles.first(where: { ids.contains(($0["id"] as? String) ?? "") && !((($0["color"] as? String) ?? "").isEmpty) }),
               let c = r["color"] as? String, c.hasPrefix("#"), c.count == 7 {
                colors[user] = Color(hex: c)
            }
        }
        nameColors = colors
        var hoist: [String: HoistRole] = [:]
        for (user, ids) in members {
            if let r = roles.first(where: { ids.contains(($0["id"] as? String) ?? "") && (($0["hoist"] as? Bool) ?? false) }) {
                hoist[user] = HoistRole(id: (r["id"] as? String) ?? "", name: (r["name"] as? String) ?? "",
                                        position: (r["position"] as? Double) ?? 0)
            }
        }
        hoistRoles = hoist
        var tags: [String: [RoleTag]] = [:]
        for (user, ids) in members {
            tags[user] = roles.filter { ids.contains(($0["id"] as? String) ?? "") }.compactMap { r in
                guard let name = r["name"] as? String, !name.isEmpty, name != "@everyone" else { return nil }
                let c = (r["color"] as? String) ?? ""
                return RoleTag(name: name, color: c.hasPrefix("#") && c.count == 7 ? Color(hex: c) : nil)
            }
        }
        userRoles = tags
        var tops: [String: Double] = [:]
        for (user, ids) in members {
            let positions = roles.filter { ids.contains(($0["id"] as? String) ?? "") && !(($0["is_default"] as? Bool) ?? false) }
                .compactMap { $0["position"] as? Double }
            if let top = positions.max() { tops[user] = top }
        }
        topRolePositions = tops
        let version = (d["permissions_version"] as? Double).map(Int.init) ?? 0
        permsV2 = version >= 2
        var perms = (d["my_permissions"] as? Double).map(Int.init) ?? Perm.defaults
        perms |= version < 2 ? Perm.legacyFree : (version < 3 ? Perm.listen : 0)
        if perms & Perm.admin != 0 { perms = Perm.all }
        myPermissions = perms
    }

    func can(_ p: Int) -> Bool { myPermissions & p == p }

    /// Whether you're above them (the desktop's outranks): the owner is above
    /// everyone; otherwise your highest role has to be higher than theirs.
    /// The server checks the same.
    func outranks(_ user: String) -> Bool {
        guard !username.isEmpty, user != username, user != members.owner else { return false }
        if username == members.owner { return true }
        return (topRolePositions[username] ?? -1) > (topRolePositions[user] ?? -1)
    }

    // MARK: - Members

    /// What to call someone: this server's nickname, else their profile's,
    /// else their username (like the desktop).
    func displayName(_ user: String) -> String {
        if let n = members.nicknames?[user], !n.isEmpty { return n }
        if let n = members.globalNicknames?[user], !n.isEmpty { return n }
        return user
    }

    func isOnline(_ user: String) -> Bool { members.online.contains(user) }

    /// "online", "idle", "dnd" — or "offline".
    func status(_ user: String) -> String {
        guard isOnline(user) else { return "offline" }
        return members.statuses?[user] ?? "online"
    }

    // MARK: - Profile cards

    func userCard(_ user: String) async throws -> UserCard {
        let core = self.core
        let json = try await background { try goCall { core.c.userProfile(user, error: $0) } }
        guard let card = UserCard.decode(json) else { throw NSError(domain: "chriscord", code: 3, userInfo: [NSLocalizedDescriptionKey: "Couldn’t read their profile"]) }
        return card
    }

    func userBanner(_ user: String) async -> UIImage? {
        let core = self.core
        // No banner comes back from Go as a thrown "nil" error.
        guard let data = try? await background({ try core.c.userBanner(user) }) else { return nil }
        return UIImage(data: data)
    }

    func identity(_ user: String) async -> MemberIdentity? {
        let core = self.core
        guard let json = try? await background({ try goCall { core.c.memberIdentity(user, error: $0) } }) else { return nil }
        return MemberIdentity.decode(json)
    }

    /// "This is me" on an imported person's card: asks the owner for their messages.
    func requestClaim(_ user: String) async -> Bool {
        let core = self.core
        do {
            try await background { try core.c.requestClaim(user) }
            return true
        } catch {
            notice = "Couldn't ask: \(error.localizedDescription)"
            return false
        }
    }

    // MARK: - Pins and mentions

    /// A channel's pinned messages, most recently pinned first.
    func pinnedMessages(_ board: Board) async throws -> [Message] {
        let core = self.core, id = board.id
        let json = try await background { try goCall { core.c.pinnedMessages(id, error: $0) } }
        return [Message].decode(json) ?? []
    }

    /// The desktop's pingsMe: someone else @mentioned you, or replied to you.
    private func pingsMe(_ m: Message) -> Bool {
        guard !username.isEmpty, m.username != username else { return false }
        if let r = m.reply, r.username == username, !r.deleted { return true }
        guard m.content.contains("@") else { return false }
        let pattern = "(^|[^\\w@])@" + NSRegularExpression.escapedPattern(for: username) + "(?![\\w])"
        return m.content.range(of: pattern, options: [.regularExpression, .caseInsensitive]) != nil
    }

    /// Counts it on the channel; and unless they're muted here, a buzz and
    /// a notice saying where.
    private func noteMention(_ m: Message) {
        mentionCounts[m.boardID, default: 0] += 1
        guard !mentionsMuted else { return }
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        let channel = rooms.flatMap(\.boards).first { $0.id == m.boardID }?.name ?? "another channel"
        let replied = m.reply?.username == username && !(m.content.localizedCaseInsensitiveContains("@" + username))
        notice = "\(displayName(m.username)) \(replied ? "replied to you" : "mentioned you") in #\(channel)"
    }

    private func mentionMuteKey() -> String { "mentionsMuted:" + (connectedDomain ?? "").lowercased() }

    private func loadMentionMute() {
        mentionsMuted = UserDefaults.standard.bool(forKey: mentionMuteKey())
    }

    /// The desktop's bell: mention alerts off (or back on) for this server.
    func toggleMentionMute() {
        mentionsMuted.toggle()
        if mentionsMuted {
            UserDefaults.standard.set(true, forKey: mentionMuteKey())
        } else {
            UserDefaults.standard.removeObject(forKey: mentionMuteKey())
        }
        notice = mentionsMuted ? "Mention alerts muted on this server" : "Mention alerts back on for this server"
    }

    /// Everyone who's written here (imported people too), for search's from:.
    func searchAuthors() async -> [SearchAuthor] {
        struct Resp: Decodable { var authors: [SearchAuthor] }
        let core = self.core
        guard let json = try? await background({ try goCall { core.c.searchAuthors($0) } }),
              let r = Resp.decode(json) else { return [] }
        return r.authors
    }

    /// Who can see a private channel (nil: everyone on the server can).
    func channelMembers(_ board: Board) async -> [String]? {
        guard board.isPrivate else { return nil }
        let core = self.core, id = board.id
        guard let json = try? await background({ try goCall { core.c.boardMembers(id, error: $0) } }) else { return nil }
        return [String].decode(json)
    }

    // MARK: - Plugins

    func loadPlugins() async {
        let core = self.core
        guard let json = try? await background({ try goCall { core.c.plugins($0) } }),
              let list = PluginListResponse.decode(json) else { return }
        plugins = list.plugins
        var panels: [String: [String: ShownPanel]] = [:]
        for p in list.plugins {
            var m: [String: ShownPanel] = [:]
            for x in p.panels ?? [] {
                if let panel = x.panel { m[x.boardID ?? ""] = ShownPanel(panel: panel, at: Date()) }
            }
            panels[p.id] = m
        }
        pluginPanels = panels
    }

    /// The panel to show for a plugin: the one about your call, else one
    /// about a channel, else the one for everyone (the desktop's panelFor).
    func panelFor(_ id: String) -> (board: String, shown: ShownPanel)? {
        guard let m = pluginPanels[id], !m.isEmpty else { return nil }
        if let v = call.boardID, let x = m[v] { return (v, x) }
        if let e = m.first(where: { !$0.key.isEmpty }) { return (e.key, e.value) }
        if let x = m[""] { return ("", x) }
        return nil
    }

    /// A button or box in a plugin's panel.
    func pluginAction(_ plugin: ServerPlugin, action: String, value: String, board: String) async {
        guard !action.isEmpty else { return }
        lastPluginAsk = (plugin.id, true, Date())
        let core = self.core, pid = plugin.id
        do {
            try await background { try core.c.pluginAction(pid, action: action, value: value, boardID: board) }
        } catch {
            notice = error.localizedDescription
        }
    }

    /// Sends a plugin command typed in the message box, and posts it in the
    /// channel too (as the desktop does: everyone there sees what was
    /// asked; only the answer is just for you). nil if it went, else what's
    /// wrong.
    func sendPluginCommand(_ r: ParsedPluginCommand, typed: String) async -> String? {
        guard let plugin = r.plugin, r.nsDone else { return "Which plugin? Pick one above" }
        guard let cmd = r.cmd else {
            return r.cmdText.isEmpty ? "Which \(plugin.title) command? Pick one above"
                : "\(plugin.title) has no command called \(r.cmdText)"
        }
        if let bad = r.bad.first { return bad }
        if !r.missing.isEmpty { return "/\(r.ns) \(cmd.name) needs \(r.missing.joined(separator: " and "))" }
        guard let board = currentBoard else { return "Open a channel first" }
        let core = self.core
        let pid = plugin.id, name = cmd.name, args = r.argsJSON, boardID = board.id
        do {
            try await background { try core.c.pluginCommand(pid, command: name, argsJSON: args, boardID: boardID) }
        } catch {
            return error.localizedDescription
        }
        lastPluginAsk = (plugin.id, false, Date())
        showPluginReply(PluginReply(plugin: plugin.id, name: plugin.title, asked: r.summary, text: nil, pending: true, error: false))
        // Posted in the channel too. If that fails the command still went.
        let text = typedToTokens(typed)
        do {
            try await background { try core.c.sendMessage(boardID, text: text, replyTo: "", uploadIDsJSON: "[]") }
        } catch {
            notice = "Couldn’t post the command in the channel: \(error.localizedDescription)"
        }
        return nil
    }

    private func pluginEvent(_ ev: PluginEvent) {
        switch ev.type {
        case "plugins_updated":
            Task { await loadPlugins() }
        case "plugin_panel":
            guard let pid = ev.plugin else { return }
            var m = pluginPanels[pid] ?? [:]
            let key = ev.boardID ?? ""
            if let panel = ev.panel { m[key] = ShownPanel(panel: panel, at: Date()) } else { m[key] = nil }
            pluginPanels[pid] = m
            // A panel means it's running, whatever the list said.
            if ev.panel != nil, let i = plugins.firstIndex(where: { $0.id == pid }), !plugins[i].running {
                plugins[i].connected = true
            }
        case "plugin_reply", "plugin_notice":
            guard let pid = ev.plugin else { return }
            let text = ev.content ?? ev.text ?? ""
            guard !text.isEmpty else { return }
            let name = plugins.first { $0.id == pid }?.title ?? pid
            // Asked from its panel (still open): the answer shows there.
            let ask = lastPluginAsk.flatMap { $0.plugin == pid && Date().timeIntervalSince($0.at) < 120 ? $0 : nil }
            let inPanel = ask?.inPanel == true && openPluginPanel == pid
            // Answers about another channel wait for it.
            if !inPanel, let b = ev.boardID, !b.isEmpty, b != currentBoard?.id { return }
            var reply = PluginReply(plugin: pid, name: name, asked: nil, text: text, pending: false, error: ev.error ?? false)
            reply.inPanel = inPanel
            if let cur = pluginReply, cur.plugin == pid, cur.pending { reply.asked = cur.asked }
            showPluginReply(reply)
        default:
            break
        }
    }

    private func showPluginReply(_ r: PluginReply) {
        pluginReply = r
        pluginReplyHide?.cancel()
        // An answer goes by itself after a while (an error stays till closed).
        guard !r.error else { return }
        let wait: UInt64 = r.pending ? 30 : 20
        pluginReplyHide = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: wait * 1_000_000_000)
            guard !Task.isCancelled, self?.pluginReply == r else { return }
            self?.pluginReply = nil
        }
    }

    func closePluginReply() {
        pluginReplyHide?.cancel()
        pluginReply = nil
    }

    // MARK: - Custom emoji

    func loadEmojis() async {
        let core = self.core
        if let json = try? await background({ try goCall { core.c.emojis($0) } }),
           let list = [CustomEmoji].decode(json) {
            customEmojis = Dictionary(list.map { ($0.id.lowercased(), $0) }, uniquingKeysWith: { a, _ in a })
        }
        if let json = try? await background({ try goCall { core.c.stickers($0) } }),
           let list = [CustomSticker].decode(json) {
            stickers = Dictionary(list.map { ($0.id.lowercased(), $0) }, uniquingKeysWith: { a, _ in a })
        }
    }

    /// The ones offered for picking (hidden ones only show where used).
    var pickableEmojis: [CustomEmoji] {
        customEmojis.values.filter { !$0.hidden }.sorted { $0.name.lowercased() < $1.name.lowercased() }
    }

    /// ":name:" you typed → the emoji's token, like the desktop does on send.
    func typedToTokens(_ text: String) -> String {
        let byName = Dictionary(pickableEmojis.map { ($0.name.lowercased(), $0) }, uniquingKeysWith: { a, _ in a })
        guard !byName.isEmpty,
              let re = try? NSRegularExpression(pattern: "(?<![\\w<]):([A-Za-z0-9_]{2,32}):(?!\\w)") else { return text }
        let ns = text as NSString
        var out = text
        for m in re.matches(in: text, range: NSRange(location: 0, length: ns.length)).reversed() {
            let name = ns.substring(with: m.range(at: 1)).lowercased()
            if let e = byName[name], let r = Range(m.range, in: out) { out.replaceSubrange(r, with: e.token) }
        }
        return out
    }

    /// Tokens → ":name:" for editing, when typing that name gives the same emoji back.
    func tokensToTyped(_ text: String) -> String {
        let byName = Dictionary(pickableEmojis.map { ($0.name.lowercased(), $0) }, uniquingKeysWith: { a, _ in a })
        return ContentPart.parse(text).map {
            switch $0 {
            case .text(let t): return t
            case .emoji(let n, let id):
                if let e = byName[n.lowercased()], e.id.lowercased() == id { return ":\(e.name):" }
                return "<\(customEmojis[id]?.animated == true ? "a" : ""):\(n):\(id)>"
            case .sticker(let n, let id): return "<s:\(n):\(id)>"
            }
        }.joined()
    }

    func noteReactionUsed(_ emoji: String) {
        var r = recentReactions.filter { $0 != emoji }
        r.insert(emoji, at: 0)
        recentReactions = Array(r.prefix(6))
        UserDefaults.standard.set(recentReactions, forKey: "recentReactions")
    }

    // MARK: - Message actions (the long-press menu)

    func edit(_ m: Message, to text: String) async -> Bool {
        let text = typedToTokens(text)
        let core = self.core, id = m.id
        do {
            try await background { try core.c.editMessage(id, text: text) }
            return true
        } catch { notice = error.localizedDescription; return false }
    }

    func delete(_ m: Message) async {
        let core = self.core, id = m.id
        do { try await background { try core.c.deleteMessage(id) } } catch { notice = error.localizedDescription }
    }

    func togglePin(_ m: Message) async {
        let core = self.core, id = m.id, on = !m.pinned
        do { try await background { try core.c.setPinned(id, pinned: on) } } catch { notice = error.localizedDescription }
    }

    func toggleReaction(_ m: Message, _ emoji: String) async {
        let mine = m.reactions?.first { $0.emoji == emoji }?.users?.contains(username) ?? false
        if !mine { noteReactionUsed(emoji) }
        let core = self.core, id = m.id
        do { try await background { try core.c.react(id, emoji: emoji, on: !mine) } } catch { notice = error.localizedDescription }
    }

    func copyImage(_ att: Attachment) async {
        guard let url = try? await fileURL(for: att), let img = UIImage(contentsOfFile: url.path) else {
            notice = "Couldn't copy that picture"
            return
        }
        UIPasteboard.general.image = img
        notice = "Picture copied"
    }

    func saveToPhotos(_ att: Attachment) async {
        do {
            let url = try await fileURL(for: att)
            try await MediaSaver.saveToPhotos(url, isVideo: att.isVideo)
            notice = att.isVideo ? "Video saved to Photos" : "Picture saved to Photos"
        } catch {
            notice = "Couldn't save: \(error.localizedDescription)"
        }
    }

    func messageLink(_ m: Message) -> String {
        var base = (connectedDomain ?? "").trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if !base.contains("://") { base = "https://" + base }
        return "\(base)/channels/\(m.boardID)/\(m.id)"
    }

    /// A local URL that streams (decrypting as it goes) a video or picture.
    func streamURL(for att: Attachment) throws -> URL {
        guard let id = att.id, !id.isEmpty else { throw CocoaError(.fileNoSuchFile) }
        let s = try goCall { core.c.streamURL(id, error: $0) }
        guard let url = URL(string: s) else { throw CocoaError(.fileNoSuchFile) }
        return url
    }

    // MARK: - Servers

    func reloadServers() {
        servers = [SavedServer].decode(core.c.servers()) ?? []
    }

    /// Joins or rejoins a saved server (or a new address).
    func connect(to domain: String, serverKey: String = "") async throws {
        connecting = true
        defer { connecting = false }
        wantConnected = false
        reconnectTask?.cancel()
        connectedDomain = nil
        resetServerState()
        let core = self.core
        try await background { try core.c.connect(domain, serverKey: serverKey) }
        wantConnected = true
        connectedDomain = core.c.domain()
        username = core.c.username()
        rememberServer()
        loadMentionMute()
        reloadServers()
        refreshLook()
        Task { await loadServerLook() }
        Task { await loadRoles() }
        Task { await loadEmojis() }
        Task { await loadPlugins() }
        try await loadRooms()
    }

    func join(invite link: String) async throws {
        connecting = true
        defer { connecting = false }
        wantConnected = false
        reconnectTask?.cancel()
        connectedDomain = nil
        resetServerState()
        let core = self.core
        try await background { try core.c.joinInvite(link) }
        wantConnected = true
        connectedDomain = core.c.domain()
        username = core.c.username()
        rememberServer()
        loadMentionMute()
        reloadServers()
        refreshLook()
        Task { await loadServerLook() }
        Task { await loadRoles() }
        Task { await loadEmojis() }
        Task { await loadPlugins() }
        try await loadRooms()
    }

    func serverInfo(_ address: String) async -> ServerInfo? {
        let core = self.core
        guard let resolved = try? await background({ try goCall { core.c.resolveServerAddress(address, error: $0) } }),
              let json = try? await background({ try goCall { core.c.serverInfo(resolved, error: $0) } }) else { return nil }
        return ServerInfo.decode(json)
    }

    func removeServer(_ s: SavedServer) {
        if same(connectedDomain, s.domain) { leaveServer() }
        if isAutoJoin(s) { setAutoJoin(s, false, quietly: true) }
        UserDefaults.standard.removeObject(forKey: placeKey("lastChannel:" + s.domain.lowercased()))
        core.c.removeServer(s.domain)
        reloadServers()
    }

    /// Disconnects (the desktop's ✕): you show as offline there, and the app
    /// won't rejoin it by itself next time (unless it's set to auto-join).
    func leaveServer() {
        wantConnected = false
        core.c.disconnect()
        resetServerState()
        connectedDomain = nil
        UserDefaults.standard.removeObject(forKey: placeKey("lastServer"))
        refreshLook()
    }

    // MARK: - Where you were (Discord's flow)

    /// Per-account keys for what's remembered on this iPhone.
    private func placeKey(_ what: String) -> String { what + ":" + core.c.fingerprint() }

    private func same(_ a: String?, _ b: String?) -> Bool {
        guard let a, let b else { return false }
        return a.lowercased() == b.lowercased()
    }

    private func rememberServer() {
        guard let d = connectedDomain else { return }
        UserDefaults.standard.set(d, forKey: placeKey("lastServer"))
    }

    func isAutoJoin(_ s: SavedServer) -> Bool { same(autoJoinDomain, s.domain) }

    func setAutoJoin(_ s: SavedServer, _ on: Bool, quietly: Bool = false) {
        autoJoinDomain = on ? s.domain : nil
        if on {
            UserDefaults.standard.set(s.domain, forKey: placeKey("autoJoin"))
        } else {
            UserDefaults.standard.removeObject(forKey: placeKey("autoJoin"))
        }
        if !quietly { notice = on ? "\(s.name) will open when the app starts" : "Auto-join turned off" }
    }

    /// Shows a channel in the chat, and remembers it as this server's last.
    func select(_ board: Board) {
        activeBoard = board
        mentionCounts[board.id] = nil
        if let d = connectedDomain {
            UserDefaults.standard.set(board.id, forKey: placeKey("lastChannel:" + d.lowercased()))
        }
    }

    /// The text channel you were last in on the connected server, else its first.
    func lastBoard() -> Board? {
        guard let d = connectedDomain else { return nil }
        let boards = rooms.filter { !$0.isVoice }.flatMap(\.boards)
        let id = UserDefaults.standard.string(forKey: placeKey("lastChannel:" + d.lowercased()))
        return boards.first { $0.id == id } ?? boards.first
    }

    /// Joins a server from the rail and puts its last channel behind the drawer.
    func switchServer(to s: SavedServer) async -> Bool {
        joiningDomain = s.domain
        defer { joiningDomain = nil }
        do {
            try await connect(to: s.domain)
            if let b = lastBoard() { select(b) }
            return true
        } catch {
            notice = "\(s.name): \(error.localizedDescription)"
            return false
        }
    }

    /// Once per sign-in: the auto-join server if there is one, else the one
    /// you were in last time (unless you left it), at its last channel.
    /// True when a channel's showing.
    func resumeOnLaunch() async -> Bool {
        guard !resumeTried else { return false }
        resumeTried = true
        let last = UserDefaults.standard.string(forKey: placeKey("lastServer"))
        guard let target = servers.first(where: { isAutoJoin($0) }) ?? servers.first(where: { same($0.domain, last) })
        else { return false }
        guard await switchServer(to: target) else { return false }
        return activeBoard != nil
    }

    func loadRooms() async throws {
        let core = self.core
        let json = try await background { try goCall { core.c.rooms($0) } }
        rooms = [Room].decode(json) ?? []
    }

    private func resetServerState() {
        reconnectTask?.cancel()
        reconnectTask = nil
        reconnecting = false
        call.serverGone()
        AvatarCache.shared.clear()
        serverAppearance = nil
        serverBanner = nil
        nameColors = [:]
        userRoles = [:]
        topRolePositions = [:]
        permsV2 = false
        profileRequest = nil
        myPermissions = Perm.defaults
        customEmojis = [:]
        stickers = [:]
        plugins = []
        pluginReply = nil
        pluginPanels = [:]
        actionTarget = nil
        members = MembersInfo()
        hoistRoles = [:]
        rooms = []
        currentBoard = nil
        activeBoard = nil
        mentionCounts = [:]
        messages = []
        historyLoaded = false
        reachedTop = false
        olderFailed = false
        showingCached = false
        typingUsers = []
    }

    // MARK: - Channels

    func open(_ board: Board) {
        if currentBoard?.id != board.id {
            for p in pending { core.c.cancelUpload(p.id) }
            pending = []
        }
        currentBoard = board
        messages = []
        historyLoaded = false
        viewingLive = true
        reachedTop = false
        olderFailed = false
        showingCached = false
        typingUsers = []
        let core = self.core, id = board.id
        Task {
            do { try await background { try core.c.subscribe(id) } } catch { notice = error.localizedDescription }
        }
    }

    func close(_ board: Board) {
        if currentBoard?.id == board.id { currentBoard = nil }
    }

    /// The page before the oldest message showing: from the phone when it's
    /// kept there (instant, no data), else from the server. Either way the
    /// Go core fetches the next pages ahead in the background, so the next
    /// call is usually instant too (core/historycache.go).
    func loadOlder() async {
        guard let board = currentBoard, let first = messages.first, !loadingOlder, !reachedTop else { return }
        loadingOlder = true
        olderFailed = false
        defer { loadingOlder = false }
        let core = self.core
        let boardID = board.id, firstID = first.id
        do {
            let json = try await background { try goCall { core.c.olderPage(boardID, beforeID: firstID, error: $0) } }
            guard currentBoard?.id == boardID, let page = OlderPage.decode(json) else { return }
            let known = Set(messages.map(\.id))
            let add = page.messages.filter { !known.contains($0.id) }
            if !add.isEmpty {
                beforeOlderPrepend?() // the chat notes your place (ChatView)
                messages.insert(contentsOf: add, at: 0)
                olderPrepended += 1 // a flick stops here (ChatView)
                print("older: +\(add.count) from \(page.cached ? "the phone" : "the server"), \(messages.count) loaded\(page.atStart ? ", at the start" : "")")
            }
            if page.atStart { reachedTop = true }
        } catch {
            guard currentBoard?.id == boardID else { return }
            print("older messages: \(error.localizedDescription)")
            olderFailed = true
        }
    }

    /// Sends a message with whatever's finished uploading; false (with a
    /// notice) if it couldn't be sent.
    func send(_ text: String, replyTo: String? = nil) async -> Bool {
        guard let board = currentBoard else { return false }
        let core = self.core
        let boardID = board.id, reply = replyTo ?? ""
        let text = typedToTokens(text)
        let ids = pending.filter { $0.state == .done }.map(\.id)
        let json = (try? String(data: JSONEncoder().encode(ids), encoding: .utf8)) ?? "[]"
        do {
            try await background { try core.c.sendMessage(boardID, text: text, replyTo: reply, uploadIDsJSON: json) }
            pending.removeAll { ids.contains($0.id) }
            return true
        } catch {
            notice = error.localizedDescription
            return false
        }
    }

    /// Sends a sticker: a message that's just its token, like the desktop.
    func sendSticker(_ st: CustomSticker, replyTo: String? = nil) async {
        guard let board = currentBoard else { return }
        let core = self.core, boardID = board.id, reply = replyTo ?? ""
        let token = "<s:\(st.name):\(st.id)>"
        do {
            try await background { try core.c.sendMessage(boardID, text: token, replyTo: reply, uploadIDsJSON: "[]") }
        } catch {
            notice = error.localizedDescription
        }
    }

    // MARK: - Jumping to a message

    /// Opens a search result: the stretch of the channel around it, scrolled
    /// to and flashed. In another channel, that channel opens first.
    func jump(to messageID: String, board: Board) {
        if currentBoard?.id == board.id {
            Task { await jump(to: messageID, boardID: board.id) }
        } else {
            pendingJump = messageID
            navigateRequest = board
        }
    }

    func jump(to messageID: String, boardID: String) async {
        let core = self.core
        do {
            let json = try await background { try goCall { core.c.messagesAround(boardID, messageID: messageID, error: $0) } }
            guard currentBoard?.id == boardID, let around = [Message].decode(json), !around.isEmpty else {
                notice = "Couldn't load that part of the conversation"
                return
            }
            let after = around.count - 1 - (around.firstIndex { $0.id == messageID } ?? around.count - 1)
            let fresh = messages.isEmpty // a channel just opened for this jump
            messages = around
            historyLoaded = true
            reachedTop = false // scrolling up finds out
            viewingLive = after < 25 // fewer than a full half after it: that's the end
            // In a channel that's only just opened, let its list lay the
            // messages out first, or there's nothing yet to scroll to.
            if fresh { try? await Task.sleep(nanoseconds: 150_000_000) }
            guard currentBoard?.id == boardID else { return }
            highlightID = messageID
            Task {
                try? await Task.sleep(nanoseconds: 1_300_000_000)
                if highlightID == messageID { withAnimation(.easeOut(duration: 0.3)) { highlightID = nil } }
            }
        } catch {
            notice = error.localizedDescription
        }
    }

    /// Scrolled down while looking at older messages: the next stretch.
    func loadNewer() async {
        guard !viewingLive, !loadingNewer, let board = currentBoard, let last = messages.last else { return }
        loadingNewer = true
        defer { loadingNewer = false }
        let core = self.core, boardID = board.id, lastID = last.id
        guard let json = try? await background({ try goCall { core.c.messagesAround(boardID, messageID: lastID, error: $0) } }),
              let around = [Message].decode(json), currentBoard?.id == boardID else { return }
        let known = Set(messages.map(\.id))
        let newer = around.filter { !known.contains($0.id) }
        messages.append(contentsOf: newer)
        if newer.count < 25 { viewingLive = true } // reached the end
    }

    /// Back to the latest messages.
    func jumpToPresent() {
        guard let board = currentBoard else { return }
        viewingLive = true
        scrollAfterHistory = true
        historyLoaded = false
        highlightID = nil
        let core = self.core, id = board.id
        Task { try? await background { try core.c.subscribe(id) } } // the server sends the latest again
    }

    // MARK: - Attaching

    var uploading: Bool { pending.contains { $0.state == .preparing || $0.state == .uploading } }

    func attach(assets: [PHAsset]) {
        for a in assets {
            let name = MediaExporter.originalName(a)
            attach(name: name, isVideo: a.mediaType == .video, thumbnail: nil, asset: a) {
                try await MediaExporter.export(a)
            }
        }
    }

    func attach(items: [PhotosPickerItem]) {
        for item in items {
            let isVideo = item.supportedContentTypes.contains { $0.conforms(to: .movie) }
            attach(name: isVideo ? "video.mp4" : "photo.jpg", isVideo: isVideo, thumbnail: nil, asset: nil) {
                try await MediaExporter.export(item)
            }
        }
    }

    func attach(files: [URL]) {
        for url in files {
            attach(name: url.lastPathComponent, isVideo: false, thumbnail: nil, asset: nil) {
                try MediaExporter.export(fileAt: url)
            }
        }
    }

    /// Pictures pasted into the message box, named the way the desktop
    /// names its pasted ones (pasted-image-20261201-011610.png).
    func attach(pasted: [PastedImage]) {
        guard can(Perm.attach) else { notice = "You can’t attach files in this channel"; return }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyyMMdd-HHmmss"
        let stamp = f.string(from: Date())
        for (i, img) in pasted.enumerated() {
            let name = "pasted-image-\(stamp)\(pasted.count > 1 ? "-\(i + 1)" : "").\(img.ext)"
            let thumb = UIImage(data: img.data)?.preparingThumbnail(of: CGSize(width: 160, height: 160))
            let data = img.data
            attach(name: name, isVideo: false, thumbnail: thumb, asset: nil) {
                try MediaExporter.export(data: data, name: name)
            }
        }
    }

    /// Prepares (converts) a file, then encrypts and uploads it, updating
    /// its chip as it goes.
    private func attach(name: String, isVideo: Bool, thumbnail: UIImage?, asset: PHAsset?,
                        prepare: @escaping () async throws -> (URL, String)) {
        let id = UUID().uuidString
        pending.append(PendingAttachment(id: id, name: name, isVideo: isVideo, thumbnail: thumbnail))
        Task {
            if let asset, let thumb = await PendingAttachment.thumbnail(asset) { update(id) { $0.thumbnail = thumb } }
            do {
                let (url, finalName) = try await prepare()
                guard pending.contains(where: { $0.id == id }) else { try? FileManager.default.removeItem(at: url); return }
                if !isVideo, asset == nil, let img = UIImage(contentsOfFile: url.path) {
                    update(id) { $0.thumbnail = img.preparingThumbnail(of: CGSize(width: 160, height: 160)) }
                }
                update(id) { $0.name = finalName; $0.state = .uploading }
                let (w, h) = await MediaExporter.shape(of: url, name: finalName)
                let core = self.core, path = url.path
                _ = try await background { try goCall { core.c.uploadMedia(id, path: path, name: finalName, width: w, height: h, error: $0) } }
                try? FileManager.default.removeItem(at: url.deletingLastPathComponent())
                update(id) { $0.state = .done; $0.progress = 1 }
            } catch {
                update(id) { $0.state = .failed(error.localizedDescription) }
            }
        }
    }

    func removePending(_ p: PendingAttachment) {
        core.c.cancelUpload(p.id)
        pending.removeAll { $0.id == p.id }
    }

    private func update(_ id: String, _ change: (inout PendingAttachment) -> Void) {
        if let i = pending.firstIndex(where: { $0.id == id }) { change(&pending[i]) }
    }

    func setTyping(_ typing: Bool) {
        let core = self.core
        Task.detached { core.c.sendTyping(typing) } // a socket write: never on the main thread
    }

    // MARK: - Attachments

    /// Downloads and decrypts an attachment into the cache (once), returning
    /// where it is. The file name stays the original one, so Quick Look and
    /// the share sheet show it properly.
    func fileURL(for att: Attachment) async throws -> URL {
        guard let id = att.id, !id.isEmpty else { throw CocoaError(.fileNoSuchFile) }
        let dest = cachedFileURL(for: att, id: id)
        if FileManager.default.fileExists(atPath: dest.path) {
            // Used just now: tidying keeps it longest.
            try? FileManager.default.setAttributes([.modificationDate: Date()], ofItemAtPath: dest.deletingLastPathComponent().path)
            return dest
        }
        if let t = fileTasks[id] { return try await t.value }
        let core = self.core, path = dest.path
        let t = Task<URL, Error> {
            try await background { try core.c.saveFile(id, destPath: path) }
            return dest
        }
        fileTasks[id] = t
        defer { fileTasks[id] = nil }
        let url = try await t.value
        let folder = url.deletingLastPathComponent()
        Task.detached(priority: .background) { Self.trimOpenFiles(keeping: folder) }
        return url
    }

    nonisolated static func safeName(_ s: String) -> String {
        let bad = CharacterSet(charactersIn: "/\\:?*\"<>|").union(.controlCharacters)
        let cleaned = s.components(separatedBy: bad).joined(separator: "_")
        return cleaned.trimmingCharacters(in: CharacterSet(charactersIn: ".")).isEmpty ? "file" : cleaned
    }

    // MARK: - Staying connected

    /// iOS freezes the app in the background, leaving a dead socket behind;
    /// close it cleanly now and reconnect when the app comes back.
    /// In a call the app keeps running in the background (its sound keeps
    /// it awake, like any calling app), so the connection stays up.
    func enteredBackground() {
        core.c.flushCaches() // kept history waiting to be written
        if wantConnected && !call.inCall { core.c.disconnect() }
    }

    /// Called when the app comes back to the foreground: iOS kills sockets
    /// in the background, so reconnect and reload the open channel.
    func becameActive() {
        guard wantConnected, let domain = connectedDomain, !core.c.isConnected() else { return }
        reconnect(domain: domain)
    }

    /// The phone's network changed (NetworkMonitor). The Go core drops what
    /// was made on the old one and checks the server connection; if it's
    /// already gone, reconnect now rather than at the end of the back-off.
    private func networkChanged(_ iface: NetworkMonitor.Interface, cameBack: Bool) {
        let core = self.core, name = iface.rawValue
        Task.detached { core.c.networkChanged(name) }
        applyDataPolicy() // Wi-Fi, mobile data and Low Data Mode load differently
        guard iface != .none else { return }
        VideoThumbs.shared.networkCameBack()
        if wantConnected, let domain = connectedDomain, !core.c.isConnected(),
           UIApplication.shared.applicationState == .active || call.inCall {
            reconnect(domain: domain)
        }
    }

    /// Gets back onto the server, trying until it works: at once, then
    /// backing off to 15 s between tries — but straight away whenever the
    /// network changes, and not at all while there isn't one. Resume reuses
    /// the session when it can (one round trip), so on a weak signal it's
    /// back in about a second.
    private func reconnect(domain: String) {
        if reconnectTask != nil {
            reconnectKick = true // already at it: try again now
            return
        }
        reconnectRun += 1
        let run = reconnectRun
        reconnecting = true
        reconnectKick = false
        reconnectTask = Task { [weak self] in
            var delay = 0.5
            while !Task.isCancelled {
                guard let self, self.wantConnected else { break }
                if !self.network.online {
                    // No network: nothing to try with. Wait for it.
                    await self.network.waitUntilOnline()
                    continue
                }
                self.reconnectKick = false
                let core = self.core
                do {
                    try await background { try core.c.resume(domain) }
                    guard !Task.isCancelled, self.wantConnected else { break }
                    self.reconnecting = false
                    // Off the main thread: it sends on the new connection
                    // (and reads the channel's kept history), which on a
                    // network that's just changed can take seconds.
                    if let b = self.currentBoard {
                        let id = b.id
                        Task.detached { try? core.c.subscribe(id) }
                    }
                    self.call.serverReconnected() // back into the call, if you were in one
                    Task { await self.loadPlugins() }
                    try? await self.loadRooms()
                    break
                } catch {
                    print("reconnect: \(error.localizedDescription) — again in \(delay) s")
                    // Sleep in small steps, so a network change cuts it short.
                    var waited = 0.0
                    while waited < delay && !self.reconnectKick && !Task.isCancelled {
                        try? await Task.sleep(nanoseconds: 250_000_000)
                        waited += 0.25
                    }
                    delay = min(delay * 2, 15)
                }
            }
            guard let self, self.reconnectRun == run else { return }
            self.reconnectTask = nil
            if !self.core.c.isConnected() { self.reconnecting = false }
        }
    }

    // MARK: - Events from Go

    func handle(kind: String, payload: String) {
        if call.handle(kind: kind, payload: payload) { return }
        switch kind {
        case "history":
            guard let h = HistoryEvent.decode(payload), h.boardID == currentBoard?.id else { return }
            if h.cached == true {
                // Kept on the phone: show it now, while the server's is on
                // its way — unless something's showing already.
                guard !historyLoaded, pendingJump == nil, viewingLive else { return }
                messages = h.messages
                historyLoaded = true
                showingCached = true
                reachedTop = h.atStart ?? false
                if scrollAfterHistory { scrollToLatest += 1 }
                return
            }
            if let target = pendingJump {
                pendingJump = nil
                Task { await self.jump(to: target, boardID: h.boardID) }
                return
            }
            guard viewingLive else { return } // looking at older messages: keep them
            // (Or it overlaps what's showing, which is one unbroken stretch:
            // the same thing, seen from here.)
            if showingCached, let first = h.messages.first,
               h.joined == true || messages.contains(where: { $0.id == first.id }) {
                // It carries on from the kept history showing: the older
                // messages above it stay, and so does where you've scrolled.
                messages = messages.filter { $0.id < first.id } + h.messages
            } else {
                messages = h.messages
                reachedTop = h.atStart ?? (h.messages.count < 50)
            }
            showingCached = false
            historyLoaded = true
            if scrollAfterHistory { scrollAfterHistory = false; scrollToLatest += 1 }
        case "history_refresh":
            // A kept page checked with the server again: show what's
            // really there (edits, deletions, reactions made meanwhile).
            guard let r = HistoryRefresh.decode(payload), r.boardID == currentBoard?.id else { return }
            let lo = r.atStart ? "" : (r.messages.first?.id ?? r.before)
            let fresh = Dictionary(r.messages.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
            var changed = false
            var out: [Message] = []
            out.reserveCapacity(messages.count)
            for m in messages {
                guard m.id >= lo && m.id < r.before else { out.append(m); continue }
                if let f = fresh[m.id] {
                    if f != m { changed = true }
                    out.append(f)
                } else {
                    changed = true // deleted meanwhile
                }
            }
            if changed { withAnimation(.easeOut(duration: 0.2)) { messages = out } }
        case "message":
            guard let m = Message.decode(payload) else { return }
            // You, mentioned (or replied to) somewhere you aren't looking.
            if m.boardID != activeBoard?.id, pingsMe(m) { noteMention(m) }
            guard m.boardID == currentBoard?.id else { return }
            // Looking at older messages: a new one isn't next to them, so
            // it waits for "Jump to present" (unless it's one of ours being edited in place).
            if !viewingLive && !messages.contains(where: { $0.id == m.id }) { return }
            if let i = messages.firstIndex(where: { $0.id == m.id }) {
                messages[i] = m
            } else {
                withAnimation(.spring(response: 0.35, dampingFraction: 0.85)) { messages.append(m) }
                if m.username == username { scrollToLatest += 1 } // your own message: show it
            }
            typingUsers.remove(m.username)
        case "edit":
            guard let e = EditEvent.decode(payload), let i = messages.firstIndex(where: { $0.id == e.id }) else { return }
            messages[i].content = e.content
            messages[i].e2ee = e.e2ee
            messages[i].edited = true
        case "delete":
            guard let d = DeleteEvent.decode(payload) else { return }
            withAnimation(.easeOut(duration: 0.2)) { messages.removeAll { $0.id == d.id } }
            if actionTarget?.id == d.id { actionTarget = nil }
        case "users":
            if let m = MembersInfo.decode(payload) { members = m }
        case "typing":
            guard let t = TypingEvent.decode(payload), t.username != username else { return }
            typingTimers[t.username]?.cancel()
            if t.typing {
                typingUsers.insert(t.username)
                typingTimers[t.username] = Task { [weak self] in
                    try? await Task.sleep(nanoseconds: 8_000_000_000)
                    if !Task.isCancelled { self?.typingUsers.remove(t.username) }
                }
            } else {
                typingUsers.remove(t.username)
            }
        case "rooms":
            Task { try? await loadRooms() }
        case "pfp_updated":
            if let d = [String: String].decode(payload), let user = d["username"] {
                AvatarCache.shared.invalidate(user)
                avatarVersions[user, default: 0] += 1
                call.profileChanged(user) // their call tile's colour
            }
        case "reaction":
            guard let d = payload.data(using: .utf8),
                  let r = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any],
                  let id = r["id"] as? String, let emoji = r["emoji"] as? String, let user = r["username"] as? String,
                  let i = messages.firstIndex(where: { $0.id == id }) else { return }
            let on = (r["on"] as? Bool) ?? false
            var list = messages[i].reactions ?? []
            if let j = list.firstIndex(where: { $0.emoji == emoji }) {
                var users = list[j].users ?? []
                if on, !users.contains(user) { users.append(user); list[j].count += 1 }
                if !on, let k = users.firstIndex(of: user) { users.remove(at: k); list[j].count -= 1 }
                list[j].users = users
                if list[j].count <= 0 { list.remove(at: j) }
            } else if on {
                list.append(Reaction(emoji: emoji, count: 1, users: [user]))
            }
            withAnimation(.spring(response: 0.32, dampingFraction: 0.7)) { messages[i].reactions = list }
        case "upload_progress":
            guard let d = payload.data(using: .utf8),
                  let r = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any],
                  let id = r["upload_id"] as? String,
                  let sent = r["sent"] as? Double, let total = r["total"] as? Double, total > 0 else { return }
            update(id) { if $0.state == .uploading { $0.progress = min(1, sent / total) } }
        case "pin":
            pinsVersion += 1
            guard let d = payload.data(using: .utf8),
                  let r = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any],
                  let id = r["id"] as? String, let i = messages.firstIndex(where: { $0.id == id }) else { return }
            withAnimation(.spring(response: 0.3, dampingFraction: 0.8)) {
                messages[i].pinned = (r["pinned"] as? Bool) ?? false
            }
        case "roles":
            Task { await loadRoles() }
        case "server_updated":
            Task { await loadServerLook() }
        case "plugin":
            guard let ev = PluginEvent.decode(payload) else { return }
            pluginEvent(ev)
        case "emojis", "stickers":
            Task { await loadEmojis() }
        case "cloud_approval":
            let a = CloudApproval.decode(payload)
            cloudApproval = (a?.email == nil) ? nil : a
        case "denied":
            if let d = [String: String].decode(payload) { notice = d["message"] }
        case "kicked":
            wantConnected = false
            notice = "You were removed from this server."
            resetServerState()
            connectedDomain = nil
            UserDefaults.standard.removeObject(forKey: placeKey("lastServer"))
        case "disconnected":
            if call.inCall { call.connection = "reconnecting" }
            if wantConnected { reconnecting = true }
            // In a call, also from the background (the call keeps the app awake).
            if wantConnected, let domain = connectedDomain,
               UIApplication.shared.applicationState == .active || call.inCall {
                reconnect(domain: domain)
            }
        default:
            break
        }
    }
}

/// One message as the chat shows it, and whether it starts a group
/// (Discord-style: a new header when the author changes or after a pause).
struct ChatRow: Identifiable {
    let message: Message
    let header: Bool
    var id: String { message.id }

    static func rows(_ messages: [Message]) -> [ChatRow] {
        var out: [ChatRow] = []
        out.reserveCapacity(messages.count)
        var prev: Message?
        for m in messages {
            var header = true
            if let prev, m.kind != "join", prev.kind != "join", m.reply == nil {
                header = m.username != prev.username || m.date.timeIntervalSince(prev.date) > 7 * 60
            }
            out.append(ChatRow(message: m, header: header))
            prev = m
        }
        return out
    }
}

/// Permission bits (the desktop's PERM).
enum Perm {
    static let send = 1, attach = 2, react = 4, manage = 8, connect = 16, kick = 32, ban = 64, pin = 128, admin = 256
    static let view = 1 << 11, history = 1 << 12, invite = 1 << 13, nick = 1 << 14, embed = 1 << 16
    static let speak = 1 << 17, video = 1 << 18, listen = 1 << 23
    static let muteMembers = 1 << 19, deafenMembers = 1 << 20, moveMembers = 1 << 21
    static let all = (1 << 26) - 1
    static let defaults = send | attach | react | connect | pin | view | history | invite | nick | embed | speak | video | listen
    static let legacyFree = view | history | invite | nick | embed | speak | video | listen
}

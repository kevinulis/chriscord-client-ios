import Foundation
import UIKit
import SwiftUI
import Photos

// The JSON shapes the Go core hands over (see core/client.go and core/e2ee.go).

struct SavedServer: Codable, Identifiable, Hashable {
    var domain: String
    var serverKey: String
    var displayName: String
    var lastUsername: String
    var customName: String?

    var id: String { domain }
    var name: String {
        if let c = customName, !c.isEmpty { return c }
        return displayName.isEmpty ? domain : displayName
    }

    enum CodingKeys: String, CodingKey {
        case domain
        case serverKey = "server_key"
        case displayName = "display_name"
        case lastUsername = "last_username"
        case customName = "custom_name"
    }
}

struct Board: Codable, Identifiable, Hashable {
    var id: String
    var roomID: String
    var name: String
    var isPrivate: Bool

    enum CodingKeys: String, CodingKey {
        case id, name
        case roomID = "room_id"
        case isPrivate = "is_private"
    }
}

struct Room: Codable, Identifiable, Hashable {
    var id: String
    var name: String
    var isPrivate: Bool
    var roomType: String
    var boards: [Board]

    var isVoice: Bool { roomType == "voice" }

    enum CodingKeys: String, CodingKey {
        case id, name, boards
        case isPrivate = "is_private"
        case roomType = "room_type"
    }
}

struct Attachment: Codable, Hashable {
    /// For opening it (ChatStore.fileURL); nil/"" if it can't be opened.
    var id: String?
    var name: String
    var mime: String
    var size: Int64?
    var encrypted: Bool?
    var missing: Bool?
    /// Its width and height as shown, if the app that sent it said (apps
    /// from before don't): the chat keeps its space before it's loaded.
    var width: Int?
    var height: Int?

    /// Height over width, from what the sender said.
    var sentShape: CGFloat? {
        guard let width, let height, width > 0, height > 0 else { return nil }
        return CGFloat(height) / CGFloat(width)
    }

    var isImage: Bool { mime.hasPrefix("image/") }
    var isVideo: Bool { mime.hasPrefix("video/") }
    /// Shown in the media viewer (rather than opened as a file).
    var isMedia: Bool { (isImage || isVideo) && canOpen }
    var canOpen: Bool { !(id ?? "").isEmpty && missing != true }
}

struct Reaction: Codable, Hashable {
    var emoji: String
    var count: Int
    var users: [String]?
}

struct ReplyPreview: Codable, Hashable {
    var id: String
    var username: String
    var content: String
    var deleted: Bool
}

struct Message: Codable, Identifiable, Hashable {
    var id: String
    var boardID: String
    var username: String
    var displayName: String
    var content: String
    /// "" plain, "ok" decrypted, "locked" waiting for a key, "error", "forged".
    var e2ee: String
    var createdAt: String
    var edited: Bool
    var pinned: Bool
    var kind: String?
    var attachments: [Attachment]
    var reactions: [Reaction]?
    var reply: ReplyPreview?
    var linkTitle: String?

    enum CodingKeys: String, CodingKey {
        case id, username, content, e2ee, edited, pinned, kind, attachments, reactions, reply
        case boardID = "board_id"
        case displayName = "display_name"
        case createdAt = "created_at"
        case linkTitle = "link_title"
    }

    var date: Date { Message.parseDate(createdAt) ?? .distantPast }
    var isLocked: Bool { e2ee == "locked" }
    var isProblem: Bool { e2ee == "error" || e2ee == "forged" }

    private static let fractional: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    private static let plain = ISO8601DateFormatter()

    /// Parsed once per timestamp: parsing ISO 8601 is slow, and every
    /// message's date is needed for grouping and showing it, over and over.
    static func parseDate(_ s: String) -> Date? {
        if let d = dateCache.get(s) { return d }
        let d = fractional.date(from: s) ?? plain.date(from: s)
        if let d { dateCache.set(s, d) }
        return d
    }

    private static let dateCache = DateCache()
}

struct HistoryEvent: Codable {
    var boardID: String
    var messages: [Message]
    /// From the phone's kept history, shown while the server's is on its
    /// way (core/historycache.go).
    var cached: Bool?
    /// The server's page carries on from the kept history already showing,
    /// so the older messages above it can stay.
    var joined: Bool?
    /// Nothing before these: the channel's start.
    var atStart: Bool?
    enum CodingKeys: String, CodingKey {
        case boardID = "board_id"
        case messages, cached, joined
        case atStart = "at_start"
    }
}

/// A page of older messages (OlderPage).
struct OlderPage: Codable {
    var messages: [Message]
    var atStart: Bool
    var cached: Bool
    enum CodingKeys: String, CodingKey {
        case messages, cached
        case atStart = "at_start"
    }
}

/// A kept page checked with the server again: what's really there between
/// its first message and `before` (core/historycache.go).
struct HistoryRefresh: Codable {
    var boardID: String
    var before: String
    var atStart: Bool
    var messages: [Message]
    enum CodingKeys: String, CodingKey {
        case before, messages
        case boardID = "board_id"
        case atStart = "at_start"
    }
}

struct EditEvent: Codable {
    var id: String
    var boardID: String
    var content: String
    var e2ee: String
    enum CodingKeys: String, CodingKey {
        case id, content, e2ee
        case boardID = "board_id"
    }
}

struct DeleteEvent: Codable {
    var id: String
    var boardID: String
    enum CodingKeys: String, CodingKey {
        case id
        case boardID = "board_id"
    }
}

struct TypingEvent: Codable {
    var username: String
    var typing: Bool
}

struct ServerInfo: Codable {
    var name: String
    var requiresKey: Bool
    var description: String?
    enum CodingKeys: String, CodingKey {
        case name, description
        case requiresKey = "requires_key"
    }
}

struct CloudApproval: Codable {
    var email: String?
    var expiresIn: Int?
    enum CodingKeys: String, CodingKey {
        case email
        case expiresIn = "expires_in"
    }
}

/// Who's on the server, from its "users" message: who's online and their
/// status, everyone, the owner, nicknames, bots and what people are playing.
struct MembersInfo: Codable {
    struct Activity: Codable {
        var name: String
        var since: String? = nil // when they started playing
    }
    /// A custom status: text and/or an emoji (c:<id> for a server's own).
    struct CustomStatus: Codable {
        var text: String? = nil
        var emoji: String? = nil
        var isEmpty: Bool { (text ?? "").isEmpty && (emoji ?? "").isEmpty }
    }
    var online: [String] = []
    var all: [String] = []
    var statuses: [String: String]? = nil
    var owner: String? = nil
    var nicknames: [String: String]? = nil
    var globalNicknames: [String: String]? = nil
    var bots: [String]? = nil
    var activities: [String: Activity]? = nil
    var custom: [String: CustomStatus]? = nil

    enum CodingKeys: String, CodingKey {
        case online, all, statuses, owner, nicknames, bots, activities, custom
        case globalNicknames = "global_nicknames"
    }
}

/// Someone who's written on the server (for search's from:), including
/// people whose history was imported and who aren't members.
struct SearchAuthor: Codable, Hashable {
    var username: String
    var messages: Int
    var lastAt: String?
    var imported: Bool?
    var member: Bool?

    enum CodingKeys: String, CodingKey {
        case username, messages, imported, member
        case lastAt = "last_at"
    }
}

/// Someone's profile card on the connected server (core: UserProfile).
struct UserCard: Codable {
    struct Imported: Codable {
        var source: String
        var name: String
        var handle: String?
        var firstMessage: String?
        var requested: Bool?
        enum CodingKeys: String, CodingKey {
            case source, name, handle, requested
            case firstMessage = "first_message"
        }
    }
    var username: String
    var nickname: String?
    var globalNickname: String?
    var bio: String?
    var tint: String?
    var hasBanner: Bool?
    var memberSince: String?
    var imported: Imported?

    enum CodingKeys: String, CodingKey {
        case username, nickname, bio, tint, imported
        case globalNickname = "global_nickname"
        case hasBanner = "has_banner"
        case memberSince = "member_since"
    }

    /// Dates from the server, however it wrote them.
    static func parseDate(_ s: String?) -> Date? {
        guard let s, !s.isEmpty else { return nil }
        if let d = Message.parseDate(s) { return d }
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        for format in ["yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd'T'HH:mm:ss", "yyyy-MM-dd"] {
            f.dateFormat = format
            if let d = f.date(from: s) { return d }
        }
        return nil
    }
}

/// The key behind a name, for the card's Identity section (core: MemberIdentity).
struct MemberIdentity: Codable {
    var known: Bool
    var isSelf: Bool
    var fingerprint: String
    var changed: Bool
    enum CodingKeys: String, CodingKey {
        case known, fingerprint, changed
        case isSelf = "self"
    }
}

/// One of someone's roles, for their card.
struct RoleTag: Hashable {
    var name: String
    var color: Color?
}

/// Opens the reactions on a message (a sheet item), at one of them.
struct ReactionsTarget: Identifiable, Hashable {
    let messageID: String
    let emoji: String
    var id: String { messageID }
}

/// Opens someone's profile card (a sheet item).
struct ProfileTarget: Identifiable, Hashable {
    let id: String
}

/// A role "shown separately" in the member list.
struct HoistRole: Hashable {
    var id: String
    var name: String
    var position: Double
}

/// A server's own emoji. In messages: <:name:id> (<a:name:id> animated);
/// as a reaction: "c:<id>".
struct CustomEmoji: Codable, Identifiable, Hashable {
    var id: String
    var name: String
    var animated: Bool
    var hidden: Bool
    var token: String { "<\(animated ? "a" : ""):\(name):\(id)>" }
}

/// A server sticker: a message whose text is <s:name:id>.
struct CustomSticker: Codable, Identifiable, Hashable {
    var id: String
    var name: String
    var animated: Bool?
    var hidden: Bool?
}

/// A piece of a message's text: words, a custom emoji, or a sticker.
enum ContentPart: Hashable {
    case text(String)
    case emoji(name: String, id: String)
    case sticker(name: String, id: String)

    private static let re = try! NSRegularExpression(
        pattern: "<(a?):([A-Za-z0-9_]{2,32}):([0-9a-fA-F-]{36})>|<s:([^<>:\\n]{1,64}):([0-9a-fA-F-]{36})>")

    static func parse(_ s: String) -> [ContentPart] {
        let ns = s as NSString
        var out: [ContentPart] = []
        var last = 0
        for m in re.matches(in: s, range: NSRange(location: 0, length: ns.length)) {
            if m.range.location > last { out.append(.text(ns.substring(with: NSRange(location: last, length: m.range.location - last)))) }
            if m.range(at: 2).location != NSNotFound {
                out.append(.emoji(name: ns.substring(with: m.range(at: 2)), id: ns.substring(with: m.range(at: 3)).lowercased()))
            } else {
                out.append(.sticker(name: ns.substring(with: m.range(at: 4)), id: ns.substring(with: m.range(at: 5)).lowercased()))
            }
            last = m.range.location + m.range.length
        }
        if last < ns.length { out.append(.text(ns.substring(from: last))) }
        return out
    }

    /// Tokens shown as :name: (for one-line previews and editing).
    static func plain(_ s: String) -> String {
        parse(s).map {
            switch $0 {
            case .text(let t): return t
            case .emoji(let n, _): return ":\(n):"
            case .sticker(let n, _): return "[\(n)]"
            }
        }.joined()
    }
}

/// An attachment on its way into the next message.
struct PendingAttachment: Identifiable, Equatable {
    enum State: Equatable {
        case preparing          // converting (HEIC → JPEG, video → MP4) or fetching from iCloud
        case uploading
        case done
        case failed(String)
    }
    let id: String              // also the Go core's upload id
    var name: String
    var isVideo: Bool
    var thumbnail: UIImage?
    var progress: Double = 0
    var state: State = .preparing

    static func thumbnail(_ asset: PHAsset) async -> UIImage? {
        let opts = PHImageRequestOptions()
        opts.deliveryMode = .highQualityFormat
        opts.resizeMode = .fast
        opts.isNetworkAccessAllowed = true
        return await withCheckedContinuation { cont in
            PHImageManager.default().requestImage(for: asset, targetSize: CGSize(width: 160, height: 160),
                                                  contentMode: .aspectFill, options: opts) { img, _ in
                cont.resume(returning: img)
            }
        }
    }
}

struct InviteLink: Codable {
    var base: String
    var code: String
    var signed: Bool
}

extension Decodable {
    static func decode(_ json: String) -> Self? {
        guard let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(Self.self, from: data)
    }
}

/// Timestamps already parsed (Message.parseDate). Thread-safe: messages are
/// decoded on background threads too.
final class DateCache: @unchecked Sendable {
    private var dates: [String: Date] = [:]
    private let lock = NSLock()

    func get(_ s: String) -> Date? {
        lock.lock(); defer { lock.unlock() }
        return dates[s]
    }

    func set(_ s: String, _ d: Date) {
        lock.lock(); defer { lock.unlock() }
        if dates.count > 50_000 { dates.removeAll(keepingCapacity: true) }
        dates[s] = d
    }
}

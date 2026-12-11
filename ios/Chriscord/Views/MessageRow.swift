import SwiftUI
import UIKit
import QuickLook

struct MessageRow: View {
    let message: Message
    let showHeader: Bool
    let onReply: () -> Void

    @Environment(ChatStore.self) private var store
    @Namespace private var mediaNS
    @State private var viewer: ViewerStart?
    @State private var preview: URL?
    @State private var pressing = false

    private var media: [Attachment] { message.attachments.filter(\.isMedia) }
    private var files: [Attachment] { message.attachments.filter { !$0.isMedia } }
    private var isOwn: Bool { message.username == store.username }
    private var p: Palette { store.palette }

    var body: some View {
        Group {
            if message.kind == "join" {
                joinRow
            } else {
                row
            }
        }
        .fullScreenCover(item: $viewer) { start in
            MediaViewer(items: media, message: message, namespace: mediaNS, index: start.index)
        }
        .quickLookPreview($preview)
        .onChange(of: store.openMediaRequest) { _, id in
            guard id == message.id else { return }
            store.openMediaRequest = nil
            if !media.isEmpty { viewer = ViewerStart(index: 0) }
        }
    }

    private var row: some View {
        VStack(alignment: .leading, spacing: 4) {
            if let reply = message.reply { ReplyLine(reply: reply) }
            HStack(alignment: .top, spacing: 12) {
                if showHeader {
                    AvatarView(username: message.username)
                        .onTapGesture { store.profileRequest = message.username }
                        .accessibilityAddTraits(.isButton)
                        .accessibilityHint("Shows their profile")
                } else {
                    Color.clear.frame(width: 38, height: 1)
                }
                VStack(alignment: .leading, spacing: 4) {
                    if showHeader { header }
                    content
                    ForEach(Array(media.enumerated()), id: \.offset) { i, att in
                        MediaThumb(attachment: att, namespace: mediaNS) { viewer = ViewerStart(index: i) }
                    }
                    ForEach(files, id: \.self) { att in
                        if TextFiles.isText(att) {
                            TextFileCard(attachment: att) { await open(att) }
                        } else if PdfFiles.isPdf(att) {
                            PdfCard(attachment: att) { await open(att) }
                        } else {
                            FileChip(attachment: att) { await open(att) }
                        }
                    }
                    if let reactions = message.reactions, !reactions.isEmpty {
                        // Tap one: who reacted, and taking yours back.
                        ReactionsRow(reactions: reactions, me: store.username) { emoji in
                            store.reactionsRequest = ReactionsTarget(messageID: message.id, emoji: emoji)
                        }
                    }
                }
                Spacer(minLength: 0)
            }
        }
        .padding(.horizontal, 14)
        .padding(.top, showHeader ? 12 : 2)
        .padding(.bottom, 2)
        .background(store.highlightID == message.id ? p.accent.opacity(0.22)
                    : store.actionTarget?.id == message.id || pressing ? p.bgLight.opacity(0.55) : .clear)
        .overlay(alignment: .leading) {
            if store.highlightID == message.id { Rectangle().fill(p.accent).frame(width: 3) } // the jumped-to message
        }
        .scaleEffect(pressing ? 0.985 : 1)
        .animation(.spring(response: 0.25, dampingFraction: 0.75), value: pressing)
        .contentShape(Rectangle())
        .onLongPressGesture(minimumDuration: 0.35, maximumDistance: 12) {
            pressing = false
            withAnimation { store.actionTarget = message }
        } onPressingChanged: { pressing = $0 }
        .transition(.asymmetric(insertion: .move(edge: .bottom).combined(with: .opacity), removal: .opacity))
    }

    private func open(_ att: Attachment) async {
        do { preview = try await store.fileURL(for: att) } catch { store.notice = "\(att.name): \(error.localizedDescription)" }
    }

    // MARK: Pieces

    private var header: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(message.displayName == message.username ? store.displayName(message.username) : message.displayName)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(store.nameColors[message.username] ?? p.textStrong)
            if store.members.bots?.contains(message.username) == true { BotBadge() }
            Text(message.date, format: Self.timeFormat(for: message.date))
                .font(.caption2)
                .foregroundStyle(p.textMuted)
            if message.pinned { Icon("keep", size: 13).foregroundStyle(p.textMuted) }
        }
    }

    @ViewBuilder private var content: some View {
        if message.isLocked {
            IconLabel("Waiting for someone in this channel to share its key with you", icon: "lock", size: 16, spacing: 6)
                .font(.callout.italic())
                .foregroundStyle(p.textMuted)
        } else if message.isProblem {
            IconLabel(message.content, icon: "warning", size: 16, spacing: 6)
                .font(.callout)
                .foregroundStyle(Color.ccYellow)
        } else if !message.content.isEmpty {
            MessageContentView(content: message.content, edited: message.edited)
        }
    }

    private var joinRow: some View {
        HStack(spacing: 10) {
            Icon("arrow_forward", size: 18).foregroundStyle(Color.ccGreen)
            Text("**\(message.displayName)** joined the server.")
                .font(.callout)
                .foregroundStyle(p.textMuted)
            Text(message.date, format: Self.timeFormat(for: message.date))
                .font(.caption2).foregroundStyle(p.textMuted.opacity(0.7))
        }
        .padding(.horizontal, 26)
        .padding(.vertical, 8)
    }

    static func markdown(_ s: String) -> AttributedString {
        let opts = AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
        return (try? AttributedString(markdown: s, options: opts)) ?? AttributedString(s)
    }

    static func timeFormat(for date: Date) -> Date.FormatStyle {
        Calendar.current.isDateInToday(date)
            ? .dateTime.hour().minute()
            : .dateTime.month(.abbreviated).day().hour().minute()
    }
}

struct ViewerStart: Identifiable {
    let index: Int
    var id: Int { index }
}

/// Lets only a few downloads run at once. Waiting is given up if the
/// row asking scrolls away first (its task is cancelled).
@MainActor
final class DownloadGate {
    static let pictures = DownloadGate(limit: 3)
    static let previews = DownloadGate(limit: 2)
    private let limit: Int
    private var running = 0

    init(limit: Int) { self.limit = limit }

    /// true once there's room (and holds a place: leave() after); false
    /// if the task was cancelled while waiting.
    func enter() async -> Bool {
        while running >= limit {
            try? await Task.sleep(nanoseconds: 100_000_000)
            if Task.isCancelled { return false }
        }
        if Task.isCancelled { return false }
        running += 1
        return true
    }

    func leave() { running = max(0, running - 1) }
}

/// A picture or video in a message: what the viewer zooms out of and back into.
private struct MediaThumb: View {
    let attachment: Attachment
    let namespace: Namespace.ID
    let onTap: () -> Void
    @Environment(ChatStore.self) private var store
    @State private var thumbnail: UIImage?
    @State private var failed = false
    /// Not loaded by itself (mobile data, Settings → Storage & Data): a tap loads it.
    @State private var held = false
    @State private var allowed = false

    var body: some View {
        Group {
            if attachment.isVideo {
                videoCard
            } else if let thumbnail {
                Image(uiImage: thumbnail)
                    .resizable()
                    .scaledToFit()
                    .frame(width: pictureSize.width, height: pictureSize.height)
            } else {
                RoundedRectangle(cornerRadius: 10)
                    .fill(store.palette.bgMid)
                    .frame(width: pictureSize.width, height: pictureSize.height)
                    .overlay {
                        if held {
                            heldLabel
                        } else if failed {
                            Icon("image", size: 28).foregroundStyle(store.palette.textMuted)
                        } else {
                            Spinner(size: 22)
                        }
                    }
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .matchedTransitionSource(id: attachment.id ?? "", in: namespace) { src in
            src.clipShape(RoundedRectangle(cornerRadius: 10))
        }
        .onTapGesture {
            // A picture held back on mobile data: the first tap loads it.
            if held && !attachment.isVideo { allowed = true } else { onTap() }
        }
        // Again when the network comes back (if it hadn't loaded), or when
        // it may load now (a tap, Wi-Fi).
        .task(id: "\(attachment.id ?? "")#\(thumbnail == nil ? store.network.generation : -1)#\(allowed)#\(store.dataPolicy.pictures)\(store.dataPolicy.pictureLimit ?? 0)\(store.dataPolicy.previews)") {
            guard thumbnail == nil else { return }
            // Still in memory from earlier: no opening or fetching.
            if let id = attachment.id,
               let img = attachment.isVideo ? VideoThumbs.shared.cached(id) : ThumbCache.shared.image("pic:" + id) {
                thumbnail = img
                held = false
                return
            }
            let policy = store.dataPolicy
            if attachment.isVideo {
                // A frame from it, read through the streaming server — on
                // mobile data only if previews load by themselves there
                // (tapping still plays it).
                let onPhone = store.isOnPhone(attachment)
                guard policy.previews || onPhone else { held = true; return }
                held = false
                if !onPhone {
                    // Same as pictures: only once it's stayed on screen, a few at a time.
                    try? await Task.sleep(nanoseconds: 350_000_000)
                    if Task.isCancelled { return }
                }
                guard await DownloadGate.previews.enter() else { return }
                defer { DownloadGate.previews.leave() }
                let img = await VideoThumbs.shared.thumbnail(for: attachment, store: store)
                withAnimation(.easeOut(duration: 0.2)) { thumbnail = img }
                return
            }
            guard attachment.isImage else { return }
            let onPhone = store.isOnPhone(attachment)
            guard DataSettings.autoLoads(policy, size: attachment.size) || allowed || onPhone else { held = true; return }
            held = false
            if !onPhone && !allowed {
                // Loading by itself: only once it's stayed on screen a
                // moment (not every picture flicked past on a long scroll),
                // and a few at a time.
                try? await Task.sleep(nanoseconds: 350_000_000)
                if Task.isCancelled { return }
            }
            guard await DownloadGate.pictures.enter() else { return } // scrolled away while waiting
            defer { DownloadGate.pictures.leave() }
            do {
                let url = try await store.fileURL(for: attachment)
                thumbnail = await Task.detached { Thumbnailer.downsample(url, maxPixel: 1200) }.value
                failed = thumbnail == nil
                if let img = thumbnail, let id = attachment.id { ThumbCache.shared.set(img, for: "pic:" + id) }
            } catch {
                failed = true
            }
        }
    }

    /// A picture that's waiting for a tap: what it is and how big.
    private var heldLabel: some View {
        let p = store.palette
        return VStack(spacing: 6) {
            Icon("download", size: 26)
            Text("Tap to load").font(.caption.weight(.semibold))
            if let size = attachment.size, size > 0 {
                Text(ByteCountFormatter.string(fromByteCount: size, countStyle: .file)).font(.caption2)
            }
        }
        .foregroundStyle(p.textMuted)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Picture not loaded, to save data. Tap to load.")
    }

    /// Its shape (height ÷ width): from the picture once it's here, else
    /// what the app that sent it said, else not known.
    private var shape: CGFloat? {
        if let t = thumbnail, t.size.width > 0 { return t.size.height / t.size.width }
        return attachment.sentShape
    }

    /// The picture's size in the chat: fitted into 280 × 320, the same
    /// before it loads as after when its shape is known, so the chat doesn't
    /// move when it arrives. (Pictures from older apps: a placeholder box.)
    private var pictureSize: CGSize {
        guard let r = shape, r > 0 else { return CGSize(width: 220, height: 160) }
        return CGSize(width: min(280, 320 / r), height: min(320, 280 * r))
    }

    /// The card's height: the video's own shape, within limits.
    private var videoHeight: CGFloat {
        guard let r = shape else { return 158 }
        return min(340, max(140, 280 * r))
    }

    private var videoCard: some View {
        ZStack(alignment: .bottomLeading) {
            if let thumbnail {
                Image(uiImage: thumbnail)
                    .resizable()
                    .scaledToFill()
                    .frame(width: 280, height: videoHeight)
                    .clipped()
                    .transition(.opacity)
                // Keeps the name readable over the picture.
                LinearGradient(colors: [.clear, .black.opacity(0.65)], startPoint: .center, endPoint: .bottom)
            } else {
                LinearGradient(colors: [store.palette.bgLight, .black], startPoint: .top, endPoint: .bottom)
            }
            // The desktop's round play button.
            Icon("play_arrow", size: 32)
                .foregroundStyle(.white)
                .frame(width: 56, height: 56)
                .background(.black.opacity(0.55), in: Circle())
                .overlay(Circle().strokeBorder(.white.opacity(0.25), lineWidth: 1))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            VStack(alignment: .leading, spacing: 1) {
                Text(attachment.name).font(.caption.weight(.semibold)).lineLimit(1)
                if let size = attachment.size, size > 0 {
                    Text(ByteCountFormatter.string(fromByteCount: size, countStyle: .file)).font(.caption2).opacity(0.7)
                }
            }
            .foregroundStyle(.white)
            .padding(10)
        }
        .frame(width: 280, height: videoHeight)
    }
}

/// Any other file: tap to open in Quick Look.
private struct FileChip: View {
    let attachment: Attachment
    let open: () async -> Void
    @Environment(ChatStore.self) private var store
    @State private var loading = false

    var body: some View {
        Button {
            Task { loading = true; await open(); loading = false }
        } label: {
            HStack(spacing: 8) {
                if loading { Spinner(size: 22) } else { Icon(icon, size: 26).foregroundStyle(store.palette.accent) }
                VStack(alignment: .leading, spacing: 1) {
                    Text(attachment.name).font(.callout).lineLimit(1).foregroundStyle(store.palette.text)
                    Text(detail).font(.caption2).foregroundStyle(store.palette.textMuted)
                }
            }
            .padding(10)
            .background(store.palette.bgMid, in: RoundedRectangle(cornerRadius: 10))
        }
        .buttonStyle(.plain)
        .disabled(!attachment.canOpen || loading)
    }

    private var icon: String {
        // The desktop's file icons.
        let name = attachment.name.lowercased()
        if attachment.mime.hasPrefix("image/") { return "image" }
        if attachment.mime.hasPrefix("video/") { return "video_file" }
        if attachment.mime.hasPrefix("audio/") { return "audio_file" }
        if attachment.mime == "application/pdf" || name.hasSuffix(".pdf") { return "picture_as_pdf" }
        if ["zip", "7z", "rar", "gz", "tar", "xz"].contains((name as NSString).pathExtension) { return "folder_zip" }
        return "draft"
    }

    private var detail: String {
        if attachment.missing == true { return "Not included in the import" }
        if !attachment.canOpen { return "Can't be opened" }
        var parts: [String] = []
        if let size = attachment.size, size > 0 { parts.append(ByteCountFormatter.string(fromByteCount: size, countStyle: .file)) }
        parts.append("tap to open")
        return parts.joined(separator: " · ")
    }
}

private struct ReplyLine: View {
    let reply: ReplyPreview
    @Environment(ChatStore.self) private var store
    var body: some View {
        HStack(spacing: 6) {
            // The desktop's reply spine: a line curving into the quoted message.
            ReplySpine()
                .stroke(store.palette.textMuted.opacity(0.5), style: StrokeStyle(lineWidth: 2, lineCap: .round))
                .frame(width: 26, height: 10)
                .offset(y: 4)
                .padding(.leading, 18)
            if reply.deleted {
                Text("Original message was deleted").font(.caption).italic().foregroundStyle(store.palette.textMuted)
            } else {
                Text(reply.username).font(.caption.weight(.semibold))
                    .foregroundStyle(store.nameColors[reply.username] ?? store.palette.textStrong)
                Text(ContentPart.plain(reply.content)).font(.caption).foregroundStyle(store.palette.textMuted).lineLimit(1)
            }
        }
    }
}

/// Up from the avatar's middle, then across to the quoted message.
private struct ReplySpine: Shape {
    func path(in r: CGRect) -> Path {
        var p = Path()
        let radius = min(6, r.height)
        p.move(to: CGPoint(x: r.minX + 1, y: r.maxY))
        p.addLine(to: CGPoint(x: r.minX + 1, y: r.minY + radius))
        p.addQuadCurve(to: CGPoint(x: r.minX + 1 + radius, y: r.minY + 1), control: CGPoint(x: r.minX + 1, y: r.minY + 1))
        p.addLine(to: CGPoint(x: r.maxX, y: r.minY + 1))
        return p
    }
}

/// Reactions under a message; tap one to see who reacted (and take yours back).
private struct ReactionsRow: View {
    let reactions: [Reaction]
    let me: String
    let open: (String) -> Void
    @Environment(ChatStore.self) private var store

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(reactions, id: \.emoji) { r in
                    let mine = r.users?.contains(me) ?? false
                    Button { open(r.emoji) } label: {
                        HStack(spacing: 4) {
                            ReactionGlyph(emoji: r.emoji, size: 18)
                            Text("\(r.count)")
                                .font(.caption.weight(mine ? .semibold : .regular).monospacedDigit())
                                .contentTransition(.numericText())
                        }
                            .foregroundStyle(store.palette.text)
                            .padding(.horizontal, 8).padding(.vertical, 4)
                            .background(mine ? store.palette.accent.opacity(0.25) : store.palette.bgMid, in: Capsule())
                            .overlay(Capsule().strokeBorder(mine ? store.palette.accent : .clear, lineWidth: 1))
                    }
                    .buttonStyle(EmojiPressStyle())
                    .accessibilityLabel("\(r.count) reacted")
                    .accessibilityHint("Shows who reacted")
                    .transition(.scale(scale: 0.4).combined(with: .opacity))
                }
            }
        }
    }
}

/// Who reacted to a message with what (tap a reaction under it): each
/// reaction across the top with its count, and the people for the one
/// picked. Your own row says "Tap to remove"; tap it to take yours back.
/// If you haven't used that one, you can add it. Tap someone else to see
/// their profile. Follows the message live as reactions come and go.
struct ReactionsSheet: View {
    let messageID: String
    @Environment(ChatStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var selected: String
    @State private var profile: ProfileTarget?

    init(messageID: String, start: String) {
        self.messageID = messageID
        _selected = State(initialValue: start)
    }

    private var message: Message? { store.messages.first { $0.id == messageID } }
    private var reactions: [Reaction] { message?.reactions ?? [] }
    private var current: Reaction? { reactions.first { $0.emoji == selected } ?? reactions.first }

    var body: some View {
        let p = store.palette
        VStack(spacing: 0) {
            SheetHeader(title: "Reactions") { dismiss() }
            tabs
            Rectangle().fill(p.border).frame(height: 1)
            ScrollView {
                if let r = current { people(r) }
            }
        }
        .background(p.bgDark)
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        .presentationBackground(p.bgDark)
        .presentationCornerRadius(24)
        // The last reaction taken away (or the message deleted): nothing to show.
        .onChange(of: reactions.map(\.emoji)) { _, emojis in
            if emojis.isEmpty { dismiss() }
        }
        .sheet(item: $profile) { ProfileSheet(username: $0.id) }
    }

    /// Each reaction and its count; the picked one lit up.
    private var tabs: some View {
        let p = store.palette
        return ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(reactions, id: \.emoji) { r in
                    let on = r.emoji == current?.emoji
                    Button {
                        UISelectionFeedbackGenerator().selectionChanged()
                        withAnimation(.easeOut(duration: 0.15)) { selected = r.emoji }
                    } label: {
                        HStack(spacing: 6) {
                            ReactionGlyph(emoji: r.emoji, size: 22)
                            Text("\(r.count)")
                                .font(.subheadline.weight(.semibold).monospacedDigit())
                                .contentTransition(.numericText())
                        }
                        .foregroundStyle(on ? p.textStrong : p.textMuted)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(on ? p.accent.opacity(0.25) : p.bgMid, in: Capsule())
                        .overlay(Capsule().strokeBorder(on ? p.accent : p.border, lineWidth: 1))
                    }
                    .buttonStyle(EmojiPressStyle())
                    .accessibilityAddTraits(on ? .isSelected : [])
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        }
    }

    /// Who reacted with r: you first, then everyone else.
    private func people(_ r: Reaction) -> some View {
        let p = store.palette
        let me = store.username
        let users = r.users ?? []
        let mine = users.contains(me)
        let ordered = (mine ? [me] : []) + users.filter { $0 != me }
        let unnamed = max(0, r.count - users.count) // e.g. reactions brought over from Discord
        return LazyVStack(spacing: 2) {
            if !mine, store.can(Perm.react), let m = message {
                Button {
                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                    Task { await store.toggleReaction(m, r.emoji) }
                } label: {
                    HStack(spacing: 12) {
                        Icon("add_reaction", size: 22)
                            .foregroundStyle(p.accent)
                            .frame(width: 38, height: 38)
                            .background(p.accent.opacity(0.18), in: Circle())
                        Text("Add yours").font(.body.weight(.semibold)).foregroundStyle(p.accent)
                        ReactionGlyph(emoji: r.emoji, size: 20)
                        Spacer()
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .contentShape(Rectangle())
                }
                .buttonStyle(RowPressStyle(highlight: p.bgLight))
            }
            ForEach(ordered, id: \.self) { user in
                let isMe = user == me
                Button {
                    if isMe, let m = message {
                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                        Task { await store.toggleReaction(m, r.emoji) }
                    } else {
                        profile = ProfileTarget(id: user)
                    }
                } label: {
                    HStack(spacing: 12) {
                        AvatarView(username: user, size: 38)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(store.displayName(user))
                                .font(.body.weight(.semibold))
                                .foregroundStyle(store.nameColors[user] ?? p.textStrong)
                                .lineLimit(1)
                            if isMe {
                                Text("Tap to remove").font(.caption).foregroundStyle(p.textMuted)
                            } else if store.displayName(user) != user {
                                Text(user).font(.caption).foregroundStyle(p.textMuted).lineLimit(1)
                            }
                        }
                        Spacer()
                        ReactionGlyph(emoji: r.emoji, size: 20)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .contentShape(Rectangle())
                }
                .buttonStyle(RowPressStyle(highlight: p.bgLight))
                .disabled(isMe && !store.can(Perm.react))
                .accessibilityHint(isMe ? "Removes your reaction" : "Shows their profile")
                .transition(.opacity)
            }
            if unnamed > 0 {
                Text("+\(unnamed) more whose names the server didn’t send")
                    .font(.footnote)
                    .foregroundStyle(p.textMuted)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 10)
                    .padding(.top, 8)
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 8)
        .animation(.easeOut(duration: 0.2), value: ordered)
    }
}

/// Editing one of your messages (long-press → Edit Message), laid out
/// like the desktop's modal: the box, then Cancel and Save.
struct EditMessageSheet: View {
    let message: Message
    @Environment(ChatStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var saving = false
    @State private var focused = false

    private var unchanged: Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.typedToTokens(text) == message.content
    }

    var body: some View {
        let p = store.palette
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "Edit Message") { dismiss() }
            ComposerTextView(text: $text, focused: $focused, placeholder: "Message",
                             textColor: p.text, placeholderColor: p.textMuted, tint: p.accent,
                             maxLines: 12) { _ in store.notice = "Pictures can’t be added to a message after it’s sent" }
                .padding(14)
                .background(p.bgDarkest, in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(focused ? p.accent : p.border, lineWidth: 1))
                .padding(.horizontal, 16)
            HStack(spacing: 8) {
                Spacer()
                Button("Cancel") { dismiss() }
                    .buttonStyle(.chriscord(.ghost))
                Button(action: save) { WorkingLabel(text: "Save", working: saving) }
                    .buttonStyle(.chriscord(.primary))
                    .disabled(unchanged || saving)
            }
            .padding(.horizontal, 16)
            Spacer(minLength: 0)
        }
        .background(p.bgDark)
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        .presentationBackground(p.bgDark)
        .presentationCornerRadius(24)
        .interactiveDismissDisabled(saving)
        .onAppear {
            text = store.tokensToTyped(message.content)
            focused = true
        }
    }

    private func save() {
        guard !unchanged, !saving else { return }
        saving = true
        Task {
            if await store.edit(message, to: text) { dismiss() }
            saving = false
        }
    }
}

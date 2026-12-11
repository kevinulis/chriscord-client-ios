import Foundation
import UIKit
import Photos
import PhotosUI
import SwiftUI
import AVFoundation
import CoreMedia
import ImageIO
import UniformTypeIdentifiers
import CoreTransferable

/// Turns what you picked into files friends' desktops can show inline:
/// - HEIC photos → JPEG (Chromium can't show HEIC), turned upright, at most
///   4096px on the long side. PNG, JPEG and GIF (animated) go as they are.
/// - Videos that are already H.264 (with AAC sound) at up to 1080p go as
///   they are: a .mp4 untouched, a .mov just rewrapped as .mp4. Anything
///   else (iPhones record HEVC, often 4K) → H.264 MP4 at up to 1080p, which
///   desktops can play inline. Like the desktop app, the converting happens
///   on the sender's side. (Re-encoding a video that didn't need it could
///   freeze after a couple of seconds: MP4s made by other tools often have
///   timing that iOS's converter mishandles.)
enum MediaExporter {
    static func tempDir() -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("outgoing", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private static func tempURL(_ name: String) -> URL {
        let dir = tempDir().appendingPathComponent(UUID().uuidString, isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent(ChatStore.safeName(name))
    }

    private static func baseName(_ name: String) -> String {
        (name as NSString).deletingPathExtension.isEmpty ? "file" : (name as NSString).deletingPathExtension
    }

    // MARK: Photos library (the in-app grid)

    static func originalName(_ asset: PHAsset) -> String {
        PHAssetResource.assetResources(for: asset).first?.originalFilename
            ?? (asset.mediaType == .video ? "video.mov" : "photo.jpg")
    }

    static func export(_ asset: PHAsset) async throws -> (URL, String) {
        let name = originalName(asset)
        if asset.mediaType == .video {
            return try await exportVideo(asset, name: name)
        }
        let opts = PHImageRequestOptions()
        opts.isNetworkAccessAllowed = true // it may be in iCloud
        opts.deliveryMode = .highQualityFormat
        opts.version = .current
        let (data, uti): (Data, String?) = try await withCheckedThrowingContinuation { cont in
            PHImageManager.default().requestImageDataAndOrientation(for: asset, options: opts) { data, uti, _, info in
                if let data { cont.resume(returning: (data, uti)) } else {
                    cont.resume(throwing: (info?[PHImageErrorKey] as? Error) ?? CocoaError(.fileReadUnknown))
                }
            }
        }
        return try exportImageData(data, type: uti.flatMap { UTType($0) }, name: name)
    }

    private static func exportVideo(_ asset: PHAsset, name: String) async throws -> (URL, String) {
        // The file itself (the edited one if it was trimmed in Photos), so
        // a video that's fine as it is can go untouched. Not slow-motion:
        // its file is the full-speed recording, the slowing is done on play.
        let resources = PHAssetResource.assetResources(for: asset)
        if !asset.mediaSubtypes.contains(.videoHighFrameRate),
           let res = resources.first(where: { $0.type == .fullSizeVideo }) ?? resources.first(where: { $0.type == .video }) {
            let copy = tempURL(res.originalFilename)
            let opts = PHAssetResourceRequestOptions()
            opts.isNetworkAccessAllowed = true // it may be in iCloud
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                PHAssetResourceManager.default().writeData(for: res, toFile: copy, options: opts) { error in
                    if let error { cont.resume(throwing: error) } else { cont.resume() }
                }
            }
            return try await prepareVideo(fileAt: copy, name: name)
        }
        let opts = PHVideoRequestOptions()
        opts.isNetworkAccessAllowed = true
        opts.deliveryMode = .highQualityFormat
        let avAsset: AVAsset = try await withCheckedThrowingContinuation { cont in
            PHImageManager.default().requestAVAsset(forVideo: asset, options: opts) { av, _, info in
                if let av { cont.resume(returning: av) } else {
                    cont.resume(throwing: (info?[PHImageErrorKey] as? Error) ?? CocoaError(.fileReadUnknown))
                }
            }
        }
        return try await transcode(avAsset, name: name)
    }

    // MARK: Converting

    static func exportImageData(_ data: Data, type: UTType?, name: String) throws -> (URL, String) {
        let keep: [UTType] = [.jpeg, .png, .gif]
        if let type, keep.contains(where: { type.conforms(to: $0) }) {
            let ext = type.preferredFilenameExtension ?? "jpg"
            let out = tempURL(baseName(name) + "." + ext)
            try data.write(to: out)
            return (out, out.lastPathComponent)
        }
        // HEIC and anything else: an upright JPEG.
        guard let src = CGImageSourceCreateWithData(data as CFData, nil),
              let cg = CGImageSourceCreateThumbnailAtIndex(src, 0, [
                  kCGImageSourceCreateThumbnailFromImageAlways: true,
                  kCGImageSourceCreateThumbnailWithTransform: true,
                  kCGImageSourceThumbnailMaxPixelSize: 4096,
              ] as CFDictionary),
              let jpeg = UIImage(cgImage: cg).jpegData(compressionQuality: 0.9) else {
            throw CocoaError(.fileReadCorruptFile)
        }
        let out = tempURL(baseName(name) + ".jpg")
        try jpeg.write(to: out)
        return (out, out.lastPathComponent)
    }

    static func transcode(_ asset: AVAsset, name: String) async throws -> (URL, String) {
        try await export(asset, preset: AVAssetExportPreset1920x1080, name: name) // H.264
    }

    private static func export(_ asset: AVAsset, preset: String, name: String) async throws -> (URL, String) {
        let out = tempURL(baseName(name) + ".mp4")
        guard let session = AVAssetExportSession(asset: asset, presetName: preset) else {
            throw NSError(domain: "chriscord", code: 2, userInfo: [NSLocalizedDescriptionKey: "This video can't be converted"])
        }
        session.shouldOptimizeForNetworkUse = true
        try await session.export(to: out, as: .mp4)
        return (out, out.lastPathComponent)
    }

    /// A video file of our own (a copy in the outgoing folder): sent as it
    /// is if desktops can already play it, else converted. The copy goes
    /// once something new has been made from it.
    static func prepareVideo(fileAt url: URL, name: String) async throws -> (URL, String) {
        let asset = AVURLAsset(url: url)
        let ext = url.pathExtension.lowercased()
        let result: (URL, String)
        if await isWebReady(asset) {
            if ext == "mp4" || ext == "m4v" {
                return (url, baseName(name) + ".mp4") // untouched
            }
            // H.264 in a .mov: the same frames and sound, rewrapped.
            result = try await export(asset, preset: AVAssetExportPresetPassthrough, name: name)
        } else {
            result = try await transcode(asset, name: name)
        }
        if url.path.hasPrefix(tempDir().path) {
            try? FileManager.default.removeItem(at: url.deletingLastPathComponent())
        }
        return result
    }

    /// Already what desktops play inline: one H.264 picture at up to 1080p,
    /// and AAC sound (or none).
    static func isWebReady(_ asset: AVAsset) async -> Bool {
        do {
            let videos = try await asset.loadTracks(withMediaType: .video)
            guard videos.count == 1, let v = videos.first,
                  let fd = try await v.load(.formatDescriptions).first,
                  CMFormatDescriptionGetMediaSubType(fd) == kCMVideoCodecType_H264 else { return false }
            let size = try await v.load(.naturalSize)
            guard max(abs(size.width), abs(size.height)) <= 1920, min(abs(size.width), abs(size.height)) <= 1080 else { return false }
            for a in try await asset.loadTracks(withMediaType: .audio) {
                guard let af = try await a.load(.formatDescriptions).first,
                      CMFormatDescriptionGetMediaSubType(af) == kAudioFormatMPEG4AAC else { return false }
            }
            return true
        } catch {
            return false
        }
    }

    // MARK: The system photo picker (needs no permission)

    static func export(_ item: PhotosPickerItem) async throws -> (URL, String) {
        if item.supportedContentTypes.contains(where: { $0.conforms(to: .movie) }) {
            guard let movie = try await item.loadTransferable(type: PickedMovie.self) else { throw CocoaError(.fileReadUnknown) }
            return try await prepareVideo(fileAt: movie.url, name: movie.url.lastPathComponent)
        }
        guard let data = try await item.loadTransferable(type: Data.self) else { throw CocoaError(.fileReadUnknown) }
        let type = item.supportedContentTypes.first
        return try exportImageData(data, type: type, name: "photo." + (type?.preferredFilenameExtension ?? "jpg"))
    }

    // MARK: Files (sent as they are)

    /// Bytes (a pasted picture) written out to send.
    static func export(data: Data, name: String) throws -> (URL, String) {
        let out = tempURL(name)
        try data.write(to: out)
        return (out, name)
    }

    static func export(fileAt url: URL) throws -> (URL, String) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let out = tempURL(url.lastPathComponent)
        try FileManager.default.copyItem(at: url, to: out)
        return (out, url.lastPathComponent)
    }

    /// A picture's or video's width and height as it's shown (a photo or
    /// video "turned 90°" has them swapped), sent along with it so every
    /// app keeps its space in the chat before downloading it. (0, 0) for
    /// anything else, or if it can't be told.
    static func shape(of url: URL, name: String) async -> (Int, Int) {
        let type = UTType(filenameExtension: (name as NSString).pathExtension)
        if type?.conforms(to: .movie) == true || type?.conforms(to: .video) == true {
            let asset = AVURLAsset(url: url)
            guard let track = try? await asset.loadTracks(withMediaType: .video).first,
                  let loaded = try? await track.load(.naturalSize, .preferredTransform) else { return (0, 0) }
            let (size, turn) = loaded
            let shown = CGRect(origin: .zero, size: size).applying(turn).size
            return fitted(abs(shown.width), abs(shown.height))
        }
        guard let source = CGImageSourceCreateWithURL(url as CFURL, nil),
              let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let w = props[kCGImagePropertyPixelWidth] as? Int,
              let h = props[kCGImagePropertyPixelHeight] as? Int else { return (0, 0) }
        let orientation = props[kCGImagePropertyOrientation] as? Int ?? 1
        return orientation >= 5 && orientation <= 8 ? fitted(CGFloat(h), CGFloat(w)) : fitted(CGFloat(w), CGFloat(h))
    }

    private static func fitted(_ w: CGFloat, _ h: CGFloat) -> (Int, Int) {
        let w = Int(w.rounded()), h = Int(h.rounded())
        return w > 0 && h > 0 && w <= 65536 && h <= 65536 ? (w, h) : (0, 0)
    }
}

/// A video handed over by the system picker, copied somewhere we can read it.
struct PickedMovie: Transferable {
    let url: URL
    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(contentType: .movie) { movie in
            SentTransferredFile(movie.url)
        } importing: { received in
            let dir = MediaExporter.tempDir().appendingPathComponent(UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let copy = dir.appendingPathComponent(received.file.lastPathComponent)
            try FileManager.default.copyItem(at: received.file, to: copy)
            return PickedMovie(url: copy)
        }
    }
}

// Report only whether the official archive identifier equals a given release DGST.
// No key provider, extraction, mounts, signature decision or metadata dump.
import AppleArchive
import Foundation
import System

guard CommandLine.arguments.count == 3 else { exit(2) }
let expected = CommandLine.arguments[2]
guard expected.count == 96, expected.allSatisfy({ $0.isHexDigit }) else { exit(2) }
let path = FilePath(CommandLine.arguments[1])
guard let stream = ArchiveByteStream.fileStream(path: path, mode: .readOnly,
                                              options: [], permissions: []) else { exit(3) }
defer { try? stream.close() }
guard let context = ArchiveEncryptionContext(from: stream) else { exit(4) }
if let value = context.archiveIdentifier {
    let same = value.count == 48 && value.map { String(format: "%02x", $0) }.joined() == expected
    print("identifier \(value.count) \(same ? 1 : 0)")
} else {
    print("absent")
}

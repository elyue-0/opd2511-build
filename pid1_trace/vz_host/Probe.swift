// macOS 13+ SDK. Read-only metadata for the signed 26C5035r reference environment.
import Foundation
import Virtualization

@main
enum Probe {
    static let targetBuild = "26C5035r"
    static let targetVersion = "27.3.0"
    static let minimumHostMajor = 13
    static let minimumCPU = 2
    static let minimumMiB: UInt64 = 4096

    struct Report: Encodable {
        var status = "host_only"
        var hostVersion: String
        var nativeArm64: Bool
        var virtualizationSupported: Bool
        var hostCPULimit: Int?
        var hostMemoryLimit: UInt64?
        var restoreVersion: String?
        var restoreBuild: String?
        var restoreSupported: Bool?
        var versionMatches: Bool?
        var hasSupportedConfiguration: Bool?
        var hardwareModelSupported: Bool?
        var configurationMinCPU: Int?
        var configurationMinMemory: UInt64?
        var minimumsEqualManifest: Bool?
        var limitsMeetBothMinimums: Bool?
        let virtualMacIdentityVerified = false
        let signaturePolicyEvaluated = false
        let guestExecuted = false
    }

    static func version(_ v: OperatingSystemVersion) -> String {
        "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
    }

    static func localIPSW(_ path: String) -> URL? {
        guard path.hasPrefix("/"), !path.hasPrefix("//") else { return nil }
        let url = URL(fileURLWithPath: path, isDirectory: false)
        guard url.isFileURL, url.pathExtension.lowercased() == "ipsw",
              let values = try? url.resourceValues(forKeys: [
                .isRegularFileKey, .isSymbolicLinkKey, .volumeIsLocalKey,
                .isUbiquitousItemKey, .fileSizeKey
              ]), values.isRegularFile == true, values.isSymbolicLink == false,
              values.volumeIsLocal == true, values.isUbiquitousItem == false,
              (values.fileSize ?? 0) > 0 else { return nil }
        return url
    }

    static func observe(_ arguments: [String]) async -> Report {
        let os = ProcessInfo.processInfo.operatingSystemVersion
        #if arch(arm64)
        let arm64 = true
        #else
        let arm64 = false
        #endif
        var r = Report(hostVersion: version(os), nativeArm64: arm64,
                       virtualizationSupported: VZVirtualMachine.isSupported)
        guard arguments.isEmpty || (arguments.count == 2 && arguments[0] == "--ipsw") else {
            r.status = "invalid_arguments"
            return r
        }
        guard arm64, os.majorVersion >= minimumHostMajor, r.virtualizationSupported else {
            r.status = "host_unsupported"
            return r
        }
        let maxCPU = VZVirtualMachineConfiguration.maximumAllowedCPUCount
        let maxRAM = VZVirtualMachineConfiguration.maximumAllowedMemorySize
        let minRAM = minimumMiB * 1_048_576
        r.hostCPULimit = maxCPU
        r.hostMemoryLimit = maxRAM
        guard maxCPU >= minimumCPU, maxRAM >= minRAM else {
            r.status = "host_limits_below_manifest"
            return r
        }
        guard !arguments.isEmpty else { return r }
        guard let url = localIPSW(arguments[1]) else {
            r.status = "local_regular_ipsw_required"
            return r
        }
        #if arch(arm64)
        do {
            let image = try await VZMacOSRestoreImage.image(from: url)
            r.restoreVersion = version(image.operatingSystemVersion)
            r.restoreBuild = image.buildVersion
            r.restoreSupported = image.isSupported
            r.versionMatches = r.restoreBuild == targetBuild && r.restoreVersion == targetVersion
            guard r.versionMatches == true else {
                r.status = "different_release"
                return r
            }
            guard r.restoreSupported == true else {
                r.status = "restore_unsupported"
                return r
            }
            guard let selected = image.mostFeaturefulSupportedConfiguration else {
                r.hasSupportedConfiguration = false
                r.status = "no_supported_configuration"
                return r
            }
            r.hasSupportedConfiguration = true
            let model: VZMacHardwareModel = selected.hardwareModel
            r.hardwareModelSupported = model.isSupported
            let cpu = selected.minimumSupportedCPUCount
            let ram = selected.minimumSupportedMemorySize
            r.configurationMinCPU = cpu
            r.configurationMinMemory = ram
            r.minimumsEqualManifest = cpu == minimumCPU && ram == minRAM
            r.limitsMeetBothMinimums = cpu > 0 && ram > 0 &&
                maxCPU >= max(cpu, minimumCPU) && maxRAM >= max(ram, minRAM)
            if r.hardwareModelSupported != true {
                r.status = "unsupported_model"
            } else if r.limitsMeetBothMinimums != true {
                r.status = "configuration_limits_failed"
            } else {
                r.status = "release_and_sdk_compatible"
            }
        } catch {
            r.status = "metadata_load_failed"
        }
        #endif
        return r
    }

    static func main() async throws {
        let result = await observe(Array(CommandLine.arguments.dropFirst()))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        print(String(decoding: try encoder.encode(result), as: UTF8.self))
    }
}

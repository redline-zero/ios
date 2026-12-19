import Foundation
import Darwin
import MachO

/// Anti-debug and environment checks. These raise the bar; they are bypassable
/// by a determined attacker with code execution, so never treat them as the only defence.
public enum RuntimeGuard {
    public struct Verdict: Equatable {
        public var debuggerAttached = false
        public var jailbroken = false
        public var injectedLibraries = false
        public var isCompromised: Bool { debuggerAttached || jailbroken || injectedLibraries }
    }

    /// ptrace(PT_DENY_ATTACH). Resolved with dlsym because ptrace is not exposed in the iOS SDK.
    public static func denyDebuggerAttach() {
        #if !DEBUG && !targetEnvironment(simulator)
        typealias PtraceFn = @convention(c) (CInt, pid_t, CInt, CInt) -> CInt
        guard let handle = dlopen(nil, RTLD_NOW), let sym = dlsym(handle, "ptrace") else { return }
        _ = unsafeBitCast(sym, to: PtraceFn.self)(31, 0, 0, 0) // PT_DENY_ATTACH
        #endif
    }

    public static func isDebuggerAttached() -> Bool {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [CInt] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        let rc = sysctl(&mib, CUnsignedInt(mib.count), &info, &size, nil, 0)
        return rc == 0 && (info.kp_proc.p_flag & 0x0000_0800) != 0 // P_TRACED
    }

    public static func assess() -> Verdict {
        var v = Verdict()
        v.debuggerAttached = isDebuggerAttached()
        #if !targetEnvironment(simulator)
        v.jailbroken = hasJailbreakArtifacts() || canWriteOutsideSandbox()
        v.injectedLibraries = hasInjectedLibraries()
        #endif
        return v
    }

    /// Call at launch and before each decrypt. On a debugger: wipe memory, then exit.
    /// On other compromise signs: returns the verdict so the caller can refuse to decrypt.
    @discardableResult
    public static func enforce(wipeMemory: () -> Void) -> Verdict {
        let verdict = assess()
        if verdict.debuggerAttached {
            wipeMemory()
            exit(0)
        }
        return verdict
    }

    // MARK: - Detectors

    private static let suspiciousPaths = [
        "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
        "/Library/MobileSubstrate/MobileSubstrate.dylib", "/usr/sbin/sshd", "/usr/bin/ssh",
        "/bin/bash", "/etc/apt", "/private/var/lib/apt", "/var/jb", "/usr/lib/libhooker.dylib",
        "/usr/lib/substitute-inserter.dylib", "/usr/libexec/cydia"
    ]

    private static let suspiciousImageMarkers = [
        "frida", "FridaGadget", "cynject", "libcycript", "substrate", "SubstrateLoader",
        "substitute", "libhooker", "TweakInject", "ellekit", "SSLKillSwitch"
    ]

    private static func hasJailbreakArtifacts() -> Bool {
        suspiciousPaths.contains { FileManager.default.fileExists(atPath: $0) }
    }

    private static func canWriteOutsideSandbox() -> Bool {
        let path = "/private/svc_\(UUID().uuidString)"
        do {
            try "x".write(toFile: path, atomically: true, encoding: .utf8)
            try? FileManager.default.removeItem(atPath: path)
            return true
        } catch { return false }
    }

    private static func hasInjectedLibraries() -> Bool {
        if getenv("DYLD_INSERT_LIBRARIES") != nil { return true }
        for i in 0..<_dyld_image_count() {
            guard let cName = _dyld_get_image_name(i) else { continue }
            let name = String(cString: cName).lowercased()
            if suspiciousImageMarkers.contains(where: { name.contains($0.lowercased()) }) { return true }
        }
        return false
    }
}

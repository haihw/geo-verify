import Darwin
import Foundation
import MachO

/// The real device facts: filesystem, dyld image list, `sysctl`.
///
/// Compiled on every platform so it stays type-checked, but used only on iOS (see `IntegrityCollector.live`).
struct LiveIntegrityEnvironment: IntegrityEnvironment {
    var isSimulator: Bool {
        #if targetEnvironment(simulator)
        true
        #else
        false
        #endif
    }

    var inspectsFilesystem: Bool { !isSimulator }

    func fileExists(atPath path: String) -> Bool {
        FileManager.default.fileExists(atPath: path)
    }

    func canWriteOutsideSandbox() -> Bool {
        let path = "/private/geoverify-\(UUID().uuidString).txt"
        do {
            try "x".write(toFile: path, atomically: false, encoding: .utf8)
            try? FileManager.default.removeItem(atPath: path)
            return true
        } catch {
            return false
        }
    }

    func loadedImageNames() -> [String] {
        let count = _dyld_image_count()
        var names: [String] = []
        names.reserveCapacity(Int(count))
        for index in 0..<count {
            if let name = _dyld_get_image_name(index) {
                names.append(String(cString: name))
            }
        }
        return names
    }

    func isDebuggerAttached() -> Bool {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        let result = mib.withUnsafeMutableBufferPointer { buffer in
            sysctl(buffer.baseAddress, u_int(buffer.count), &info, &size, nil, 0)
        }
        guard result == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }
}

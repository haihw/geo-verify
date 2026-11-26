import Foundation

/// The SDK's process-wide state behind the static `GeoVerify` API. Instantiable for tests.
final class SDKRuntime: Sendable {
    static let shared = SDKRuntime(factory: .live)

    enum State: Sendable {
        case notInitialized
        case invalidConfiguration
        case ready(VerificationOrchestrator)
    }

    private let factory: DependencyFactory
    private let state = Locked<State>(.notInitialized)
    /// Serialises App Attest assertion + submission across all verifications of this instance.
    private let submissionLock = AsyncSerialLock()

    init(factory: DependencyFactory) {
        self.factory = factory
    }

    /// Replaces the configuration for verifications started afterwards. Never throws.
    func initialize(_ configuration: GeoVerifyConfiguration) {
        guard let resolved = ResolvedConfiguration(configuration) else {
            state.withLock { $0 = .invalidConfiguration }
            return
        }
        let orchestrator = VerificationOrchestrator(
            configuration: resolved,
            dependencies: factory.make(resolved),
            submissionLock: submissionLock
        )
        state.withLock { $0 = .ready(orchestrator) }
    }

    func verify(options: VerificationOptions) async -> VerificationResult {
        switch state.snapshot {
        case .notInitialized:
            return .local(.sdkNotInitialized)
        case .invalidConfiguration:
            return .local(.configurationInvalid)
        case .ready(let orchestrator):
            return await orchestrator.verify(options: options)
        }
    }

    func verify(
        options: VerificationOptions,
        completion: @escaping @MainActor @Sendable (VerificationResult) -> Void
    ) -> any GeoVerifyCancellable {
        let handle = VerificationHandle(completion: completion)
        let task = Task.detached { [self] in
            let result = await self.verify(options: options)
            handle.finish(with: result)
        }
        handle.attach(task)
        return handle
    }
}

/// Delivers a completion handler exactly once, on the main queue.
final class VerificationHandle: GeoVerifyCancellable, @unchecked Sendable {
    private let lock = NSLock()
    private var completion: (@MainActor @Sendable (VerificationResult) -> Void)?
    private var task: Task<Void, Never>?

    init(completion: @escaping @MainActor @Sendable (VerificationResult) -> Void) {
        self.completion = completion
    }

    func attach(_ task: Task<Void, Never>) {
        lock.lock()
        self.task = task
        lock.unlock()
    }

    func finish(with result: VerificationResult) {
        lock.lock()
        let completion = self.completion
        self.completion = nil
        self.task = nil
        lock.unlock()
        guard let completion else { return }
        Task { @MainActor in completion(result) }
    }

    func cancel() {
        lock.lock()
        let task = self.task
        lock.unlock()
        task?.cancel()
        // Deliver promptly; the flow unwinds (and stops its sensors) in the background.
        finish(with: .local(.cancelled))
    }
}

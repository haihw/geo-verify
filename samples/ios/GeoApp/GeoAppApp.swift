import SwiftUI

@main
struct GeoAppApp: App {
    /// Creating the model initialises the SDK, early, as sdk-ios/README.md recommends.
    @StateObject private var model = VerifyModel()

    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
        }
    }
}

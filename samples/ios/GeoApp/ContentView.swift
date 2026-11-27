import SwiftUI

struct ContentView: View {
    @ObservedObject var model: VerifyModel

    var body: some View {
        NavigationView {
            Form {
                Section {
                    TextField(VerifyModel.defaultBackendURL, text: $model.backendURL)
                        .keyboardType(.URL)
                        .textContentType(.URL)
                        .textInputAutocapitalization(.never)
                        .disableAutocorrection(true)
                        .accessibilityIdentifier("backendURL")
                    field("Client key", VerifyModel.clientKey, id: "clientKey")
                } header: {
                    Text("Backend")
                } footer: {
                    Text("Start it on this Mac with `cd backend && npm start`. The SDK allows plain http only to localhost, 127.0.0.1 and ::1; anything else needs https.")
                }

                Section {
                    Button {
                        Task { await model.verify() }
                    } label: {
                        HStack {
                            Text(model.isVerifying ? "Verifying…" : "Verify location")
                            Spacer()
                            if model.isVerifying { ProgressView() }
                        }
                    }
                    .disabled(model.isVerifying)
                    .accessibilityIdentifier("verifyButton")
                }

                if let outcome = model.outcome {
                    Section {
                        field("Decision", outcome.decision, id: "decision")
                            .foregroundColor(color(for: outcome.decision))
                        field("Reasons", outcome.reasons.isEmpty ? "none" : outcome.reasons.joined(separator: "\n"), id: "reasons")
                        field("Verification ID", outcome.verificationId ?? "none (decided on the device)", id: "verificationId")
                        if let location = outcome.location {
                            field("Location", location, id: "location")
                        }
                        if let elapsed = outcome.elapsed {
                            field("Took", String(format: "%.1f s", elapsed), id: "elapsed")
                        }
                        if let hint = outcome.hint {
                            Text(hint).font(.footnote).foregroundColor(.secondary)
                        }
                    } header: {
                        Text("Result")
                    } footer: {
                        Text("For display only. A real app sends the decision token to its own backend and acts on what that backend says.")
                    }
                }
            }
            .navigationTitle("GeoVerify Sample")
        }
        .navigationViewStyle(.stack)
        .task {
            if VerifyModel.autoVerifyOnLaunch { await model.verify() }
        }
    }

    private func field(_ title: String, _ value: String, id: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption)
                .foregroundColor(.secondary)
            Text(value)
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
                .accessibilityIdentifier(id)
        }
    }

    private func color(for decision: String) -> Color {
        switch decision {
        case "VERIFIED": .green
        case "SUSPICIOUS": .orange
        case "REJECTED": .red
        default: .primary
        }
    }
}

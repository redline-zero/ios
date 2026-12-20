import SwiftUI
import KeeperCoreSensitive
import SecureVaultCore
import TKUIKit

/// Minimal modal presented on the hidden-tap trigger. Prompts for a master password
/// to unlock the hidden slot. No hints, no indicators of hidden-section existence,
/// no input history saved (SecureField secures automatically).
struct HiddenSpaceUnlockView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var password: String = ""
    @State private var isWrongPassword = false

    let onUnlock: (VaultMnemonicsRepository) -> Void

    var body: some View {
        VStack(spacing: 24) {
            Text("Введите мастер-пароль")
                .font(.headline)
                .multilineTextAlignment(.center)

            SecureField("", text: $password)
                .textContentType(.oneTimeCode)
                .keyboardType(.default)
                .autocapitalization(.none)
                .padding(12)
                .background(.tertiarySystemFill)
                .cornerRadius(12)
                .accessibilityIdentifier("hiddenSpacePasswordField")

            if isWrongPassword {
                Text("Мастер-пароль неверный")
                    .font(.caption)
                    .foregroundStyle(.textPrimary)
                    .multilineTextAlignment(.center)
            }

            HStack(spacing: 24) {
                Button("Отмена") { dismiss() }
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                Button("Разблокировать") {
                    attemptUnlock()
                }
                .font(.subheadline)
                .disabled(password.isEmpty)
            }
        }
        .padding(24)
        .frame(minWidth: 300, minHeight: 280)
        .background(.backgroundPage)
        .cornerRadius(16)
    }

    // MARK: - Unlock

    private func attemptUnlock() {
        let url = VaultMnemonicsRepository.defaultContainerURL()
        let binding = SecureEnclaveBinding()
        let container = VaultContainer(url: url, kdf: .production, binding: binding)
        let gate = VaultGate(container: container, attempts: AttemptGuard(store: KeychainAttemptStore()))
        let hiddenRepo = VaultMnemonicsRepository(container: container, gate: gate, slot: .hidden)

        do {
            _ = try hiddenRepo.unlocked(passcode: password)
            onUnlock(hiddenRepo)
        } catch {
            isWrongPassword = true
        }
    }
}

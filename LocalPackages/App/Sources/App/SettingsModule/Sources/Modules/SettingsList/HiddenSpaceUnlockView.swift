import KeeperCoreSensitive
import SecureVaultCore
import SwiftUI
import UIKit

enum HiddenVaultFactory {
    static func container() -> VaultContainer {
        VaultContainer(
            url: VaultMnemonicsRepository.defaultContainerURL(),
            kdf: .production,
            binding: SecureEnclaveBinding()
        )
    }

    /// Own failure counter, and the limit destroys only the hidden slot, never the public wallet.
    static func gate(for container: VaultContainer) -> VaultGate {
        VaultGate(
            container: container,
            attempts: AttemptGuard(store: KeychainAttemptStore(account: "hidden")),
            shredScope: .slot
        )
    }
}

/// Modal shown by the 6-tap trigger. It looks the same whether or not a hidden space exists.
struct HiddenSpaceUnlockView: View {
    @Environment(\.dismiss) private var dismiss

    private enum Mode { case unlock, create }

    @State private var mode: Mode = .unlock
    @State private var password = ""
    @State private var confirmation = ""
    @State private var message: String?
    @State private var isWorking = false
    @State private var store: HiddenVaultStore?

    var body: some View {
        Group {
            if let store {
                HiddenVaultView(store: store, onClose: close)
            } else {
                form
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.willResignActiveNotification)) { _ in
            close()
        }
    }

    private var form: some View {
        VStack(spacing: 16) {
            Text(mode == .unlock
                ? VaultText.tr("Введите мастер-пароль", "Enter master password")
                : VaultText.tr("Новый скрытый раздел", "New hidden space"))
                .font(.headline)
                .multilineTextAlignment(.center)

            SecureField("", text: $password)
                .textContentType(.oneTimeCode)
                .keyboardType(.default)
                .disableAutocorrection(true)
                .textInputAutocapitalization(.never)
                .padding(12)
                .background(Color(UIColor.tertiarySystemFill))
                .cornerRadius(12)

            if mode == .create {
                SecureField(VaultText.tr("Повторите пароль", "Repeat password"), text: $confirmation)
                    .textContentType(.oneTimeCode)
                    .disableAutocorrection(true)
                    .textInputAutocapitalization(.never)
                    .padding(12)
                    .background(Color(UIColor.tertiarySystemFill))
                    .cornerRadius(12)
                Text(VaultText.tr(
                    "Минимум 12 символов. Данные существующего скрытого раздела будут стёрты.",
                    "At least 12 characters. Existing hidden data will be erased."
                ))
                .font(.caption)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
            }

            if let message {
                Text(message)
                    .font(.caption)
                    .foregroundColor(.red)
                    .multilineTextAlignment(.center)
            }

            if isWorking {
                ProgressView()
            } else {
                Button(mode == .unlock ? VaultText.tr("Разблокировать", "Unlock") : VaultText.tr("Создать", "Create")) {
                    if mode == .unlock {
                        unlock()
                    } else {
                        create()
                    }
                }
                .disabled(password.isEmpty)
            }

            HStack(spacing: 24) {
                Button(VaultText.tr("Отмена", "Cancel")) { close() }
                    .foregroundColor(.secondary)
                Button(mode == .unlock ? VaultText.tr("Создать новый", "Create new") : VaultText.tr("Назад", "Back")) {
                    message = nil
                    confirmation = ""
                    mode = mode == .unlock ? .create : .unlock
                }
                .foregroundColor(.secondary)
            }
            .font(.subheadline)
        }
        .padding(24)
    }

    private func unlock() {
        let candidate = password
        isWorking = true
        message = nil
        Task {
            let result = await Task.detached(priority: .userInitiated) { () -> Result<HiddenVaultStore, Error> in
                let container = HiddenVaultFactory.container()
                let gate = HiddenVaultFactory.gate(for: container)
                return Result { try HiddenVaultStore.open(container: container, gate: gate, passphrase: candidate) }
            }.value
            isWorking = false
            switch result {
            case let .success(opened):
                password = ""
                store = opened
            case let .failure(error):
                password = ""
                if case let VaultError.lockedOut(until) = error {
                    let seconds = max(1, Int(ceil(until.timeIntervalSinceNow)))
                    message = VaultText.tr("Повторите через \(seconds) с", "Try again in \(seconds) s")
                } else {
                    message = VaultText.tr("Мастер-пароль неверный", "Wrong master password")
                }
            }
        }
    }

    private func create() {
        guard password.count >= HiddenVaultStore.minPassphraseLength else {
            message = VaultText.tr("Минимум 12 символов", "At least 12 characters")
            return
        }
        guard password == confirmation else {
            message = VaultText.tr("Пароли не совпадают", "Passwords do not match")
            return
        }
        let candidate = password
        isWorking = true
        message = nil
        Task {
            let result = await Task.detached(priority: .userInitiated) { () -> Result<HiddenVaultStore, Error> in
                let container = HiddenVaultFactory.container()
                return Result { try HiddenVaultStore.create(container: container, passphrase: candidate) }
            }.value
            isWorking = false
            switch result {
            case let .success(created):
                password = ""
                confirmation = ""
                store = created
            case .failure:
                message = VaultText.tr("Не удалось создать", "Could not create")
            }
        }
    }

    private func close() {
        store?.close()
        store = nil
        password = ""
        confirmation = ""
        dismiss()
    }
}

/// Seed phrases stored in the hidden slot. Hidden again when the app resigns active or the screen is captured.
struct HiddenVaultView: View {
    let store: HiddenVaultStore
    let onClose: () -> Void

    @State private var entries: [HiddenVaultStore.Entry] = []
    @State private var revealed: Set<String> = []
    @State private var newLabel = ""
    @State private var newPhrase = ""
    @State private var errorMessage: String?
    @State private var isCaptured = false

    var body: some View {
        NavigationView {
            List {
                Section(header: Text(VaultText.tr("Добавить сид-фразу", "Add seed phrase"))) {
                    TextField(VaultText.tr("Название", "Label"), text: $newLabel)
                        .disableAutocorrection(true)
                    SecureField(VaultText.tr("Сид-фраза", "Seed phrase"), text: $newPhrase)
                        .textContentType(.oneTimeCode)
                        .disableAutocorrection(true)
                        .textInputAutocapitalization(.never)
                    Button(VaultText.tr("Сохранить", "Save")) { add() }
                        .disabled(newLabel.isEmpty || newPhrase.isEmpty)
                    if let errorMessage {
                        Text(errorMessage).foregroundColor(.red).font(.caption)
                    }
                }
                Section(header: Text(VaultText.tr("Сохранённые", "Saved"))) {
                    ForEach(entries) { entry in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(entry.label).font(.headline)
                            if revealed.contains(entry.id) && !isCaptured {
                                Text(entry.phrase).font(.system(.body, design: .monospaced))
                            } else {
                                Text("••••••••").foregroundColor(.secondary)
                            }
                        }
                        .contentShape(Rectangle())
                        .onTapGesture { toggle(entry.id) }
                    }
                    .onDelete(perform: delete)
                }
            }
            .navigationTitle(VaultText.tr("Скрытый раздел", "Hidden space"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(VaultText.tr("Закрыть", "Close"), action: onClose)
                }
            }
        }
        .onAppear {
            entries = store.entries
            isCaptured = Self.screenIsCaptured()
        }
        .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
            isCaptured = Self.screenIsCaptured()
        }
    }

    private static func screenIsCaptured() -> Bool {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first?.screen.isCaptured ?? false
    }

    private func toggle(_ id: String) {
        if revealed.contains(id) { revealed.remove(id) } else { revealed.insert(id) }
    }

    private func add() {
        do {
            try store.add(label: newLabel, phrase: newPhrase)
            newLabel = ""
            newPhrase = ""
            errorMessage = nil
            entries = store.entries
        } catch {
            errorMessage = VaultText.tr("Не удалось сохранить", "Could not save")
        }
    }

    private func delete(at offsets: IndexSet) {
        for index in offsets {
            try? store.remove(id: entries[index].id)
        }
        entries = store.entries
    }
}

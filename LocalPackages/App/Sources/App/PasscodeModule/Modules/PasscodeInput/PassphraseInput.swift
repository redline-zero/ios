import Combine
import Foundation
import TKUIKit
import UIKit

/// Switch for the hardened mode: an alphanumeric passphrase instead of the 4-digit PIN keypad,
/// and no biometry (the biometry item would keep the passphrase in the Keychain).
enum SecureVaultConfig {
    static var usesPassphrase: Bool { true }
    static var minPassphraseLength: Int { 12 }
}

enum VaultText {
    static func tr(_ ru: String, _ en: String) -> String {
        (Locale.preferredLanguages.first ?? "en").hasPrefix("ru") ? ru : en
    }
}

final class PassphraseInputViewModel: PasscodeInputModuleInput, PasscodeInputModuleOutput {
    enum State {
        case idle
        case checking
        case tooShort(minLength: Int)
        case failed(attemptsLeft: Int?)
        case lockout(remainingSeconds: Int)
    }

    // MARK: - PasscodeInputModuleOutput

    var validateInput: ((String) async -> PasscodeInputResult)?
    var didFinish: ((String) -> Void)?
    var didFailed: (() -> Void)?
    var didUpdateKeyboardEnabled: ((Bool) -> Void)?
    var didEndLockout: (() -> Void)?

    // MARK: - PasscodeInputModuleInput (keypad events are unused in passphrase mode)

    func didTapDigit(_ digit: Int) {}
    func didTapBackspace() {}
    func didSetInput(_ input: String) { submit(input) }

    // MARK: - View binding

    var didUpdateState: ((State) -> Void)?
    let title: String
    let reason: String?
    let minLength: Int

    private var lockoutUntil: Date?
    private var lockoutTimer: Timer?
    private var isBusy = false

    init(title: String, reason: String?, minLength: Int, initialLockoutUntil: Date?) {
        self.title = title
        self.reason = reason
        self.minLength = minLength
        self.lockoutUntil = initialLockoutUntil
    }

    deinit {
        lockoutTimer?.invalidate()
    }

    func viewWillAppear() {
        guard let lockoutUntil else { return }
        if lockoutUntil > Date() {
            enterLockout(until: lockoutUntil)
        } else {
            exitLockout(notify: false)
        }
    }

    func viewDidDisappear() {
        lockoutTimer?.invalidate()
        lockoutTimer = nil
    }

    func submit(_ input: String) {
        guard !isBusy, !isLockedOut else { return }
        guard !input.isEmpty else { return }
        guard input.count >= minLength else {
            didUpdateState?(.tooShort(minLength: minLength))
            return
        }
        guard let validateInput else { return }
        isBusy = true
        didUpdateState?(.checking)
        Task {
            let result = await validateInput(input)
            await MainActor.run {
                self.handle(result: result, input: input)
            }
        }
    }

    private var isLockedOut: Bool {
        guard let lockoutUntil else { return false }
        return lockoutUntil > Date()
    }

    private func handle(result: PasscodeInputResult, input: String) {
        isBusy = false
        switch result {
        case .success, .none:
            didUpdateState?(.idle)
            didFinish?(input)
        case let .failed(attemptsLeft, lockoutUntil):
            if let lockoutUntil {
                enterLockout(until: lockoutUntil)
            } else {
                didUpdateState?(.failed(attemptsLeft: attemptsLeft))
                didFailed?()
            }
        }
    }

    private func enterLockout(until: Date) {
        lockoutUntil = until
        didUpdateKeyboardEnabled?(false)
        lockoutTimer?.invalidate()
        updateLockoutState(until: until)
        let timer = Timer(timeInterval: 1.0, repeats: true) { [weak self] _ in
            self?.updateLockoutState(until: until)
        }
        timer.tolerance = 0.2
        RunLoop.main.add(timer, forMode: .common)
        lockoutTimer = timer
    }

    private func updateLockoutState(until: Date) {
        let remaining = Int(ceil(until.timeIntervalSinceNow))
        if remaining <= 0 {
            exitLockout(notify: true)
        } else {
            didUpdateState?(.lockout(remainingSeconds: remaining))
        }
    }

    private func exitLockout(notify: Bool) {
        lockoutUntil = nil
        lockoutTimer?.invalidate()
        lockoutTimer = nil
        didUpdateKeyboardEnabled?(true)
        didUpdateState?(.idle)
        if notify { didEndLockout?() }
    }
}

final class PassphraseInputViewController: UIViewController, UITextFieldDelegate {
    private let viewModel: PassphraseInputViewModel
    private let titleLabel = UILabel()
    private let reasonLabel = UILabel()
    private let textField = UITextField()
    private let statusLabel = UILabel()
    private let submitButton = UIButton(type: .system)
    private var cancellables = Set<AnyCancellable>()

    init(viewModel: PassphraseInputViewModel) {
        self.viewModel = viewModel
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .Background.page
        setupViews()
        setupLayout()
        viewModel.didUpdateState = { [weak self] state in
            self?.render(state)
        }
        NotificationCenter.default
            .publisher(for: UIApplication.willResignActiveNotification)
            .sink { [weak self] _ in
                self?.textField.text = ""
            }
            .store(in: &cancellables)
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        viewModel.viewWillAppear()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        textField.becomeFirstResponder()
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        textField.text = ""
        viewModel.viewDidDisappear()
    }

    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        submit()
        return false
    }

    @objc private func submit() {
        viewModel.submit(textField.text ?? "")
    }
}

private extension PassphraseInputViewController {
    func setupViews() {
        titleLabel.text = viewModel.title
        titleLabel.font = .systemFont(ofSize: 24, weight: .bold)
        titleLabel.textColor = .Text.primary
        titleLabel.textAlignment = .center
        titleLabel.numberOfLines = 0

        reasonLabel.text = viewModel.reason
        reasonLabel.isHidden = viewModel.reason == nil
        reasonLabel.font = .systemFont(ofSize: 15)
        reasonLabel.textColor = .Text.secondary
        reasonLabel.textAlignment = .center
        reasonLabel.numberOfLines = 0

        textField.isSecureTextEntry = true
        textField.autocorrectionType = .no
        textField.autocapitalizationType = .none
        textField.spellCheckingType = .no
        textField.smartQuotesType = .no
        textField.smartDashesType = .no
        textField.textContentType = .oneTimeCode
        textField.returnKeyType = .go
        textField.enablesReturnKeyAutomatically = true
        textField.keyboardType = .default
        textField.placeholder = VaultText.tr("Пароль", "Password")
        textField.textColor = .Text.primary
        textField.backgroundColor = .Background.content
        textField.layer.cornerRadius = 16
        textField.leftView = UIView(frame: CGRect(x: 0, y: 0, width: 16, height: 1))
        textField.leftViewMode = .always
        textField.delegate = self

        statusLabel.font = .systemFont(ofSize: 14)
        statusLabel.textColor = .systemRed
        statusLabel.textAlignment = .center
        statusLabel.numberOfLines = 0

        submitButton.setTitle(VaultText.tr("Продолжить", "Continue"), for: .normal)
        submitButton.setTitleColor(.white, for: .normal)
        submitButton.titleLabel?.font = .systemFont(ofSize: 17, weight: .semibold)
        submitButton.backgroundColor = .Accent.blue
        submitButton.layer.cornerRadius = 16
        submitButton.addTarget(self, action: #selector(submit), for: .touchUpInside)
    }

    func setupLayout() {
        let stack = UIStackView(arrangedSubviews: [titleLabel, reasonLabel, textField, statusLabel])
        stack.axis = .vertical
        stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false
        submitButton.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        view.addSubview(submitButton)

        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 48),
            stack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -24),
            textField.heightAnchor.constraint(equalToConstant: 52),

            submitButton.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 24),
            submitButton.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -24),
            submitButton.heightAnchor.constraint(equalToConstant: 52),
            submitButton.bottomAnchor.constraint(equalTo: view.keyboardLayoutGuide.topAnchor, constant: -16),
        ])
    }

    func setInputEnabled(_ isEnabled: Bool) {
        textField.isEnabled = isEnabled
        submitButton.isEnabled = isEnabled
        submitButton.alpha = isEnabled ? 1 : 0.4
    }

    func render(_ state: PassphraseInputViewModel.State) {
        switch state {
        case .idle:
            statusLabel.text = nil
            setInputEnabled(true)
            textField.text = ""
        case .checking:
            statusLabel.textColor = .Text.secondary
            statusLabel.text = VaultText.tr("Проверка…", "Checking…")
            setInputEnabled(false)
        case let .tooShort(minLength):
            statusLabel.textColor = .systemRed
            statusLabel.text = VaultText.tr("Минимум \(minLength) символов", "At least \(minLength) characters")
            setInputEnabled(true)
        case let .failed(attemptsLeft):
            statusLabel.textColor = .systemRed
            var text = VaultText.tr("Неверный пароль", "Wrong password")
            if let attemptsLeft {
                text += VaultText.tr(". Осталось попыток: \(attemptsLeft)", ". Attempts left: \(attemptsLeft)")
            }
            statusLabel.text = text
            setInputEnabled(true)
            textField.text = ""
            textField.becomeFirstResponder()
        case let .lockout(seconds):
            statusLabel.textColor = .systemRed
            statusLabel.text = VaultText.tr("Повторите через \(seconds) с", "Try again in \(seconds) s")
            setInputEnabled(false)
            textField.text = ""
        }
    }
}

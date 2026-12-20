import Foundation
import UIKit

struct PasscodeInputAssembly {
    private init() {}
    static func module(title: String, reason: String? = nil, lockoutUntil: Date? = nil, minLength: Int = 0)
        -> (viewController: UIViewController, output: PasscodeInputModuleOutput, input: PasscodeInputModuleInput)
    {
        if SecureVaultConfig.usesPassphrase {
            let passphraseViewModel = PassphraseInputViewModel(
                title: title,
                reason: reason,
                minLength: minLength,
                initialLockoutUntil: lockoutUntil
            )
            let passphraseViewController = PassphraseInputViewController(viewModel: passphraseViewModel)
            return (passphraseViewController, passphraseViewModel, passphraseViewModel)
        }
        let viewModel = PasscodeInputViewModelImplementation(title: title, reason: reason, initialLockoutUntil: lockoutUntil)
        let viewController = PasscodeInputViewController(viewModel: viewModel)
        return (viewController, viewModel, viewModel)
    }
}

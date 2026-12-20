import SnapKit
import TKUIKit
import UIKit

final class PasscodeView: UIView {
    let keyboardView = TKKeyboardView()
    let topContainer = UIView()

    override init(frame: CGRect) {
        super.init(frame: frame)
        setup()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }
}

private extension PasscodeView {
    func setup() {
        backgroundColor = .Background.page

        addSubview(topContainer)
        addSubview(keyboardView)

        keyboardView.snp.makeConstraints { make in
            make.bottom.equalTo(safeAreaLayoutGuide).inset(16)
            make.left.right.equalTo(self).inset(16)
        }

        if SecureVaultConfig.usesPassphrase {
            // Passphrase mode: no digit keypad; the system keyboard is used instead.
            keyboardView.isHidden = true
            topContainer.snp.makeConstraints { make in
                make.top.equalTo(safeAreaLayoutGuide)
                make.left.right.bottom.equalTo(self)
            }
        } else {
            topContainer.snp.makeConstraints { make in
                make.top.equalTo(safeAreaLayoutGuide)
                make.left.right.equalTo(self)
                make.bottom.equalTo(keyboardView.snp.top)
            }
        }
    }
}

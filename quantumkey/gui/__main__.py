"""Run the desktop authenticator: python -m quantumkey.gui"""

import sys

from PySide6.QtWidgets import QApplication

from quantumkey.gui.window import AuthenticatorWindow


def main() -> int:
    app = QApplication(sys.argv)
    window = AuthenticatorWindow()
    window.resize(720, 760)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())

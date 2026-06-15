import sys
from PyQt5.QtWidgets import QApplication, QMainWindow, QMessageBox
from ui.rsa import Ui_MainWindow
import requests

class MyApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.ui = Ui_MainWindow()
        self.ui.setupUi(self)
        self.ui.btn_gen_keys.clicked.connect(self.call_api_gen_keys)
        self.ui.btn_encrypt.clicked.connect(self.call_api_encrypt)
        self.ui.btn_decrypt.clicked.connect(self.call_api_decrypt)
        self.ui.btn_sign.clicked.connect(self.call_api_sign)
        self.ui.btn_verify.clicked.connect(self.call_api_verify)

    def handle_api_error(self, response):
        try:
            error_msg = response.json().get("error", "Unknown API error")
        except Exception:
            error_msg = f"HTTP {response.status_code}"
        QMessageBox.critical(self, "API Error", f"Operation failed:\n{error_msg}")

    def handle_connection_error(self, e):
        QMessageBox.critical(self, "Connection Error", 
                             "Could not connect to the API server.\n\n"
                             "Please ensure that the backend server (api.py) is running on http://127.0.0.1:5000\n\n"
                             f"Details: {e}")

    def call_api_gen_keys(self):
        url = "http://127.0.0.1:5000/api/rsa/generate_keys"
        try:
            response = requests.get(url)
            if response.status_code == 200:
                data = response.json()
                msg = QMessageBox()
                msg.setIcon(QMessageBox.Information)
                msg.setText(data.get("message", "Keys generated"))
                msg.exec_()
            else:
                self.handle_api_error(response)
        except requests.exceptions.RequestException as e:
            self.handle_connection_error(e)

    def call_api_encrypt(self):
        message = self.ui.y_plain_text.toPlainText().strip()
        if not message:
            QMessageBox.warning(self, "Warning", "Please enter a message!")
            return
        url = "http://127.0.0.1:5000/api/rsa/encrypt"
        payload = {
            "message": message,
            "key_type": "public"
        }
        try:
            response = requests.post(url, json=payload)
            if response.status_code == 200:
                data = response.json()
                self.ui.txt_cipher_text.setText(data.get("encrypted_message", ""))
                msg = QMessageBox()
                msg.setIcon(QMessageBox.Information)
                msg.setText("Encrypted Successfully")
                msg.exec_()
            else:
                self.handle_api_error(response)
        except requests.exceptions.RequestException as e:
            self.handle_connection_error(e)

    def call_api_decrypt(self):
        ciphertext = self.ui.txt_cipher_text.toPlainText().strip()
        if not ciphertext:
            QMessageBox.warning(self, "Warning", "Please enter ciphertext!")
            return
        url = "http://127.0.0.1:5000/api/rsa/decrypt"
        payload = {
            "ciphertext": ciphertext,
            "key_type": "private"
        }
        try:
            response = requests.post(url, json=payload)
            if response.status_code == 200:
                data = response.json()
                self.ui.y_plain_text.setText(data.get("decrypted_message", ""))
                msg = QMessageBox()
                msg.setIcon(QMessageBox.Information)
                msg.setText("Decrypted Successfully")
                msg.exec_()
            else:
                self.handle_api_error(response)
        except requests.exceptions.RequestException as e:
            self.handle_connection_error(e)

    def call_api_sign(self):
        message = self.ui.txt_info.toPlainText().strip()
        if not message:
            QMessageBox.warning(self, "Warning", "Please enter a message to sign!")
            return
        url = "http://127.0.0.1:5000/api/rsa/sign"
        payload = {"message": message}
        try:
            response = requests.post(url, json=payload)
            if response.status_code == 200:
                data = response.json()
                self.ui.txt_sign.setText(data.get("signature", ""))
                msg = QMessageBox()
                msg.setIcon(QMessageBox.Information)
                msg.setText("Signed Successfully")
                msg.exec_()
            else:
                self.handle_api_error(response)
        except requests.exceptions.RequestException as e:
            self.handle_connection_error(e)

    def call_api_verify(self):
        message = self.ui.txt_info.toPlainText().strip()
        signature = self.ui.txt_sign.toPlainText().strip()
        if not message or not signature:
            QMessageBox.warning(self, "Warning", "Please enter message and signature!")
            return
        url = "http://127.0.0.1:5000/api/rsa/verify"
        payload = {
            "message": message,
            "signature": signature
        }
        try:
            response = requests.post(url, json=payload)
            if response.status_code == 200:
                data = response.json()
                msg = QMessageBox()
                msg.setIcon(QMessageBox.Information)
                if data.get("is_verified"):
                    msg.setText("Verified Successfully")
                else:
                    msg.setText("Verified Fail")
                    msg.setIcon(QMessageBox.Warning)
                msg.exec_()
            else:
                self.handle_api_error(response)
        except requests.exceptions.RequestException as e:
            self.handle_connection_error(e)

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MyApp()
    window.show()
    sys.exit(app.exec_())

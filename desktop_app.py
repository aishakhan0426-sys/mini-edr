import threading
import time
import webview
from app import app  # Imports your existing Flask app

def start_flask():
    # use_reloader=False is required when running Flask in a thread
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)

if __name__ == "__main__":
    flask_thread = threading.Thread(target=start_flask, daemon=True)
    flask_thread.start()
    time.sleep(1)  # Give Flask a moment to boot

    webview.create_window(
        title="Mini-EDR",
        url="http://127.0.0.1:5000",
        width=1280,
        height=800,
        min_size=(960, 600),
    )
    webview.start()
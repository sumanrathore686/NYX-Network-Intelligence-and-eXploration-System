import json
import msvcrt
import os
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


API_BASE_URL = os.getenv("NYX_API_URL", "http://127.0.0.1:8000")
EXPRESSIONS = {
    "1": "IDLE",
    "2": "CURIOUS",
    "3": "FOCUSED",
    "4": "SLEEPY",
    "5": "WAKE",
    "6": "ALERT",
    "7": "HAPPY",
}


def send_command(path, payload):
    request = Request(
        f"{API_BASE_URL}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=2) as response:
        response.read()


def main():
    print("NYX keyboard controller (commands go through the FastAPI backend)")
    print("UP/DOWN : Move the selected website view")
    print("ENTER   : Open the selected view")
    print("BACKSPACE: Return to Overview")
    print("1-7     : Send IDLE, CURIOUS, FOCUSED, SLEEPY, WAKE, ALERT, HAPPY")
    print("Q       : Quit")

    while True:
        if not msvcrt.kbhit():
            time.sleep(0.02)
            continue

        key = msvcrt.getch()
        try:
            if key in (b"\x00", b"\xe0"):
                arrow = msvcrt.getch()
                button = {"H": "UP", "P": "DOWN"}.get(arrow.decode(errors="ignore"))
                if button:
                    send_command("/api/oled/button", {"button": button})
                    print(button)
                continue

            key = key.decode(errors="ignore").lower()
            if key == "q":
                print("NYX keyboard controller stopped.")
                return
            button = {"\r": "SELECT", "\x08": "BACK"}.get(key)
            if button:
                send_command("/api/oled/button", {"button": button})
                print(button)
            elif key in EXPRESSIONS:
                expression = EXPRESSIONS[key]
                send_command("/api/oled/expression", {"expression": expression})
                print(f"Expression: {expression}")
        except (HTTPError, URLError, TimeoutError, OSError) as exc:
            print(f"Backend command failed: {exc}")


if __name__ == "__main__":
    main()

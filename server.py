"""
server.py - Relay server (Person 1)

The server only:
  * stores each user's PUBLIC key and shares it with others,
  * forwards encrypted messages to the right person.
It never has any private key, so it can never read a message.
Every message it relays is printed, so the demo can show it is gibberish.

Run:    python server.py
        python server.py --tamper   (demo: server flips a bit in every message;
                                     receivers will reject them)
"""

import argparse
import logging
import socket
from datetime import datetime

from flask import Flask, request
from flask_socketio import SocketIO, emit

app = Flask(__name__)
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")

users = {}      # username -> {"sid": ..., "public_key": ...}
TAMPER = False


def log(text):
    print(f"[{datetime.now():%H:%M:%S}] {text}", flush=True)


def broadcast_user_list():
    directory = {name: info["public_key"] for name, info in users.items()}
    socketio.emit("user_list", directory)


@socketio.on("register")
def on_register(data):
    username = str(data.get("username", "")).strip()
    public_key = str(data.get("public_key", ""))
    if not username or not public_key:
        emit("error", {"message": "Username and public key are required."})
        return
    if username in users and users[username]["sid"] != request.sid:
        emit("error", {"message": f"The name '{username}' is already online."})
        return
    users[username] = {"sid": request.sid, "public_key": public_key}
    log(f"REGISTER  {username:<10} public key = {public_key}")
    emit("registered", {"username": username})
    broadcast_user_list()


@socketio.on("message")
def on_message(data):
    sender = next((n for n, i in users.items() if i["sid"] == request.sid), None)
    recipient = data.get("to")
    if sender is None:
        emit("error", {"message": "Register first."})
        return
    if recipient not in users:
        emit("error", {"message": f"{recipient} is not online."})
        return

    ciphertext = data.get("ciphertext", "")
    group = bool(data.get("group", False))
    # One log call per message, so lines from parallel messages don't mix.
    log(f"RELAY     {sender} -> {recipient}" + ("   (group copy)" if group else "")
        + f"\n           nonce      = {data.get('nonce')}"
        + f"\n           ciphertext = {ciphertext}")

    if TAMPER and ciphertext:
        # Flip one character, as an attacker in the middle might.
        flipped = "A" if ciphertext[0] != "A" else "B"
        ciphertext = flipped + ciphertext[1:]
        log("          !! TAMPERED with the ciphertext before forwarding")

    socketio.emit(
        "message",
        {"from": sender, "to": recipient, "group": group,
         "nonce": data.get("nonce"), "ciphertext": ciphertext},
        to=users[recipient]["sid"],
    )


@socketio.on("disconnect")
def on_disconnect(*args):
    gone = [n for n, i in users.items() if i["sid"] == request.sid]
    for name in gone:
        del users[name]
        log(f"LEAVE     {name}")
    if gone:
        broadcast_user_list()


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))   # no data is sent; just picks the Wi-Fi interface
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="E2E messenger relay server")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--tamper", action="store_true",
                        help="demo mode: modify every message to show AES-GCM catches it")
    args = parser.parse_args()
    TAMPER = args.tamper
    logging.getLogger("werkzeug").setLevel(logging.ERROR)  # keep the demo log clean

    print("=" * 60)
    print(" E2E Messenger relay server")
    print(f" Clients on the same Wi-Fi connect to:  {local_ip()}:{args.port}")
    if TAMPER:
        print(" TAMPER MODE ON: messages will be modified in transit")
    print("=" * 60, flush=True)
    socketio.run(app, host="0.0.0.0", port=args.port, allow_unsafe_werkzeug=True)

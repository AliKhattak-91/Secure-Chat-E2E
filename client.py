"""
client.py - Chat app (Person 2)

Run:  python client.py
Enter the server address shown by server.py (e.g. 192.168.1.5:5000)
and a username, then pick a person from the list and chat.

Flow for every message:
  type text -> derive shared key (X25519 + HKDF) -> AES-GCM encrypt
  -> send ciphertext to server -> server forwards -> receiver decrypts

Group chat: the message is encrypted once per member, each copy with the
key shared with that member, and sent as separate ciphertexts.
"""

import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk

import socketio

import crypto_utils as cu

GROUP = "#group"          # special conversation id for the group chat
GROUP_LABEL = "👥 Group (everyone online)"


class ChatApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Chat E2E")
        self.root.geometry("820x540")
        self.root.minsize(640, 420)

        self.sio = socketio.Client(reconnection=False)
        self.events = queue.Queue()      # socket thread -> Tkinter thread
        self.username = None
        self.private_key = None
        self.directory = {}              # username -> public key (base64)
        self.shared_keys = {}            # username -> (public key used, AES key)
        self.history = {}                # username -> list of (tag, text)
        self.unread = set()
        self.peer = None                 # who we are chatting with now

        self._register_socket_handlers()
        self._build_login()
        self.root.after(100, self._process_events)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------ UI: login
    def _build_login(self):
        self.login = ttk.Frame(self.root, padding=30)
        self.login.pack(expand=True)
        ttk.Label(self.login, text="Secure Chat (End-to-End Encrypted)",
                  font=("Segoe UI", 16, "bold")).grid(row=0, column=0, columnspan=2, pady=(0, 20))
        ttk.Label(self.login, text="Server address:").grid(row=1, column=0, sticky="e", pady=5)
        self.server_var = tk.StringVar(value="127.0.0.1:5000")
        ttk.Entry(self.login, textvariable=self.server_var, width=28).grid(row=1, column=1, pady=5)
        ttk.Label(self.login, text="Your name:").grid(row=2, column=0, sticky="e", pady=5)
        self.name_var = tk.StringVar()
        name_entry = ttk.Entry(self.login, textvariable=self.name_var, width=28)
        name_entry.grid(row=2, column=1, pady=5)
        name_entry.focus()
        name_entry.bind("<Return>", lambda e: self._connect())
        self.connect_btn = ttk.Button(self.login, text="Connect", command=self._connect)
        self.connect_btn.grid(row=3, column=0, columnspan=2, pady=15)
        self.login_status = ttk.Label(self.login, text="", foreground="red")
        self.login_status.grid(row=4, column=0, columnspan=2)

    def _connect(self):
        name = self.name_var.get().strip()
        server = self.server_var.get().strip()
        if not name or not name.isalnum():
            self.login_status.config(text="Use a name with letters and digits only.")
            return
        self.username = name
        # Private key is created (or loaded) locally and never sent anywhere.
        self.private_key = cu.load_or_create_private_key(name)
        self.connect_btn.config(state="disabled")
        self.login_status.config(text="Connecting...", foreground="gray")
        url = server if server.startswith("http") else f"http://{server}"

        def worker():
            try:
                self.sio.connect(url, wait_timeout=5)
                self.sio.emit("register", {
                    "username": name,
                    "public_key": cu.public_key_to_b64(self.private_key),
                })
            except Exception as e:
                self.events.put(("connect_failed", str(e)))
        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------ UI: chat
    def _build_chat(self):
        self.login.destroy()
        my_fp = cu.fingerprint(cu.public_key_to_b64(self.private_key))
        self.root.title(f"Secure Chat E2E - {self.username}")

        top = ttk.Frame(self.root, padding=(10, 8))
        top.pack(fill="x")
        ttk.Label(top, text=f"Logged in as {self.username}",
                  font=("Segoe UI", 11, "bold")).pack(side="left")
        ttk.Label(top, text=f"   Your fingerprint: {my_fp}",
                  font=("Consolas", 9)).pack(side="left")

        body = ttk.Frame(self.root, padding=(10, 0, 10, 10))
        body.pack(fill="both", expand=True)

        left = ttk.Frame(body)
        left.pack(side="left", fill="y")
        ttk.Label(left, text="Online users").pack(anchor="w")
        self.user_list = tk.Listbox(left, width=22, exportselection=False,
                                    font=("Segoe UI", 10))
        self.user_list.pack(fill="y", expand=True, pady=(2, 0))
        self.user_list.bind("<<ListboxSelect>>", self._on_select_user)

        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True, padx=(10, 0))
        self.peer_label = ttk.Label(right, text="Select a user to start chatting",
                                    font=("Segoe UI", 11, "bold"))
        self.peer_label.pack(anchor="w")
        self.peer_fp_label = ttk.Label(right, text="", font=("Consolas", 9))
        self.peer_fp_label.pack(anchor="w")

        self.chat = tk.Text(right, state="disabled", wrap="word",
                            font=("Segoe UI", 10), padx=8, pady=8)
        self.chat.pack(fill="both", expand=True, pady=5)
        self.chat.tag_config("me", foreground="#0b5394")
        self.chat.tag_config("them", foreground="#274e13")
        self.chat.tag_config("cipher", foreground="#999999", font=("Consolas", 8))
        self.chat.tag_config("error", foreground="#cc0000", font=("Segoe UI", 10, "bold"))
        self.chat.tag_config("info", foreground="#666666", font=("Segoe UI", 9, "italic"))

        bottom = ttk.Frame(right)
        bottom.pack(fill="x")
        self.msg_var = tk.StringVar()
        self.msg_entry = ttk.Entry(bottom, textvariable=self.msg_var)
        self.msg_entry.pack(side="left", fill="x", expand=True)
        self.msg_entry.bind("<Return>", lambda e: self._send())
        ttk.Button(bottom, text="Send", command=self._send).pack(side="left", padx=(5, 0))

        self.show_cipher = tk.BooleanVar(value=True)
        ttk.Checkbutton(right, text="Show encrypted data (what the server sees)",
                        variable=self.show_cipher,
                        command=self._redraw_chat).pack(anchor="w", pady=(5, 0))

    # ------------------------------------------------------------ crypto glue
    def _key_for(self, peer):
        """Shared AES key with `peer`, derived once and cached.
        Re-derived (with a warning) if the peer's public key changes."""
        pub = self.directory.get(peer)
        if pub is None:
            return None
        cached = self.shared_keys.get(peer)
        if cached and cached[0] == pub:
            return cached[1]
        if cached:
            self._add(peer, "error", f"WARNING: {peer}'s public key has CHANGED. "
                                     "Verify their fingerprint before trusting them.")
        key = cu.derive_shared_key(self.private_key, pub, self.username, peer)
        self.shared_keys[peer] = (pub, key)
        return key

    def _send(self):
        text = self.msg_var.get().strip()
        if not text or not self.peer:
            return
        if self.peer == GROUP:
            self._send_group(text)
            return
        key = self._key_for(self.peer)
        if key is None:
            messagebox.showwarning("Offline", f"{self.peer} is not online.")
            return
        box = cu.encrypt_message(key, text, self.username, self.peer)
        self.sio.emit("message", {"to": self.peer, **box})
        self._add(self.peer, "me", f"You: {text}")
        self._add(self.peer, "cipher", f"   sent ciphertext: {box['ciphertext']}")
        self.msg_var.set("")

    def _send_group(self, text):
        members = [n for n in self.directory if n != self.username]
        if not members:
            messagebox.showinfo("Group", "Nobody else is online yet.")
            return
        self._add(GROUP, "me", f"You: {text}")
        # Client-side fan-out: one separately encrypted copy per member.
        for member in sorted(members):
            key = self._key_for(member)
            box = cu.encrypt_message(key, text, self.username, member, group=True)
            self.sio.emit("message", {"to": member, "group": True, **box})
            self._add(GROUP, "cipher", f"   copy for {member}: {box['ciphertext']}")
        self.msg_var.set("")

    def _receive(self, data):
        if data.get("group"):
            self._receive_group(data)
            return
        sender = data["from"]
        self.history.setdefault(sender, [])
        self._add(sender, "cipher", f"   received ciphertext: {data['ciphertext']}")
        key = self._key_for(sender)
        if key is None:
            self._add(sender, "error", "Cannot decrypt: no public key for sender.")
            return
        try:
            text = cu.decrypt_message(key, data["nonce"], data["ciphertext"],
                                      sender, self.username)
            self._add(sender, "them", f"{sender}: {text}")
        except ValueError as e:
            self._add(sender, "error", f"REJECTED message from {sender}: {e}")
        if sender != self.peer:
            self.unread.add(sender)
            self._refresh_user_list()

    def _receive_group(self, data):
        sender = data["from"]
        self._add(GROUP, "cipher", f"   received ciphertext from {sender}: {data['ciphertext']}")
        key = self._key_for(sender)
        if key is None:
            self._add(GROUP, "error", "Cannot decrypt: no public key for sender.")
            return
        try:
            text = cu.decrypt_message(key, data["nonce"], data["ciphertext"],
                                      sender, self.username, group=True)
            self._add(GROUP, "them", f"{sender}: {text}")
        except ValueError as e:
            self._add(GROUP, "error", f"REJECTED group message from {sender}: {e}")
        if self.peer != GROUP:
            self.unread.add(GROUP)
            self._refresh_user_list()

    # ------------------------------------------------------------ chat display
    def _add(self, peer, tag, text):
        self.history.setdefault(peer, []).append((tag, text))
        if peer == self.peer:
            self._write_line(tag, text)

    def _write_line(self, tag, text):
        if tag == "cipher" and not self.show_cipher.get():
            return
        self.chat.config(state="normal")
        self.chat.insert("end", text + "\n", tag)
        self.chat.config(state="disabled")
        self.chat.see("end")

    def _redraw_chat(self):
        self.chat.config(state="normal")
        self.chat.delete("1.0", "end")
        self.chat.config(state="disabled")
        for tag, text in self.history.get(self.peer, []):
            self._write_line(tag, text)

    def _refresh_user_list(self):
        self.user_names = [GROUP] + sorted(n for n in self.directory if n != self.username)
        self.user_list.delete(0, "end")
        for i, name in enumerate(self.user_names):
            label = GROUP_LABEL if name == GROUP else name
            self.user_list.insert("end", ("● " if name in self.unread else "   ") + label)
            if name == self.peer:
                self.user_list.selection_set(i)

    def _on_select_user(self, _event):
        sel = self.user_list.curselection()
        if not sel:
            return
        self.peer = self.user_names[sel[0]]
        self.unread.discard(self.peer)
        self._refresh_user_list()
        if self.peer == GROUP:
            self.peer_label.config(text="Group chat  (end-to-end encrypted)")
            self.peer_fp_label.config(
                text="Each message is encrypted separately for every member.")
        else:
            self.peer_label.config(text=f"Chat with {self.peer}  (end-to-end encrypted)")
            self.peer_fp_label.config(
                text=f"{self.peer}'s fingerprint: {cu.fingerprint(self.directory[self.peer])}")
        self._redraw_chat()
        self.msg_entry.focus()

    # ------------------------------------------------------------ socket events
    def _register_socket_handlers(self):
        # These run on the socket's thread, so they only queue events.
        self.sio.on("registered", lambda d: self.events.put(("registered", d)))
        self.sio.on("user_list", lambda d: self.events.put(("user_list", d)))
        self.sio.on("message", lambda d: self.events.put(("message", d)))
        self.sio.on("error", lambda d: self.events.put(("error", d)))
        self.sio.on("disconnect", lambda *a: self.events.put(("disconnected", None)))

    def _process_events(self):
        """Runs on the Tkinter thread every 100 ms (Tkinter is not thread-safe)."""
        while not self.events.empty():
            kind, data = self.events.get()
            if kind == "connect_failed":
                self.connect_btn.config(state="normal")
                self.login_status.config(text=f"Could not connect: {data}", foreground="red")
            elif kind == "registered":
                self._build_chat()
            elif kind == "user_list":
                self.directory = data
                if hasattr(self, "user_list"):
                    self._refresh_user_list()
                    if self.peer and self.peer != GROUP and self.peer not in self.directory:
                        self._add(self.peer, "info", f"{self.peer} went offline.")
            elif kind == "message":
                self._receive(data)
            elif kind == "error":
                if hasattr(self, "login") and self.login.winfo_exists():
                    self.connect_btn.config(state="normal")
                    self.login_status.config(text=data["message"], foreground="red")
                    self.sio.disconnect()
                else:
                    messagebox.showerror("Server", data["message"])
            elif kind == "disconnected" and hasattr(self, "chat"):
                self._add(self.peer, "error", "Disconnected from server.")
        self.root.after(100, self._process_events)

    def _on_close(self):
        try:
            self.sio.disconnect()
        finally:
            self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    ChatApp(root)
    root.mainloop()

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

Emojis are ordinary Unicode text, so they are encrypted like any message.
A sticker is a text message with a hidden marker in front of it. The marker
is inside the encrypted part, so the server cannot tell a sticker from text.
"""

import os
import queue
import threading
import tkinter as tk
from datetime import datetime
from tkinter import font as tkfont
from tkinter import messagebox, ttk

import socketio

import crypto_utils as cu

GROUP = "#group"          # special conversation id for the group chat
GROUP_LABEL = "Group chat"

# ---------------------------------------------------------------- theme
BG = "#0f1117"            # window background
PANEL = "#171a23"         # sidebar / header
PANEL_2 = "#1f2330"       # inputs, hover
BORDER = "#2a2f3d"
TEXT = "#e6e8ef"
MUTED = "#8a90a2"
ACCENT = "#4f7cff"        # my bubbles, buttons
THEM = "#262b38"          # their bubbles
OK = "#3ecf8e"
DANGER = "#ff5c6c"
CIPHER = "#5b6275"

FONT = "Segoe UI"
MONO = "Consolas"

# A few colours for sender names in the group chat
NAME_COLOURS = ["#ffb86c", "#8be9fd", "#50fa7b", "#ff79c6", "#bd93f9", "#f1fa8c"]


EMOJIS = ("😀 😃 😄 😁 😆 😅 😂 🤣 😊 😇 🙂 😉 😍 🥰 😘 😎 🤓 🤔 🤨 😐 "
          "😴 😢 😭 😡 🤯 😱 🥳 🤗 🙄 😬 👍 👎 👏 🙌 🙏 💪 👋 🤝 ✌ 👀 "
          "❤ 💔 🔥 ✨ 🎉 💯 ✅ ❌ ⚠ 🔒 🔑 🛡 💻 📱 ☕ 🍕 🚀 ⭐ 🌙 😺").split()

# (emoji, caption) - sent as one big sticker
STICKERS = [
    ("👍", "Got it!"), ("😂", "LOL"), ("🎉", "Let's go!"), ("❤", "Love it"),
    ("🔒", "Encrypted!"), ("🤔", "Hmm..."), ("😴", "Sleepy"), ("☕", "Coffee break"),
    ("🚀", "Ship it!"), ("🙏", "Thank you"), ("😱", "Whaaat"), ("👋", "Bye!"),
]
STICKER_MARK = "\x1fSTICKER:"   # invisible control character + tag


# Colour emoji pictures (Twemoji, CC-BY 4.0), because Tkinter on Windows can
# only draw emoji characters in one flat colour.
EMOJI_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "emoji")
_emoji_cache = {}


def emoji_file(emo):
    name = "-".join(f"{ord(c):x}" for c in emo if ord(c) != 0xFE0F)
    path = os.path.join(EMOJI_DIR, name + ".png")
    return path if os.path.exists(path) else None


def emoji_image(emo, size):
    """Colour picture of an emoji. size: 24, 36 or 72 pixels. None if missing."""
    key = (emo, size)
    if key not in _emoji_cache:
        path = emoji_file(emo)
        if path is None:
            _emoji_cache[key] = None
        else:
            img = tk.PhotoImage(file=path)          # pictures are 72x72
            if size != 72:
                img = img.subsample(72 // size)
            _emoji_cache[key] = img
    return _emoji_cache[key]


def split_emojis(text):
    """Split text into ("text", str) and ("emoji", str) pieces.
    Text pieces are single words with their trailing space."""
    pieces, word = [], ""
    i = 0
    while i < len(text):
        ch = text[i]
        if emoji_file(ch):
            if word:
                pieces.append(("text", word))
                word = ""
            pieces.append(("emoji", ch))
            i += 1
            if i < len(text) and text[i] == "\ufe0f":   # skip variation selector
                i += 1
            continue
        word += ch
        if ch == " ":
            pieces.append(("text", word))
            word = ""
        i += 1
    if word:
        pieces.append(("text", word))
    return pieces


def make_sticker(emoji, caption):
    return f"{STICKER_MARK}{emoji}|{caption}"


def parse_sticker(text):
    """Return (emoji, caption) if text is a sticker, else None."""
    if not text.startswith(STICKER_MARK):
        return None
    emoji, _, caption = text[len(STICKER_MARK):].partition("|")
    return emoji, caption


def name_colour(name):
    return NAME_COLOURS[sum(map(ord, name)) % len(NAME_COLOURS)]


def now():
    return datetime.now().strftime("%H:%M")


class ChatApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Chat E2E")
        self.root.geometry("980x640")
        self.root.minsize(760, 480)
        self.root.configure(bg=BG)

        self.sio = socketio.Client(reconnection=False)
        self.events = queue.Queue()      # socket thread -> Tkinter thread
        self.username = None
        self.private_key = None
        self.server_url = ""
        self.directory = {}              # username -> public key (base64)
        self.shared_keys = {}            # username -> (public key used, AES key)
        self.history = {}                # conversation -> list of entries
        self.unread = set()
        self.peer = None                 # conversation shown now
        self.user_names = []
        self.bubbles = []                # bubble labels shown now (for re-wrapping)

        self._register_socket_handlers()
        self._build_login()
        self.root.after(100, self._process_events)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------ small widget helpers
    def _entry(self, parent, var, width=30):
        frame = tk.Frame(parent, bg=PANEL_2, highlightthickness=1,
                         highlightbackground=BORDER, highlightcolor=ACCENT)
        entry = tk.Entry(frame, textvariable=var, width=width, bg=PANEL_2, fg=TEXT,
                         insertbackground=TEXT, relief="flat", font=(FONT, 11),
                         highlightthickness=0, borderwidth=0)
        entry.pack(fill="x", padx=10, pady=8)
        return frame, entry

    def _button(self, parent, text, command, bg=ACCENT):
        btn = tk.Button(parent, text=text, command=command, bg=bg, fg="white",
                        activebackground="#3a63d8", activeforeground="white",
                        relief="flat", font=(FONT, 10, "bold"), cursor="hand2",
                        padx=18, pady=8, borderwidth=0, highlightthickness=0)
        return btn

    def _icon_button(self, parent, text, command):
        pic = emoji_image(text, 24)
        if pic is not None:
            return tk.Button(parent, image=pic, command=command, bg=PANEL_2,
                             activebackground=BORDER, relief="flat", cursor="hand2",
                             padx=10, borderwidth=0, highlightthickness=0)
        return tk.Button(parent, text=text, command=command, bg=PANEL_2, fg=TEXT,
                         activebackground=BORDER, activeforeground=TEXT, relief="flat",
                         font=(FONT, 14), cursor="hand2", padx=10, borderwidth=0,
                         highlightthickness=0)

    def _avatar(self, parent, name, size=36, bg=PANEL):
        c = tk.Canvas(parent, width=size, height=size, bg=bg, highlightthickness=0)
        colour = ACCENT if name == GROUP else name_colour(name)
        c.create_oval(1, 1, size - 1, size - 1, fill=colour, outline="")
        letter = "#" if name == GROUP else name[:1].upper()
        c.create_text(size / 2, size / 2, text=letter, fill="#10131a",
                      font=(FONT, int(size / 2.6), "bold"))
        return c

    # ------------------------------------------------------------ UI: login
    def _build_login(self):
        self.login = tk.Frame(self.root, bg=BG)
        self.login.pack(expand=True, fill="both")

        card = tk.Frame(self.login, bg=PANEL, padx=40, pady=34,
                        highlightthickness=1, highlightbackground=BORDER)
        card.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(card, text="🔒", bg=PANEL, fg=ACCENT, font=(FONT, 30)).pack()
        tk.Label(card, text="Secure Chat", bg=PANEL, fg=TEXT,
                 font=(FONT, 20, "bold")).pack(pady=(4, 0))
        tk.Label(card, text="End-to-end encrypted  ·  X25519 + AES-256-GCM",
                 bg=PANEL, fg=MUTED, font=(FONT, 9)).pack(pady=(2, 22))

        tk.Label(card, text="SERVER ADDRESS", bg=PANEL, fg=MUTED,
                 font=(FONT, 8, "bold")).pack(anchor="w")
        self.server_var = tk.StringVar(value="127.0.0.1:5000")
        f, _ = self._entry(card, self.server_var)
        f.pack(fill="x", pady=(4, 14))

        tk.Label(card, text="YOUR NAME", bg=PANEL, fg=MUTED,
                 font=(FONT, 8, "bold")).pack(anchor="w")
        self.name_var = tk.StringVar()
        f, name_entry = self._entry(card, self.name_var)
        f.pack(fill="x", pady=(4, 20))
        name_entry.focus()
        name_entry.bind("<Return>", lambda e: self._connect())

        self.connect_btn = self._button(card, "Connect", self._connect)
        self.connect_btn.pack(fill="x")
        self.login_status = tk.Label(card, text="", bg=PANEL, fg=DANGER,
                                     font=(FONT, 9), wraplength=300)
        self.login_status.pack(pady=(12, 0))
        tk.Label(card, text="Your private key never leaves this computer.",
                 bg=PANEL, fg=MUTED, font=(FONT, 8)).pack(pady=(6, 0))

    def _connect(self):
        name = self.name_var.get().strip()
        server = self.server_var.get().strip()
        if not name or not name.isalnum():
            self.login_status.config(text="Use a name with letters and digits only.", fg=DANGER)
            return
        self.username = name
        # Private key is created (or loaded) locally and never sent anywhere.
        self.private_key = cu.load_or_create_private_key(name)
        self.connect_btn.config(state="disabled", text="Connecting...")
        self.login_status.config(text="")
        url = server if server.startswith("http") else f"http://{server}"
        self.server_url = server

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

        main = tk.Frame(self.root, bg=BG)
        main.pack(fill="both", expand=True)

        # ---- sidebar
        side = tk.Frame(main, bg=PANEL, width=260)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)

        me = tk.Frame(side, bg=PANEL, padx=14, pady=14)
        me.pack(fill="x")
        self._avatar(me, self.username, 40).pack(side="left")
        info = tk.Frame(me, bg=PANEL, padx=10)
        info.pack(side="left", fill="x")
        tk.Label(info, text=self.username, bg=PANEL, fg=TEXT,
                 font=(FONT, 12, "bold")).pack(anchor="w")
        tk.Label(info, text="● online", bg=PANEL, fg=OK, font=(FONT, 8)).pack(anchor="w")

        tk.Label(side, text="YOUR FINGERPRINT", bg=PANEL, fg=MUTED,
                 font=(FONT, 7, "bold"), padx=14).pack(anchor="w")
        tk.Label(side, text=my_fp, bg=PANEL, fg=TEXT, font=(MONO, 8),
                 padx=14, wraplength=230, justify="left").pack(anchor="w", pady=(2, 12))
        tk.Frame(side, bg=BORDER, height=1).pack(fill="x")

        self.chats_label = tk.Label(side, text="CHATS", bg=PANEL, fg=MUTED,
                                    font=(FONT, 8, "bold"), padx=14, pady=10)
        self.chats_label.pack(anchor="w")
        self.user_list = tk.Listbox(
            side, bg=PANEL, fg=TEXT, font=(FONT, 11), borderwidth=0,
            highlightthickness=0, selectbackground=PANEL_2, selectforeground=TEXT,
            activestyle="none", exportselection=False)
        self.user_list.pack(fill="both", expand=True, padx=8)
        self.user_list.bind("<<ListboxSelect>>", self._on_select_user)

        # ---- conversation area
        conv = tk.Frame(main, bg=BG)
        conv.pack(side="left", fill="both", expand=True)

        header = tk.Frame(conv, bg=PANEL, padx=16, pady=10)
        header.pack(fill="x")
        self.header_avatar = tk.Frame(header, bg=PANEL)
        self.header_avatar.pack(side="left")
        titles = tk.Frame(header, bg=PANEL, padx=10)
        titles.pack(side="left", fill="x", expand=True)
        self.peer_label = tk.Label(titles, text="Select a chat", bg=PANEL, fg=TEXT,
                                   font=(FONT, 13, "bold"))
        self.peer_label.pack(anchor="w")
        self.peer_fp_label = tk.Label(titles, text="Pick someone on the left to start",
                                      bg=PANEL, fg=MUTED, font=(MONO, 8))
        self.peer_fp_label.pack(anchor="w")

        self.show_cipher = tk.BooleanVar(value=True)
        tk.Checkbutton(header, text="Show ciphertext", variable=self.show_cipher,
                       command=self._redraw_chat, bg=PANEL, fg=MUTED,
                       activebackground=PANEL, activeforeground=TEXT,
                       selectcolor=PANEL_2, font=(FONT, 9), borderwidth=0,
                       highlightthickness=0, cursor="hand2").pack(side="right")
        tk.Frame(conv, bg=BORDER, height=1).pack(fill="x")

        # status bar (bottom), input bar, then the chat fills the rest
        self.status = tk.Label(conv, bg=BG, fg=OK, font=(FONT, 8), anchor="w", padx=16,
                               text=f"🔒 End-to-end encrypted  ·  connected to {self.server_url}")
        self.status.pack(side="bottom", fill="x", pady=(0, 6))

        bar = tk.Frame(conv, bg=BG, padx=16, pady=10)
        bar.pack(side="bottom", fill="x")
        self.msg_var = tk.StringVar()
        f, self.msg_entry = self._entry(bar, self.msg_var)
        f.pack(side="left", fill="x", expand=True)
        self.msg_entry.bind("<Return>", lambda e: self._send())
        self._icon_button(bar, "😊", self._toggle_emoji_picker).pack(side="left", padx=(8, 0), fill="y")
        self._icon_button(bar, "🧩", self._toggle_sticker_picker).pack(side="left", padx=(6, 0), fill="y")
        self._button(bar, "Send ➤", self._send).pack(side="left", padx=(8, 0), fill="y")
        self.picker = None

        holder = tk.Frame(conv, bg=BG)
        holder.pack(fill="both", expand=True)
        scroll = ttk.Scrollbar(holder, orient="vertical")
        scroll.pack(side="right", fill="y")
        self.chat = tk.Text(holder, state="disabled", wrap="word", bg=BG, fg=TEXT,
                            font=(FONT, 11), padx=16, pady=12, relief="flat",
                            borderwidth=0, highlightthickness=0, cursor="arrow",
                            yscrollcommand=scroll.set)
        self.chat.pack(side="left", fill="both", expand=True)
        scroll.config(command=self.chat.yview)
        self.chat.bind("<Configure>", self._rewrap)
        # Scroll the chat with the mouse wheel wherever the pointer is.
        self.root.bind_all("<MouseWheel>",
                           lambda e: self.chat.yview_scroll(int(-e.delta / 120), "units"))
        self.root.bind_all("<Button-4>", lambda e: self.chat.yview_scroll(-2, "units"))
        self.root.bind_all("<Button-5>", lambda e: self.chat.yview_scroll(2, "units"))
        self.msg_font = tkfont.Font(family=FONT, size=11)
        self._setup_tags()
        self._show_placeholder()

    def _setup_tags(self):
        c = self.chat
        wide = 220   # empty space on the opposite side of a bubble
        c.tag_config("right", justify="right", rmargin=4, spacing3=2)
        c.tag_config("left", justify="left", lmargin1=4, spacing3=2)
        c.tag_config("me_meta", foreground=MUTED, justify="right", font=(FONT, 8),
                     rmargin=4, spacing1=8)
        c.tag_config("them_meta", foreground=MUTED, justify="left", font=(FONT, 8),
                     lmargin1=4, spacing1=8)
        c.tag_config("cipher_me", foreground=CIPHER, font=(MONO, 7), justify="right",
                     lmargin1=wide, lmargin2=wide, rmargin=4)
        c.tag_config("cipher_them", foreground=CIPHER, font=(MONO, 7), justify="left",
                     lmargin1=4, lmargin2=4, rmargin=wide)
        c.tag_config("error", foreground=DANGER, justify="center", font=(FONT, 9, "bold"),
                     spacing1=8, spacing3=4)
        c.tag_config("info", foreground=MUTED, justify="center", font=(FONT, 9, "italic"),
                     spacing1=8, spacing3=4)
        c.tag_config("placeholder", foreground=MUTED, justify="center", font=(FONT, 11),
                     spacing1=180)

    def _clear_chat(self):
        for b in self.bubbles:
            b.destroy()
        self.bubbles = []
        self.chat.config(state="normal")
        self.chat.delete("1.0", "end")
        self.chat.config(state="disabled")

    def _bubble_width(self):
        return max(200, int(self.chat.winfo_width() * 0.6))

    def _rewrap(self, _event=None):
        w = self._bubble_width()
        for b in self.bubbles:
            if isinstance(b, tk.Label):
                b.config(wraplength=w)
            elif hasattr(b, "rich_text"):
                self._layout_rich(b, w)

    def _bubble(self, text, mine):
        """A message bubble embedded in the Text widget. Bubbles that contain
        emojis are laid out word by word so emojis can be colour pictures."""
        if any(kind == "emoji" for kind, _ in split_emojis(text)):
            box = tk.Frame(self.chat, bg=ACCENT if mine else THEM, padx=12, pady=7)
            box.rich_text, box.mine, box.laid_out_width = text, mine, None
            self._layout_rich(box, self._bubble_width())
            self.bubbles.append(box)
            self.chat.window_create("end", window=box)
            self.chat.insert("end", "\n", "right" if mine else "left")
            self.chat.tag_add("right" if mine else "left", "end-3c", "end-1c")
            return
        lbl = tk.Label(self.chat, text=text, bg=ACCENT if mine else THEM,
                       fg="white" if mine else TEXT, font=(FONT, 11),
                       padx=12, pady=7, justify="left", wraplength=self._bubble_width())
        self.bubbles.append(lbl)
        self.chat.window_create("end", window=lbl)
        self.chat.insert("end", "\n", "right" if mine else "left")
        # the window itself also needs the alignment tag
        self.chat.tag_add("right" if mine else "left", "end-3c", "end-1c")

    def _layout_rich(self, box, width):
        """Flow words and emoji pictures into lines no wider than `width`."""
        if box.laid_out_width == width:
            return
        box.laid_out_width = width
        for w in box.winfo_children():
            w.destroy()
        bg = box.cget("bg")
        fg = "white" if box.mine else TEXT
        line, x = None, 0
        for kind, value in split_emojis(box.rich_text):
            w = 26 if kind == "emoji" else self.msg_font.measure(value)
            if line is None or (x + w > width and x > 0):
                line = tk.Frame(box, bg=bg)
                line.pack(anchor="w")
                x = 0
            if kind == "emoji":
                tk.Label(line, image=emoji_image(value, 24), bg=bg, borderwidth=0,
                         padx=1, pady=0).pack(side="left")
            else:
                tk.Label(line, text=value, bg=bg, fg=fg, font=(FONT, 11),
                         borderwidth=0, padx=0, pady=0).pack(side="left")
            x += w

    def _bubble_or_sticker(self, text, mine):
        sticker = parse_sticker(text)
        if sticker is None:
            self._bubble(text, mine)
            return
        emoji, caption = sticker
        box = tk.Frame(self.chat, bg=BG)
        pic = emoji_image(emoji, 72)
        if pic is not None:
            tk.Label(box, image=pic, bg=BG).pack(pady=(2, 4))
        else:
            tk.Label(box, text=emoji, bg=BG, fg=TEXT, font=(FONT, 48)).pack()
        tk.Label(box, text=caption, bg=PANEL_2, fg=TEXT, font=(FONT, 10, "bold"),
                 padx=10, pady=3).pack()
        self.bubbles.append(box)
        side = "right" if mine else "left"
        self.chat.window_create("end", window=box)
        self.chat.insert("end", "\n", side)
        self.chat.tag_add(side, "end-3c", "end-1c")

    def _show_placeholder(self):
        self._clear_chat()
        self.chat.config(state="normal")
        self.chat.insert("end", "🔒\nMessages are end-to-end encrypted.\n"
                                "Only you and the people you talk to can read them.",
                         "placeholder")
        self.chat.config(state="disabled")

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
            self._add(peer, "error", f"⚠ {peer}'s public key has CHANGED. "
                                     "Verify their fingerprint before trusting them.")
        key = cu.derive_shared_key(self.private_key, pub, self.username, peer)
        self.shared_keys[peer] = (pub, key)
        return key

    def _send(self):
        text = self.msg_var.get().strip()
        if text and self._deliver(text):
            self.msg_var.set("")

    def _deliver(self, text):
        """Encrypt and send `text` (a message or a sticker) to the open chat."""
        if not self.peer:
            return False
        if self.peer == GROUP:
            return self._send_group(text)
        key = self._key_for(self.peer)
        if key is None:
            messagebox.showwarning("Offline", f"{self.peer} is not online.")
            return False
        box = cu.encrypt_message(key, text, self.username, self.peer)
        self.sio.emit("message", {"to": self.peer, **box})
        self._add(self.peer, "me", text)
        self._add(self.peer, "cipher_me", f"🔒 {box['ciphertext']}")
        return True

    def _send_group(self, text):
        members = [n for n in self.directory if n != self.username]
        if not members:
            messagebox.showinfo("Group", "Nobody else is online yet.")
            return False
        self._add(GROUP, "me", text)
        # Client-side fan-out: one separately encrypted copy per member.
        for member in sorted(members):
            key = self._key_for(member)
            box = cu.encrypt_message(key, text, self.username, member, group=True)
            self.sio.emit("message", {"to": member, "group": True, **box})
            self._add(GROUP, "cipher_me", f"🔒 for {member}: {box['ciphertext']}")
        return True

    # ------------------------------------------------------------ emoji & sticker pickers
    def _close_picker(self):
        if self.picker is not None:
            self.picker.destroy()
            self.picker = None

    def _open_picker(self, kind, build):
        was_open = self.picker is not None and self.picker.kind == kind
        self._close_picker()
        if was_open:
            return                      # second click on the same button closes it
        if not self.peer:
            messagebox.showinfo("No chat", "Select a chat first.")
            return
        self.picker = tk.Frame(self.chat.master, bg=PANEL, padx=10, pady=10,
                               highlightthickness=1, highlightbackground=BORDER)
        self.picker.kind = kind
        build(self.picker)
        self.picker.place(relx=1.0, rely=1.0, x=-12, y=-8, anchor="se")

    def _toggle_emoji_picker(self):
        def build(panel):
            for i, emo in enumerate(EMOJIS):
                pic = emoji_image(emo, 24)
                look = {"image": pic} if pic else {"text": emo, "font": (FONT, 15), "width": 2}
                tk.Button(panel, bg=PANEL, fg=TEXT, activebackground=PANEL_2,
                          relief="flat", borderwidth=0, highlightthickness=0,
                          cursor="hand2", padx=6, pady=6,
                          command=lambda e=emo: self._insert_emoji(e), **look
                          ).grid(row=i // 10, column=i % 10, padx=1, pady=1)
        self._open_picker("emoji", build)

    def _insert_emoji(self, emo):
        self.msg_entry.insert("insert", emo)
        self.msg_entry.focus()

    def _toggle_sticker_picker(self):
        def build(panel):
            tk.Label(panel, text="STICKERS  ·  click to send", bg=PANEL, fg=MUTED,
                     font=(FONT, 8, "bold")).grid(row=0, column=0, columnspan=4,
                                                  sticky="w", pady=(0, 6))
            for i, (emo, cap) in enumerate(STICKERS):
                pic = emoji_image(emo, 36)
                look = ({"image": pic, "text": cap, "compound": "top", "width": 100, "height": 70}
                        if pic else {"text": f"{emo}\n{cap}", "width": 11, "height": 3})
                cell = tk.Button(panel, font=(FONT, 10),
                                 bg=PANEL_2, fg=TEXT, activebackground=BORDER,
                                 relief="flat", borderwidth=0, highlightthickness=0,
                                 cursor="hand2", **look,
                                 command=lambda e=emo, c=cap: self._send_sticker(e, c))
                cell.grid(row=1 + i // 4, column=i % 4, padx=3, pady=3)
        self._open_picker("sticker", build)

    def _send_sticker(self, emoji, caption):
        self._close_picker()
        self._deliver(make_sticker(emoji, caption))

    def _receive(self, data):
        if data.get("group"):
            self._receive_group(data)
            return
        sender = data["from"]
        self.history.setdefault(sender, [])
        key = self._key_for(sender)
        if key is None:
            self._add(sender, "error", "Cannot decrypt: no public key for sender.")
            return
        try:
            text = cu.decrypt_message(key, data["nonce"], data["ciphertext"],
                                      sender, self.username)
            self._add(sender, "them", text, sender)
        except ValueError as e:
            self._add(sender, "error", f"⛔ REJECTED message from {sender}: {e}")
        self._add(sender, "cipher_them", f"🔒 {data['ciphertext']}")
        if sender != self.peer:
            self.unread.add(sender)
            self._refresh_user_list()

    def _receive_group(self, data):
        sender = data["from"]
        key = self._key_for(sender)
        if key is None:
            self._add(GROUP, "error", "Cannot decrypt: no public key for sender.")
            return
        try:
            text = cu.decrypt_message(key, data["nonce"], data["ciphertext"],
                                      sender, self.username, group=True)
            self._add(GROUP, "them", text, sender)
        except ValueError as e:
            self._add(GROUP, "error", f"⛔ REJECTED group message from {sender}: {e}")
        self._add(GROUP, "cipher_them", f"🔒 {data['ciphertext']}")
        if self.peer != GROUP:
            self.unread.add(GROUP)
            self._refresh_user_list()

    # ------------------------------------------------------------ chat display
    def _add(self, conv, kind, text, sender=None):
        """Store an entry in a conversation's history and show it if open.
        kind: me | them | cipher_me | cipher_them | error | info"""
        entry = {"kind": kind, "text": text, "sender": sender, "time": now()}
        self.history.setdefault(conv, []).append(entry)
        if conv == self.peer:
            self._write_entry(entry)

    def _write_entry(self, e):
        kind = e["kind"]
        if kind.startswith("cipher") and not self.show_cipher.get():
            return
        c = self.chat
        c.config(state="normal")
        if kind == "me":
            c.insert("end", f"You · {e['time']}\n", "me_meta")
            self._bubble_or_sticker(e["text"], mine=True)
        elif kind == "them":
            tag = f"name_{e['sender']}"
            c.tag_config(tag, foreground=name_colour(e["sender"]), font=(FONT, 8, "bold"))
            c.insert("end", f"{e['sender']}", ("them_meta", tag))
            c.insert("end", f" · {e['time']}\n", "them_meta")
            self._bubble_or_sticker(e["text"], mine=False)
        else:
            c.insert("end", e["text"] + "\n", kind)
        c.config(state="disabled")
        c.see("end")

    def _redraw_chat(self):
        if self.peer is None:
            return
        self._clear_chat()
        for e in self.history.get(self.peer, []):
            self._write_entry(e)

    def _refresh_user_list(self):
        others = sorted(n for n in self.directory if n != self.username)
        self.user_names = [GROUP] + others
        self.chats_label.config(text=f"CHATS  ·  {len(others)} online")
        self.user_list.delete(0, "end")
        for i, name in enumerate(self.user_names):
            label = f"👥  {GROUP_LABEL}" if name == GROUP else f"●  {name}"
            if name in self.unread:
                label += "   • new"
            self.user_list.insert("end", "  " + label)
            if name == GROUP:
                self.user_list.itemconfig(i, fg=TEXT)
            else:
                self.user_list.itemconfig(i, fg=TEXT, selectforeground=TEXT)
            if name in self.unread:
                self.user_list.itemconfig(i, fg=ACCENT)
            if name == self.peer:
                self.user_list.selection_set(i)
        if self.peer == GROUP:
            self._update_group_header()

    def _update_group_header(self):
        n = len(self.user_names)   # everyone online, including you
        self.peer_label.config(text=f"{GROUP_LABEL}  ·  {n} member{'s' if n != 1 else ''}")

    def _on_select_user(self, _event):
        sel = self.user_list.curselection()
        if not sel:
            return
        self.peer = self.user_names[sel[0]]
        self._close_picker()
        self.unread.discard(self.peer)
        self._refresh_user_list()
        for w in self.header_avatar.winfo_children():
            w.destroy()
        self._avatar(self.header_avatar, self.peer, 38).pack()
        if self.peer == GROUP:
            self._update_group_header()
            self.peer_fp_label.config(
                text="Each message is encrypted separately for every member")
        else:
            self.peer_label.config(text=self.peer)
            self.peer_fp_label.config(
                text=f"Fingerprint: {cu.fingerprint(self.directory[self.peer])}")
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
                self.connect_btn.config(state="normal", text="Connect")
                self.login_status.config(text=f"Could not connect: {data}", fg=DANGER)
            elif kind == "registered":
                self._build_chat()
            elif kind == "user_list":
                self.directory = data
                if hasattr(self, "user_list"):
                    self._refresh_user_list()
                    if self.peer and self.peer != GROUP and self.peer not in self.directory:
                        self._add(self.peer, "info", f"{self.peer} went offline")
            elif kind == "message":
                self._receive(data)
            elif kind == "error":
                if hasattr(self, "login") and self.login.winfo_exists():
                    self.connect_btn.config(state="normal", text="Connect")
                    self.login_status.config(text=data["message"], fg=DANGER)
                    self.sio.disconnect()
                else:
                    messagebox.showerror("Server", data["message"])
            elif kind == "disconnected" and hasattr(self, "chat"):
                self.status.config(text="⛔ Disconnected from server", fg=DANGER)
                if self.peer:
                    self._add(self.peer, "error", "Disconnected from server")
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

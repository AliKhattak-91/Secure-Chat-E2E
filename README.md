# Secure Chat E2E

An end-to-end encrypted messenger for a local Wi-Fi network, built for our Information Security course project.
The relay server only ever sees ciphertext. Only the sender and the receiver can read a message.

## Security design

| Goal | How |
|---|---|
| Confidentiality | AES-256-GCM, with a fresh random 12-byte nonce for every message |
| Key agreement | X25519 Elliptic-Curve Diffie-Hellman. The shared secret never travels over the network |
| Key derivation | HKDF-SHA256, bound to the pair of usernames |
| Integrity | GCM authentication tag. Any change to a message makes decryption fail |
| Routing protection | `sender->recipient` is authenticated as associated data (AAD) |
| Identity check | SHA-256 fingerprint of each public key, compared in person to detect a man-in-the-middle |
| Server compromise | The server stores only public keys and relays ciphertext, so it has nothing to decrypt with |

## Files

| File | Owner | Purpose |
|---|---|---|
| `crypto_utils.py` | Person 3 | Key pairs, key exchange, encryption, fingerprints |
| `server.py` | Person 1 | Public-key directory and message relay (Flask-SocketIO) |
| `client.py` | Person 2 | Tkinter chat app |

## Setup (Windows, Git Bash)

```
git clone <repo-url>
cd secure-chat-e2e
python -m venv venv
source venv/Scripts/activate
pip install -r requirements.txt
python crypto_utils.py        # self-test
```

## Running

1. On the server laptop: `python server.py`, then note the IP address it prints. Allow it through the Windows firewall on **Private networks**.
2. On each user's laptop (same Wi-Fi): `python client.py`, then enter `<server-ip>:5000` and a username.
3. Click a user in the list and chat.

Demo of tampering: `python server.py --tamper` makes the server modify every message. The receiver rejects it with an integrity error.

## Limitations and future work

- No forward secrecy: each pair of users keeps one static key. A Double Ratchet (as in Signal) would fix this.
- Messages are not stored, so offline users miss them.
- Fingerprints must be compared manually.
- The connection to the server is plain HTTP. The message content is still encrypted, but usernames and timing are visible on the network.

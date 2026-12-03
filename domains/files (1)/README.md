# insane chat

Real-time, Discord-style chat with accounts, admin tools, slowmode and account-age gates.

## Run it

```bash
npm install
npm start
```

Open http://localhost:3000. **The first account you create becomes the owner**, so register that one yourself
before sharing the link. Other devices on your network can use `http://<your-computer-ip>:3000`.

## Accounts

- Register with a username (3 to 20 letters, numbers, `_` or `-`) and a password (8+ characters).
- Passwords are hashed with scrypt and a per-user salt; they are never stored in plain text.
- Logging in stores a random session token in the browser, so you stay signed in. Logging out revokes it.
- Login and signup attempts are rate limited per IP address.

## Roles and powers

| Role | Can do |
| --- | --- |
| owner | Everything below, plus make or remove admins and ban admins. Cannot be banned or demoted. |
| admin | Ban, unban and kick regular users; delete messages; create channels; set slowmode and the account-age requirement; not limited by slowmode or age gates. |
| user | Chat, unless a channel's slowmode or account-age requirement stops them. |

Admins open the gear icon in the sidebar for the **admin panel** (per-channel settings and the accounts list),
or the **Channel settings** button in a channel header.

- **Slowmode**: seconds a regular user must wait between messages in that channel.
- **Account age requirement**: how old an account must be before it can chat in that channel.
- **Ban**: logs the person out, blocks login, and shows them your reason. **Unban** reverses it.
- **Kick**: disconnects someone and ends their sessions; they can log in again.

All of this is enforced on the server, not just hidden in the interface.

## Files

| File | Purpose |
| --- | --- |
| `server.js` | HTTP + WebSocket server: auth, roles, moderation, channels, messages |
| `public/index.html` | The whole client, including the branded wordmark |
| `data.json` | Created on first use: accounts (hashed), sessions (hashed), channels, settings, history |

Keep `data.json` private and back it up; it holds every account.

## Before putting it on the internet

- Serve it over HTTPS (the client switches to `wss://` automatically), for example behind Caddy or nginx.
- If you use a reverse proxy, the per-IP rate limits will see the proxy's address; adapt `ip` in `server.js`
  to read `X-Forwarded-For` from your proxy.
- Swap `data.json` for a real database once you have many users.
